"""Check both directions of a package's top-level dependency contract."""

import ast
import keyword
from importlib.util import resolve_name
from pathlib import Path, PureWindowsPath
from typing import Any

from shadow_stack.config import ConfigError

type Table = dict[str, Any]


def resolved(path: Path) -> Path:
    try:
        return path.resolve()
    except (RuntimeError, OSError) as exc:
        raise ConfigError(f"cannot resolve {path}") from exc


def local(root: Path, name: Any) -> Path:
    if (
        not isinstance(name, str)
        or not name.strip()
        or PureWindowsPath(name).anchor
        or "\\" in name
        or ".." in Path(name).parts
        or "\0" in name
    ):
        raise ConfigError("expected relative path without traversal")
    path = resolved(root) / name
    if resolved(path) != path:
        raise ConfigError("symlink not allowed")
    return path


GUARDS = {"forbidden_imports", "allowed_external_imports", "forbidden_loads", "forbidden_calls"}


def valid_name(name: Any, dotted: bool) -> bool:
    return isinstance(name, str) and all(
        part.isidentifier() and not keyword.iskeyword(part)
        for part in (name.split(".") if dotted else [name])
    )


def settings(raw: Table, root: Path) -> Table:
    data: Table = {
        **{key: dict[str, list[str]]() for key in GUARDS},
        "package": "shadow_stack",
        "src_root": "src",
        "fail_on_unknown": True,
        "fail_on_unused_edges": True,
    } | raw
    layers: dict[str, list[str]] = data.get("layers", {})
    if (
        data.keys()
        - GUARDS
        - {"package", "src_root", "layers", "fail_on_unknown", "fail_on_unused_edges"}
        or not isinstance(data["package"], str)
        or not str(data["package"]).isidentifier()
        or type(layers) is not dict
        or not layers
        or any(type(data[k]) is not bool for k in ("fail_on_unknown", "fail_on_unused_edges"))
    ):
        raise ConfigError("invalid arch settings")
    local(root, data["src_root"])
    for name, edges in layers.items():
        if (
            not name.isidentifier()
            or type(edges) is not list
            or (edges != ["*"] and any(type(e) is not str or e not in layers for e in edges))
            or len(edges) != len(set(edges))
        ):
            raise ConfigError(f"invalid arch targets for {name}")
    for key in GUARDS:
        rules: dict[str, list[str]] = data[key]
        if type(rules) is not dict or rules.keys() - layers.keys():
            raise ConfigError(f"invalid layers for {key}")
        for names in rules.values():
            if (
                type(names) is not list
                or not all(
                    valid_name(n, key in {"forbidden_calls", "forbidden_imports"}) for n in names
                )
                or len(set(names)) != len(names)
            ):
                raise ConfigError(f"invalid names for {key}")
    return data


def imports(file: Path, base: Path, known: set[str], tree: ast.Module) -> list[tuple[int, str]]:
    package = base.name
    context = ".".join((package, *file.relative_to(base).parts[:-1]))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = resolve_name("." * node.level + (node.module or ""), context)
            names = (
                [f"{package}.{a.name}" if a.name in known else package for a in node.names]
                if module == package
                else [module]
            )
        else:
            continue
        for name in names:
            if name == package or name.startswith(package + "."):
                found.append((node.lineno, "__init__" if name == package else name.split(".")[1]))
    return found


def guards(tree: ast.Module, context: str, source: str, rel: Path, data: Table) -> list[str]:
    banned: list[str] = data["forbidden_imports"].get(source, [])
    allowed: list[str] | None = data["allowed_external_imports"].get(source)
    loads: list[str] = data["forbidden_loads"].get(source, [])
    calls: set[str] = set(data["forbidden_calls"].get(source, []))
    issues: set[str] = set()

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.names: dict[str, str] = {}
            self.outer: dict[str, str] | None = None

        def resolve(self, node: ast.AST) -> str:
            if isinstance(node, ast.Name):
                return self.names.get(
                    node.id,
                    "builtins." + node.id
                    if node.id in loads or node.id in calls or f"builtins.{node.id}" in calls
                    else "",
                )
            if isinstance(node, ast.Attribute) and (base := self.resolve(node.value)):
                return base + "." + node.attr
            return ""

        def report(self, line: int, kind: str, name: str) -> None:
            issues.add(f"{rel}:{line}: {kind} {source} -> {name}")

        def visit_Import(self, node: ast.Import | ast.ImportFrom) -> None:
            module = (
                resolve_name("." * node.level + (node.module or ""), context)
                if isinstance(node, ast.ImportFrom)
                else ""
            )
            for item in node.names:
                target = f"{module}.{item.name}" if module else item.name
                top = target.partition(".")[0]
                star = item.name == "*"
                if not star and module != "__future__":
                    self.names[item.asname or (item.name if module else top)] = (
                        target if module or item.asname else top
                    )
                if module == "builtins" and (item.name in loads or (star and loads)):
                    self.report(node.lineno, "forbidden load", item.name)
                blocked = {n for n in banned if target == n or target.startswith(n + ".")}
                if star:
                    blocked.update(
                        n
                        for n in calls.union(banned)
                        if n == module
                        or n.startswith(module + ".")
                        or (module == "builtins" and "." not in n)
                    )
                for name in blocked:
                    self.report(node.lineno, "forbidden import", name)
                if (
                    (not blocked or star)
                    and allowed is not None
                    and top not in (data["package"], "__future__")
                    and top not in allowed
                ):
                    self.report(node.lineno, "unapproved external import", top)

        visit_ImportFrom = visit_Import

        def visit_Call(self, node: ast.Call) -> None:
            name = self.resolve(node.func)
            if name in calls and "." in name:
                self.report(node.lineno, "forbidden call", name)
            if name.startswith("builtins.") and name[9:] in calls:
                self.report(node.lineno, "forbidden call", name[9:])
            self.generic_visit(node)

        def visit_Name(self, node: ast.Name | ast.Attribute) -> None:
            if isinstance(node.ctx, ast.Load):
                name = self.resolve(node)
                if name.startswith("builtins.") and name[9:] in loads:
                    self.report(node.lineno, "forbidden load", name[9:])
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Del):
                self.names.pop(node.id, None)
            elif isinstance(node, ast.Name):
                self.names[node.id] = ""
            self.generic_visit(node)

        visit_Attribute = visit_Name

        def visit_MatchAs(self, node: ast.MatchAs | ast.MatchStar | ast.MatchMapping) -> None:
            self.generic_visit(node)
            name = node.rest if isinstance(node, ast.MatchMapping) else node.name
            if name:
                self.names[name] = ""

        visit_MatchStar = visit_MatchAs
        visit_MatchMapping = visit_MatchAs

        def visit_Assign(self, node: ast.Assign | ast.AnnAssign | ast.NamedExpr) -> None:
            value = ""
            if node.value:
                self.visit(node.value)
                value = self.resolve(node.value)
            if isinstance(node, ast.AnnAssign):
                self.visit(node.annotation)
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                self.visit(target)
                if isinstance(target, ast.Name):
                    self.names[target.id] = value

        visit_AnnAssign = visit_Assign
        visit_NamedExpr = visit_Assign

        def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
            if node.type:
                self.visit(node.type)
            if node.name:
                self.names[node.name] = ""
            for stmt in node.body:
                self.visit(stmt)

        def visit_For(self, node: ast.For | ast.AsyncFor) -> None:
            self.visit(node.iter)
            self.visit(node.target)
            for stmt in node.body + node.orelse:
                self.visit(stmt)

        visit_AsyncFor = visit_For

        def child(self) -> "Visitor":
            visitor = Visitor()
            visitor.names = (self.names if self.outer is None else self.outer).copy()
            return visitor

        def visit_FunctionDef(
            self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
        ) -> None:
            body = [node.body] if isinstance(node, ast.Lambda) else node.body
            for part in ast.iter_child_nodes(node):
                if part not in body:
                    self.visit(part)
            if not isinstance(node, ast.Lambda):
                self.names[node.name] = ""
            child = self.child()
            if isinstance(node, ast.ClassDef):
                child.outer = child.names.copy()
            else:
                for arg in ast.iter_child_nodes(node.args):
                    if isinstance(arg, ast.arg):
                        child.names[arg.arg] = ""
            for part in body:
                child.visit(part)

        visit_AsyncFunctionDef = visit_FunctionDef
        visit_ClassDef = visit_FunctionDef
        visit_Lambda = visit_FunctionDef

        def visit_ListComp(
            self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
        ) -> None:
            child = self.child()
            for i, gen in enumerate(node.generators):
                (child if i else self).visit(gen.iter)
                child.visit(gen.target)
                for condition in gen.ifs:
                    child.visit(condition)
            if isinstance(node, ast.DictComp):
                child.visit(node.key)
                child.visit(node.value)
            else:
                child.visit(node.elt)

        visit_SetComp = visit_ListComp
        visit_DictComp = visit_ListComp
        visit_GeneratorExp = visit_ListComp

    Visitor().visit(tree)
    return sorted(issues)


def check(root: Path, raw: Table) -> list[str]:
    root = resolved(root)
    data = settings(raw, root)
    base = local(root, str(Path(data["src_root"]) / data["package"]))
    layers: dict[str, list[str]] = data["layers"]
    if not base.is_dir():
        raise ConfigError("missing arch package")
    files = sorted(
        p
        for p in base.rglob("*")
        if p.suffix in {".py", ".pyi"}
        and p.is_file()
        and "__pycache__" not in p.relative_to(base).parts
    )
    if not files or any(p.is_symlink() for p in base.rglob("*")):
        raise ConfigError("empty or linked package")
    known = {p.stem for p in files if p.parent == base} | {
        p.name
        for p in base.iterdir()
        if p.is_dir()
        and p.name != "__pycache__"
        and (p.name.isidentifier() or any(p in f.parents for f in files))
    }
    issues = [f"unknown module {m}" for m in known - layers.keys() if data["fail_on_unknown"]]
    issues.extend(f"missing layer {m}" for m in layers.keys() - known)
    used: set[tuple[str, str]] = set()
    for file in files:
        source = file.stem if file.parent == base else file.relative_to(base).parts[0]
        tree = ast.parse(file.read_bytes(), filename=file.name)
        if any(source in data[key] for key in GUARDS):
            context = ".".join((base.name, *file.relative_to(base).parts[:-1]))
            issues.extend(guards(tree, context, source, file.relative_to(root), data))
        for line, target in imports(file, base, known, tree):
            if target == source or source not in layers:
                continue
            used.add((source, target))
            if target not in layers[source] and not (
                "*" in layers[source] and target in layers and target in known
            ):
                issues.append(f"{file.relative_to(root)}:{line}: forbidden {source} -> {target}")
    if data["fail_on_unused_edges"]:
        issues.extend(
            f"unused {s} -> {t}"
            for s, edges in layers.items()
            for t in edges
            if t != "*" and (s, t) not in used
        )
    return sorted(issues)
