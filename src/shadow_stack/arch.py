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


def call_names(func: ast.expr, aliases: dict[str, set[str]]) -> set[str]:
    suffix = ""
    while isinstance(func, ast.Attribute):
        suffix = "." + func.attr + suffix
        func = func.value
    if not isinstance(func, ast.Name):
        return set()
    return {name + suffix for name in {func.id, *aliases.get(func.id, set())}}


def guards(tree: ast.Module, context: str, source: str, rel: Path, data: Table) -> list[str]:
    banned: list[str] = data["forbidden_imports"].get(source, [])
    allowed: list[str] | None = data["allowed_external_imports"].get(source)
    loads: list[str] = data["forbidden_loads"].get(source, [])
    calls: set[str] = set(data["forbidden_calls"].get(source, []))
    aliases: dict[str, set[str]] = {}
    issues: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in loads:
            issues.add(f"{rel}:{node.lineno}: forbidden load {source} -> {node.id}")
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        module = (
            resolve_name("." * node.level + (node.module or ""), context)
            if isinstance(node, ast.ImportFrom)
            else ""
        )
        for item in node.names:
            target = f"{module}.{item.name}" if module else item.name
            top = target.partition(".")[0]
            if item.asname or module:
                names = aliases.setdefault(item.asname or item.name, set())
                names.add(target)
                if module:
                    names.add(item.name)
            blocked = [n for n in banned if target == n or target.startswith(n + ".")]
            if blocked:
                for name in blocked:
                    issues.add(f"{rel}:{node.lineno}: forbidden import {source} -> {name}")
            elif allowed is not None and top != data["package"] and top not in allowed:
                issues.add(f"{rel}:{node.lineno}: unapproved external import {source} -> {top}")
    if calls:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for name in calls & call_names(node.func, aliases):
                    issues.add(f"{rel}:{node.lineno}: forbidden call {source} -> {name}")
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
