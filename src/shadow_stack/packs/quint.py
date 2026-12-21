"""Bounded Quint evidence and legacy vacuity checks."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path, PureWindowsPath
from typing import Any, cast

from shadow_stack import registry
from shadow_stack.config import ConfigError, load_config
from shadow_stack.contract_lock import _QUINT_DECL_START, _lex_quint  # pyright: ignore[reportPrivateUsage]
from shadow_stack.vacuity import VacuityFinding, _has_spec_drift_header  # pyright: ignore[reportPrivateUsage]

QUINT_RUN_CMD = re.compile(r"\bquint\s+run\b([^\n;&|]*)")
QUINT_INV_FLAG = re.compile(r"--invariant(?:=|\s+)([A-Za-z_][A-Za-z0-9_]*)")
QUINT_TRIVIAL_INV = re.compile(
    r"^\s*(?:pure\s+)?val\s+[A-Za-z0-9_]*inv[A-Za-z0-9_]*\s*(?::\s*bool\s*)?=\s*true\s*$",
    re.IGNORECASE,
)
QUINT_ASSUME_FALSE = re.compile(r"\bassume\s*\(\s*false\s*\)")


def check_quint_spec(rel_path: str, text: str, require_headers: bool) -> list[VacuityFinding]:
    """Audit one Quint specification for vacuous invariants or missing structure."""
    findings: list[VacuityFinding] = []
    if require_headers and not _has_spec_drift_header(text):
        findings.append(
            VacuityFinding(
                path=rel_path,
                line=1,
                rule="missing-spec-header",
                message="Quint spec missing covered_files + last_checked_sha/last_checked_digest header",
            )
        )

    has_action = False
    has_invariant = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("//", 1)[0]
        if re.search(r"\baction\s+[A-Za-z_]", stripped):
            has_action = True
        if re.search(r"\bval\s+[A-Za-z0-9_]*inv[A-Za-z0-9_]*\b", stripped, re.IGNORECASE):
            has_invariant = True
        if QUINT_TRIVIAL_INV.match(stripped):
            findings.append(
                VacuityFinding(
                    path=rel_path,
                    line=lineno,
                    rule="quint-trivial-invariant",
                    message="Quint invariant is hardcoded to true",
                )
            )
        if QUINT_ASSUME_FALSE.search(stripped):
            findings.append(
                VacuityFinding(
                    path=rel_path,
                    line=lineno,
                    rule="quint-assume-false",
                    message="Quint spec contains assume(false)",
                )
            )

    if not has_action:
        findings.append(
            VacuityFinding(
                path=rel_path,
                line=1,
                rule="quint-no-actions",
                message="Quint spec declares no action transitions",
            )
        )
    if not has_invariant:
        findings.append(
            VacuityFinding(
                path=rel_path,
                line=1,
                rule="quint-no-invariant",
                message="Quint spec declares no invariant value (val *inv*)",
            )
        )
    return findings


def _argv_has_quint_run_without_inv(argv: list[str]) -> bool:
    for idx in range(len(argv) - 1):
        cmd_name = Path(argv[idx]).name
        if cmd_name == "quint" and argv[idx + 1] == "run":
            rest = argv[idx + 2 :]
            has_inv = any(
                (part.startswith("--invariant=") and bool(part.split("=", 1)[1].strip()))
                or (
                    part == "--invariant"
                    and j + 1 < len(rest)
                    and bool(rest[j + 1].strip())
                    and not rest[j + 1].startswith("-")
                )
                for j, part in enumerate(rest)
            )
            if not has_inv:
                return True
    return False


def check_command_file(rel_path: str, text: str) -> list[VacuityFinding]:
    """Check build/CI/config files for vacuous formal verification invocations."""
    findings: list[VacuityFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in QUINT_RUN_CMD.finditer(line):
            args_segment = match.group(1)
            # Ignore `quint run --mbt --out-itf` trace generation commands only if
            # `--invariant` is also supplied; MBT without invariants can still hide violations.
            if not QUINT_INV_FLAG.search(args_segment):
                findings.append(
                    VacuityFinding(
                        path=rel_path,
                        line=lineno,
                        rule="quint-run-missing-invariant",
                        message="quint run invoked without --invariant=<name>",
                    )
                )

    if rel_path.endswith(".toml"):
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            parsed = {}
        raw_gates = parsed.get("gates", {})
        if isinstance(raw_gates, dict):
            for gate_name, gate_body in cast(dict[str, Any], raw_gates).items():
                if not isinstance(gate_body, dict):
                    continue
                commands = cast(dict[str, Any], gate_body).get("commands", [])
                if not isinstance(commands, list):
                    continue
                for raw_cmd in cast(list[Any], commands):
                    if isinstance(raw_cmd, list) and all(
                        isinstance(x, str) for x in cast(list[Any], raw_cmd)
                    ):
                        argv = cast(list[str], raw_cmd)
                        if _argv_has_quint_run_without_inv(argv):
                            findings.append(
                                VacuityFinding(
                                    path=rel_path,
                                    line=1,
                                    rule="quint-run-missing-invariant",
                                    message=f"Gate '{gate_name}' invokes quint run without --invariant=<name>",
                                )
                            )
    return findings


Table = dict[str, Any]
Decls = dict[str, dict[str, list[str]]]


def defaults() -> Table:
    return dict(
        dual_check=False,
        witness_per_action=True,
        conjunct_mutation=True,
        max_samples=2000,
        max_steps=40,
        seeds=[1, 2, 3],
        spec_globs=["specs/**/*.qnt"],
    )


def safe(root: Path, name: object) -> Path:
    if (
        not isinstance(name, str)
        or not Path(name).parts
        or any("**" in part and part != "**" for part in Path(name).parts)
        or name.strip() != name
        or re.search(r"[\x00-\x1f\x7f\\]", name)
        or PureWindowsPath(name).anchor
        or {"..", ".git", ".venv"}.intersection(Path(name).parts)
    ):
        raise ConfigError(f"unsafe path: {name}")
    path = root / name
    try:
        if any(
            parent.is_symlink()
            for parent in path.parents
            if parent != root and parent.is_relative_to(root)
        ):
            raise ValueError(name)
        rel = path.resolve(strict=path.is_symlink()).relative_to(root.resolve())
        if {".git", ".venv"}.intersection(rel.parts):
            raise ValueError(name)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigError(f"unsafe path: {name}") from exc
    return path


def expand(root: Path, pattern: str) -> list[Path]:
    safe(root, pattern)
    try:
        if Path(pattern).name == "**":
            pattern = pattern.rstrip("/") + "/*"
        return sorted(
            p
            for p in root.glob(pattern)
            if not {".git", ".venv"}.intersection(p.relative_to(root).parts)
            and safe(root, str(p.relative_to(root))).is_file()
        )
    except (OSError, RuntimeError, ValueError, IndexError) as exc:
        raise ConfigError(f"invalid glob: {pattern}") from exc


def module_end(source: str) -> int:
    last = _lex_quint(source)[-1]
    if last.text != "}":
        raise ValueError("invalid module end")
    return last.offset


def invariant(name: str) -> bool:
    return bool(re.fullmatch(r"inv(?:[A-Z0-9_].*)?|.*Inv", name))


def settings(raw: Table, root: Path) -> Table:
    cfg = defaults()
    for k, v in raw.items():
        if k not in cfg or type(v) is not type(cfg[k]):
            raise ConfigError(f"invalid quint.{k}")
        if type(v) is int and v <= 0:
            raise ConfigError(f"nonpositive quint.{k}")
        cfg[k] = v
    if not cfg["seeds"] or any(type(i) is not int or i < 0 for i in cfg["seeds"]):
        raise ConfigError("invalid seeds")
    if not cfg["spec_globs"]:
        raise ConfigError("empty spec_globs")
    for g in cfg["spec_globs"]:
        safe(root, g)
    return cfg


def split(tokens: list[str], separator: str) -> list[list[str]]:
    parts: list[list[str]] = [[]]
    depth = 0
    for i, t in enumerate(tokens):
        prefix = t in ("and", "or") and (
            tokens[i + 1 : i + 2] == ["{"]
            or (tokens[i + 1 : i + 2] == ["("] and (not i or tokens[i - 1] in ("(", ",", ".")))
        )
        if depth == 0 and t == separator and not prefix and not (i and tokens[i - 1] == "."):
            parts.append([])
            continue
        depth += int(t in ("(", "[", "{")) - int(t in (")", "]", "}"))
        parts[-1].append(t)
    return parts


Leaves = dict[str, list[list[str]]]


def definition_offsets(
    path: Path, module: str, source: str, result: Decls, leaves: Leaves | None
) -> dict[int, tuple[str, str]]:
    """Quint maps definition IDs to their name tokens, excluding local bindings."""
    with tempfile.TemporaryDirectory() as tmp:
        path = temporary_model(path, Path(tmp), source + "\n")
        out, locations = Path(tmp) / "ir", Path(tmp) / "locations"
        execute(["quint", "parse", str(path), "--out", str(out), "--source-map", str(locations)])
        ir = json.loads(out.read_text())
        modules: dict[str, Table] = {m["name"]: m for m in ir["modules"]}
        if len(modules) != len(ir["modules"]):
            raise ValueError("ambiguous Quint module")
        locations_data = json.loads(locations.read_text())
        spans = locations_data["map"]
        sources = {k: Path(v).read_text() for k, v in locations_data["sourceIndex"].items()}

        def text(node: Table) -> str:
            src, start, end = spans[str(node["id"])]
            return sources[str(src)][start["index"] : end["index"] + 1]

        def visible(mod: str, stack: tuple[str, ...] = ()) -> dict[str, Table]:
            if mod in stack:
                raise ValueError("cyclic Quint imports")
            names: dict[str, Table] = {}
            for d in modules[mod]["declarations"]:
                if d["kind"] in ("import", "export"):
                    if mod != module and d["kind"] == "import":
                        continue
                    selected = d.get("defName")
                    if not selected:
                        raise ValueError("unsupported qualified Quint import")
                    exported = visible(d["protoName"], (*stack, mod))
                    names.update(exported if selected == "*" else {selected: exported[selected]})
                elif d["kind"] == "instance":
                    raise ValueError("unsupported Quint instance")
                elif "name" in d:
                    names[d["name"]] = d
            return names

        defs = visible(module)
        local = {d["id"] for d in modules[module]["declarations"]}

        # Resolve private imports and local lets by ID, never by spelling.
        by_id = {d["id"]: d for m in modules.values() for d in m["declarations"]}
        table: dict[str, Table] = ir["table"]

        def target(node: Table) -> Table:
            ref = table.get(str(node["id"]), {})
            return by_id.get(ref.get("id"), ref)

        def children(node: Table) -> list[Table]:
            if node["kind"] == "let":
                return [node["opdef"]["expr"], node["expr"]]
            if node["kind"] == "lambda":
                return [node["expr"]]
            return node.get("args", [])

        def mandatory(node: Table) -> list[str]:
            if node["kind"] in ("let", "lambda"):
                return mandatory(node["expr"])
            if node.get("opcode") == "actionAll":
                return [name for child in children(node) for name in mandatory(child)]
            ref = target(node)
            return [ref["name"]] if ref.get("qualifier") == "action" else []

        # Singleton choices make MBT log the selected branch instead of step.
        def dispatch(node: Table, choice: bool = False) -> None:
            if node["kind"] == "let":
                dispatch(node["expr"], choice)
            elif node.get("opcode") == "actionAll":
                for child in children(node):
                    while child["kind"] == "let":
                        child = child["expr"]
                    if child.get("opcode") in ("actionAll", "actionAny", "ite"):
                        dispatch(child)
            elif node.get("opcode") == "actionAny":
                for branch in children(node):
                    dispatch(branch, True)
            elif node.get("opcode") == "ite":
                for branch in children(node)[1:]:
                    dispatch(branch)
            elif target(node).get("qualifier") == "action":
                # A mandatory internal call cannot witness an independent branch.
                result["alternatives"][target(node)["name"]] = []
                if choice:
                    return
                _, start, end = spans[str(node["id"])]
                result["dispatch"][str(start["index"])] = [str(end["index"] + 1)]

        def expand_ref(
            node: Table, env: dict[int, str], seen: tuple[int, ...], constants: bool = False
        ) -> tuple[Table, dict[int, str], tuple[int, ...]]:
            while True:
                if node["kind"] == "let" and node["opdef"]["qualifier"] in (
                    "val",
                    "pureval",
                    "def",
                    "puredef",
                ):
                    node = node["expr"]
                    continue
                ref = target(node)
                if ref.get("id") in env or ref.get("qualifier") not in (
                    "val",
                    "pureval",
                    "def",
                    "puredef",
                ):
                    return node, env, seen
                if ref["id"] in seen:
                    raise ValueError("cyclic Quint helper")
                body = ref["expr"]
                if body["kind"] == "lambda":
                    if node["kind"] != "app":
                        return node, env, seen
                    env = env | {
                        p["id"]: render(arg, env, seen, constants)
                        for p, arg in zip(body["params"], node["args"], strict=True)
                    }
                    body = body["expr"]
                node, seen = body, (*seen, ref["id"])

        prefix = "ssBound"
        while any(prefix in src for src in sources.values()):
            prefix += "B"

        def render(
            node: Table, env: dict[int, str], seen: tuple[int, ...], constants: bool = False
        ) -> str:
            ref = target(node)
            if ref.get("id") in env:
                return "(" + env[ref["id"]] + ")"
            if constants and ref.get("qualifier") in ("val", "pureval", "def", "puredef"):
                inner, bound, stack = expand_ref(node, env, seen, True)
                if inner is not node:
                    return "(" + render(inner, bound, stack, True) + ")"
            if ref and defs.get(ref.get("name", ""), {}).get("id") != ref.get("id"):
                inner, bound, stack = expand_ref(node, env, seen)
                if inner is not node:
                    return "(" + render(inner, bound, stack, constants) + ")"
                if ref.get("kind") in ("var", "const", "def"):
                    raise ValueError("inaccessible Quint reference: " + ref["name"])
            # Eliminate local helpers before splicing arguments into their scope.
            if node["kind"] == "let":
                inner, bound, stack = expand_ref(node, env, seen, constants)
                if inner is node:
                    raise ValueError("unsupported binding in Quint helper")
                return "(" + render(inner, bound, stack, constants) + ")"
            # Preserve native syntax and precedence; replace only child spans.
            raw = text(node)
            base = spans[str(node["id"])][1]["index"]
            # Rename colliding binders and their uses by resolved parameter ID.
            params: list[Table] = []
            parts = children(node)
            if node["kind"] == "lambda":
                params = node["params"]
                # Tuple projections share the whole lambda span. Only their
                # opdefs and the original body have usable source positions.
                if len(params) == 1 and params[0]["name"].startswith("quintTupledLambdaParam"):
                    body = node["expr"]
                    params = []
                    while (
                        body["kind"] == "let" and spans[str(body["id"])] == spans[str(node["id"])]
                    ):
                        params.insert(0, body["opdef"])
                        body = body["expr"]
                    parts = [body]
                names = set(defs) | {t.text for arg in env.values() for t in _lex_quint(arg)}
                env = env.copy()
                for param in params:
                    # Identity entries also reserve outer binders for nested lambdas.
                    name = param["name"]
                    env[param["id"]] = prefix + str(param["id"]) if name in names else name
            for child in reversed(parts):
                _, start, end = spans[str(child["id"])]
                raw = (
                    raw[: start["index"] - base]
                    + render(child, env, seen, constants)
                    + raw[end["index"] + 1 - base :]
                )
            if node["kind"] == "lambda":
                for param in reversed(params):
                    if env[param["id"]] != param["name"]:
                        start_idx = spans[str(param["id"])][1]["index"] - base
                        if not raw.startswith(param["name"], start_idx):
                            raise ValueError("unsupported Quint binder span")
                        raw = (
                            raw[:start_idx]
                            + env[param["id"]]
                            + raw[start_idx + len(param["name"]) :]
                        )
            return raw

        def flatten(
            node: Table, seen: tuple[int, ...], env: dict[int, str], neg: bool = False
        ) -> list[list[str]]:
            node, env, seen = expand_ref(node, env, seen)
            op = node.get("opcode")
            args = children(node)
            if op == "not":
                return flatten(args[0], seen, env, not neg)
            if (not neg and op in ("and", "actionAll")) or (neg and op == "or"):
                return [p for a in args for p in flatten(a, seen, env, neg)]

            def truth(arg: Table) -> bool | None:
                inner, bound, stack = expand_ref(arg, env, seen, True)
                raw = render(inner, bound, stack, constants=True)
                return constant([t.text for t in _lex_quint(raw)])

            if op == "ite":
                cond = truth(args[0])
                if cond is not None:
                    return flatten(args[1 if cond else 2], seen, env, neg)
                for i in (2, 1):
                    if truth(args[i]) is neg:
                        return flatten(args[0], seen, env, i == 1) + flatten(
                            args[3 - i], seen, env, neg
                        )
            if op == "implies":
                if neg:
                    return flatten(args[0], seen, env) + flatten(args[1], seen, env, True)
                if truth(args[0]) is True:
                    return flatten(args[1], seen, env)
                if truth(args[1]) is False:
                    return flatten(args[0], seen, env, True)
            if op in ("iff", "eq", "neq"):
                for i, arg in enumerate(args):
                    value = truth(arg)
                    if value is not None:
                        invert = value if op == "neq" else not value
                        return flatten(args[1 - i], seen, env, neg != invert)
            if op == "or" or (neg and op == "and"):
                rest = [a for a in args if truth(a) is not neg]
                if len(rest) == 1:
                    return flatten(rest[0], seen, env, neg)
            raw = render(node, env, seen)
            if neg:
                raw = f"not({raw})"
            return [[t.text for t in _lex_quint(raw)]]

        for name, d in defs.items():
            kind = d.get("qualifier", d["kind"])
            key = kind.removeprefix("pure")
            expr = d.get("expr", {})
            if key == "action":
                result["mandatory"][name] = mandatory(expr)
                if name == "step" and d["id"] in local:
                    dispatch(expr)
            if invariant(name):
                if key not in ("def", "val") or expr["kind"] == "lambda":
                    raise ValueError("unsupported invariant: " + name)
                if leaves is not None:
                    leaves[name] = flatten(expr, (d["id"],), {})
            if d["id"] not in local and key in (
                "def",
                "val",
                "action",
                "temporal",
                "var",
                "const",
                "type",
            ):
                if key == "action" and expr["kind"] == "lambda":
                    key = "parameterized"
                if expr:
                    body = [
                        t.text
                        for t in _lex_quint(
                            text(expr.get("expr", expr) if expr["kind"] == "lambda" else expr)
                        )
                    ]
                else:
                    body = [t.text for t in _lex_quint(text(d))][2:]
                    if "=" in body:
                        body = body[body.index("=") + 1 :]
                result[key][name] = body
        return {
            spans[str(d["id"])][1]["index"]: (d["qualifier"], d["name"])
            for d in modules[module]["declarations"]
            if d["kind"] == "def"
        }


def declarations(source: str, path: Path | None = None, leaves: Leaves | None = None) -> Decls:
    lexed = _lex_quint(source)
    tokens = [t.text for t in lexed]
    if tokens.count("module") != 1:
        raise ValueError("expected one Quint module")
    # Pathless callers inspect fragments that need not resolve or typecheck.
    result: Decls = {k: {} for k in _QUINT_DECL_START}
    result.update(parameterized={}, mandatory={}, dispatch={}, alternatives={})
    offsets = definition_offsets(path, tokens[1], source, result, leaves) if path else {}
    depth = 0
    starts: list[int] = []
    for i, t in enumerate(tokens):
        if depth == 1 and t in _QUINT_DECL_START and t != "nondet" and tokens[i - 1] != "pure":
            if t in ("val", "pure", "def", "action", "run", "temporal"):
                n = i + 1 + int(t == "pure")
                if path:
                    if offsets.get(lexed[n].offset) != ("".join(tokens[i:n]), tokens[n]):
                        continue
                    del offsets[lexed[n].offset]
                elif tokens[i - 1] in ("=", "=>", "else"):
                    continue
            starts.append(i)
        depth += int(t in ("(", "[", "{")) - int(t in (")", "]", "}"))
    if offsets:
        raise ValueError("unmatched Quint declarations")
    if not starts or depth:
        raise ValueError("invalid Quint module")
    for i, j in zip(starts, [*starts[1:], len(tokens) - 1], strict=True):
        if tokens[i] == "pure":
            i += 1
        body = tokens[i + 2 : j]
        if tokens[i] == "action" and body[:1] == ["("] and body[1:2] != [")"]:
            result["parameterized"][tokens[i + 1]] = body
            continue
        if body[-1:] == [";"]:
            body.pop()
        result[tokens[i]][tokens[i + 1]] = body[body.index("=") + 1 :] if "=" in body else body
    return result


def unwrap(ts: list[str]) -> list[str]:
    while ts and ts[0] == "(" and split(ts[1:], ")") == [ts[1:-1], []]:
        ts = ts[1:-1]
    return ts


def block(ts: list[str], names: tuple[str, ...]) -> bool:
    return len(ts) > 2 and ts[0] in names and ts[1] == "{" and split(ts[2:], "}") == [ts[2:-1], []]


FLIP = {"==": "!=", "!=": "==", ">=": "<", "<": ">=", "<=": ">", ">": "<="}
BUILTINS = set(
    [
        "true",
        "false",
        "not",
        "and",
        "or",
        "all",
        "any",
        "implies",
        "iff",
        "if",
        "else",
        "in",
        "Set",
        "List",
        "Map",
        "Tup",
        "Rec",
        "Bool",
        "Int",
        "Nat",
        "exists",
        "forall",
        "filter",
        "map",
        "fold",
        "union",
        "intersect",
        "subseteq",
        "exclude",
        "contains",
        "size",
        "length",
        "keys",
        "get",
        "head",
        "tail",
        "append",
        "concat",
        "indices",
        "range",
        "to",
        "powerset",
        "flatten",
        "tuples",
        "records",
        "lists",
        "maps",
        "oneOf",
        "match",
        "val",
        "def",
        "pure",
        "nondet",
        "action",
        "run",
        "type",
        "var",
        "const",
        "assume",
        "import",
        "export",
        "module",
        "temporal",
        "bool",
        "int",
        "str",
    ]
)


def polarity(ts: list[str]) -> tuple[list[str], bool]:
    ts = unwrap(ts)
    positive = True
    while ts[:2] == ["not", "("] and unwrap(ts[1:]) != ts[1:]:
        positive = not positive
        ts = unwrap(ts[1:])
    if any(len(split(ts, op)) > 1 for op in ("and", "or", "implies", "iff", "if", "else")):
        return ts, positive
    for op in ("!=", "<", ">"):
        sides = split(ts, op)
        if len(sides) == 2:
            return [*unwrap(sides[0]), FLIP[op], *unwrap(sides[1])], not positive
    return ts, positive


def constant(ts: list[str]) -> bool | None:
    ts = unwrap(ts)
    if ts in (["true"], ["false"]):
        return ts == ["true"]
    if ts[:2] == ["if", "("]:
        parts = split(ts[2:], ")")
        if len(parts) == 2:
            branches = split(parts[1], "else")
            cond = constant(parts[0])
            if len(branches) == 2 and cond is not None:
                return constant(branches[int(not cond)])
            if len(branches) == 2 and constant(branches[0]) == constant(branches[1]):
                return constant(branches[0])
    calls = split(ts, ".")
    last = calls[-1]
    if (
        len(calls) > 1
        and last
        and last[0] in ("or", "and", "iff", "implies")
        and unwrap(last[1:]) != last[1:]
    ):
        return constant(["(", *ts[: -len(last) - 1], ")", *last])
    for op in ("iff", "implies", "or", "and"):
        names = {"or": ("or", "any"), "and": ("and", "all")}.get(op, ())
        parts = split(ts[2:-1], ",") if block(ts, names) else split(ts, op)
        parts = [unwrap(p) for p in parts if p]
        if len(parts) < 2 and not block(ts, names):
            continue
        values = [constant(p) for p in parts]
        if op in ("iff", "implies"):
            if parts[0] == parts[-1]:
                return True
            if op == "implies" and (values[0] is False or values[-1] is True):
                return True
            return None
        target = op == "or"
        if target:
            comparisons = {
                (tuple(a), op, tuple(b))
                for p in parts
                for op in ("<", "==", ">")
                if len(pair := split(p, op)) == 2
                for a, b in [pair]
            }
            if any(
                (a, "<", b) in comparisons and (a, ">", b) in comparisons
                for a, op, b in comparisons
                if op == "=="
            ):
                return True
        normalized = [polarity(p) for p in parts]
        if target in values or any((p, not sign) in normalized for p, sign in normalized):
            return target
        return None if None in values else not target
    atom, sign = polarity(ts)
    if atom != ts:
        val = constant(atom)
        return None if val is None else val == sign
    eq = split(ts, "==")
    if len(eq) == 2:
        for left, right in (eq, eq[::-1]):
            left, right = unwrap(left), unwrap(right)
            if len(left) == 3 and re.fullmatch(r"[a-zA-Z_]\w*", left[0]):
                x, op, y = left
                if right == ["0"] and ((op == "-" and x == y) or (op == "*" and y == "0")):
                    return True
                if op == "+" and y == "0" and right == [x]:
                    return True
    for op in FLIP:
        sides = split(ts, op)
        if len(sides) == 2 and unwrap(sides[0]) == unwrap(sides[1]):
            return op in ("==", ">=", "<=")
    sides = split(ts, ".")
    if (
        len(sides) == 2
        and sides[0][:2] == ["Set", "("]
        and sides[0][-1:] == [")"]
        and sides[1] == ["contains", "(", *sides[0][2:-1], ")"]
    ):
        return True
    if len(sides) == 2 and sides[1] == ["in", "(", "Set", "(", *sides[0], ")", ")"]:
        return True
    return None


def trivial(ts: list[str]) -> bool:
    return constant(ts) is not None or not any(
        re.fullmatch(r"[a-zA-Z_]\w*", t) and t not in BUILTINS for t in ts
    )


def action_receiver(ts: list[str], ds: Decls) -> bool:
    chain = split(unwrap(ts), ".")
    for i, step in enumerate(chain):
        if i:
            if step[:2] != ["then", "("] or unwrap(step[1:]) == step[1:]:
                return False
            step = unwrap(step[1:])
        step = unwrap(step)
        if not step or step[0] not in (ds["action"] | ds["parameterized"]):
            return False
        if len(step) > 1 and (
            unwrap(step[1:]) == step[1:]
            or set(step[1:]) & {"if", "else", "any", "then", "fail", "expect", "'", "="}
        ):
            return False
    return True


def witnesses(ds: Decls, predicates: list[tuple[str, list[str]]] | None = None) -> list[str]:
    errors: list[str] = []
    for suffix in ("ReachableTest", "RejectTest"):
        if not any(n.endswith(suffix) for n in ds["run"]):
            errors.append("missing " + suffix)
    for name, body in ds["run"].items():
        body = unwrap(body)
        if name.endswith(("ReachableTest", "RejectTest")):
            terminal = split(body, ".")[-1]
            fail = name.endswith("RejectTest")
            valid = (
                terminal == ["fail", "(", ")"]
                if fail
                else (terminal[:2] == ["expect", "("] and unwrap(terminal[1:]) != terminal[1:])
            )
            if not valid or not action_receiver(body[: -len(terminal) - 1], ds):
                errors.append(("invalid fail: " if fail else "invalid expect: ") + name)
                continue
        for i in range(len(body) - 2):
            if body[i : i + 3] == [".", "expect", "("]:
                pred = split(body[i + 3 :], ")")[0]
                if predicates is not None:
                    predicates.append((name, pred))
                if trivial(pred):
                    errors.append("trivial expect: " + name)
    return errors


def quint_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in ("NODE_OPTIONS", "JAVA_TOOL_OPTIONS")}


def execute(argv: list[str]) -> str:
    proc = subprocess.run(argv, env=quint_env(), capture_output=True, text=True, timeout=180)
    if proc.returncode:
        raise ValueError(f"{argv[0]} {argv[1]} failed ({proc.returncode})")
    return proc.stdout


def verify(path: Path, inv: str, temporal: list[str], cfg: Table) -> list[str]:
    if not cfg["dual_check"]:
        return ["temporal requires TLC"] if temporal else []
    errors: list[str] = []
    for backend in ("apalache", "tlc"):
        args = [
            "quint",
            "verify",
            str(path.resolve()),
            f"--backend={backend}",
            f"--invariant={inv}",
            f"--max-steps={cfg['max_steps']}",
        ]
        if temporal and backend == "tlc":
            args.append("--temporal=" + ",".join(temporal))
        try:
            execute(args)
        except (ValueError, OSError, subprocess.TimeoutExpired):
            errors.append("dual-check failed: " + backend)
    return errors


def conjuncts(body: list[str]) -> list[list[str]]:
    """Fragment-only fallback; live audits flatten the resolved IR instead."""
    body = unwrap(body)
    if body[:1] == ["{"] and split(body[1:], "}") == [body[1:-1], []]:
        return conjuncts(body[1:-1])
    if any(len(split(body, op)) > 1 for op in ("or", "implies", "iff")):
        return [body]
    if block(body, ("and", "all")) or (body[:2] == ["and", "("] and unwrap(body[1:]) != body[1:]):
        return [leaf for p in split(body[2:-1], ",") if p for leaf in conjuncts(p)]
    parts = split(body, "and")
    if len(parts) == 1:
        method = split(body, ".")[-1]
        if (
            method[:2] == ["and", "("]
            and unwrap(method[1:]) != method[1:]
            and len(method) < len(body)
        ):
            return [*conjuncts(body[: -len(method) - 1]), *conjuncts(method[1:])]
        return parts
    return [leaf for p in parts for leaf in conjuncts(p)]


def sampler(source: str, ds: Decls) -> str:
    numbers = {-10000, -1000, -100, -10, -2, -1, 0, 1, 2, 10, 100, 1000, 10000}
    strings = {'""', '"__ss_other__"'}
    for tok in _lex_quint(source):
        if tok.kind == "literal":
            strings.add(tok.text)
        elif re.fullmatch(r"[0-9_]+|0x[0-9a-fA-F_]+", tok.text) and tok.text[0].isdigit():
            n = int(tok.text, 16 if tok.text.startswith("0x") else 10)
            numbers.update(x + d for x in (n, -n) for d in (-1, 0, 1))
    domains = {
        "int": ", ".join(map(str, sorted(numbers))),
        "bool": "false, true",
        "str": ", ".join(sorted(strings)),
    }
    if ds["const"]:
        raise ValueError("unsupported probe: unbound const")
    bindings: list[str] = []

    def pick(options: str) -> str:
        if len(bindings) >= 256:
            raise ValueError("unsupported probe: more than 256 sampled bindings")
        key = f"ssChoice{len(bindings)}"
        bindings.append(f"nondet {key} = oneOf(Set({options}))")
        return key

    def sample(ts: list[str], seen: tuple[str, ...] = ()) -> str:
        if len(ts) == 1:
            name = ts[0]
            if name in domains:
                return pick(domains[name])
            if name in ds["type"] and name not in seen:
                return sample(ds["type"][name], (*seen, name))
        arrow = split(ts, "->")
        if len(arrow) >= 2:
            value = ts[len(arrow[0]) + 1 :]
            items = [f"{sample(arrow[0], seen)} -> {sample(value, seen)}" for _ in range(4)]
            options = ["Map(" + ", ".join(items[:n]) + ")" for n in range(5)]
            if arrow[0] == ["str"] and 2 < len(strings) <= 18:
                options.append(
                    "Map("
                    + ", ".join(
                        f"{k} -> {sample(value, seen)}"
                        for k in sorted(strings)
                        if k not in ('""', '"__ss_other__"')
                    )
                    + ")"
                )
            return pick(", ".join(options))
        if ts[:2] in (["Set", "["], ["List", "["]) and ts[-1] == "]":
            items = [sample(ts[2:-1], seen) for _ in range(6)]
            return pick(", ".join(ts[0] + "(" + ", ".join(items[:n]) + ")" for n in range(7)))
        if ts and ts[0] in ("{", "("):
            fields: list[str] = []
            for f in split(ts[1:-1], ","):
                if not f:
                    continue
                if ts[0] == "(":
                    fields.append(sample(f, seen))
                elif f[1:2] == [":"]:
                    fields.append(f[0] + ": " + sample(f[2:], seen))
                else:
                    raise ValueError("unsupported record field")
            return ts[0] + ", ".join(fields) + ts[-1]
        raise ValueError("unsupported probe type: " + " ".join(ts))

    assignments = [f"{key}' = {sample(body[1:])}" for key, body in ds["var"].items()]
    if not assignments:
        raise ValueError("probe requires state variables")
    return (
        "action ssConjunctProbeInit = {\n"
        + "\n".join(bindings)
        + "\n all { "
        + ", ".join(assignments)
        + " } }"
    )


def temporary_model(path: Path, tmp: Path, source: str) -> Path:
    """Mirror only referenced Quint files; preserve relative import resolution."""
    path = path.resolve()
    root = next(
        (d for d in path.parents if (d / ".git").exists() or (d / "shadow-stack.toml").exists()),
        path.parent,
    )

    def mirror(file: Path, text: str) -> Path:
        target = tmp / file.relative_to(root)
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            tokens = _lex_quint(text)
            for i, t in enumerate(tokens):
                if t.text == "from" and tokens[i + 1].kind == "literal":
                    dep = file.parent / (
                        json.loads(tokens[i + 1].text).removesuffix(".qnt") + ".qnt"
                    )
                    if not dep.resolve().is_relative_to(root) or (
                        dep.absolute() != dep.resolve()
                        and any(d.is_symlink() for d in (dep, *dep.parents))
                    ):
                        raise ValueError("unsafe Quint import")
                    mirrored = mirror(dep.resolve(), dep.read_text())
                    # Quint 0.33 appends the extension even when explicitly supplied.
                    if json.loads(tokens[i + 1].text).endswith(".qnt"):
                        mirrored.with_suffix(".qnt.qnt").write_bytes(mirrored.read_bytes())
        return target

    return mirror(path, source)


def independent(
    path: Path,
    source: str,
    probe: str,
    parts: list[list[str]],
    index: int,
    cfg: Table,
    state: set[str] | None = None,
) -> bool:
    peers = [p for i, p in enumerate(parts) if i != index]
    # Only evaluate direct literal lookups on states where they are defined.
    # Indirect or computed partial operations still fail closed at runtime.
    guards: set[str] = set()
    if state is None:
        state = set(declarations(source)["var"])
    for pos, part in enumerate(parts):
        required: set[str] = set()
        equivalents: set[str] = set()
        if set(part) & {"if", "implies", "=>", "val", "def", "or"}:
            continue
        for i, t in enumerate(part):
            if t not in state:
                continue
            if (
                i
                and part[i - 1] == "/"
                and re.fullmatch(r"[A-Za-z_]\w*", t)
                and (i + 1 == len(part) or part[i + 1] in FLIP)
            ):
                required.add(f"{t} != 0")
                equivalents.update((f"0 != {t}", f"not({t} == 0)", f"not(0 == {t})"))
            if not re.fullmatch(r"[A-Za-z_]\w*", t) or (i and part[i - 1] == "."):
                continue
            if (
                part[i + 1 : i + 4] == [".", "get", "("]
                and part[i + 5 : i + 6] == [")"]
                and (part[i + 4].startswith('"') or part[i + 4].isdigit())
            ):
                key = part[i + 4]
                required.add(f"{t}.keys().contains({key})")
                equivalents.update(
                    (
                        f"{key}.in({t}.keys())",
                        f"in({key}, {t}.keys())",
                        f"contains({t}.keys(), {key})",
                    )
                )
            if (
                part[i + 1 : i + 2] == ["["]
                and part[i + 3 : i + 4] == ["]"]
                and part[i + 2].isdigit()
            ):
                idx = part[i + 2]
                required.add(f"{t}.length() > {idx}")
                equivalents.add(f"{idx} < {t}.length()")
                for bound in (str(int(idx) + 1), f"{idx} + 1"):
                    equivalents.update((f"{t}.length() >= {bound}", f"{bound} <= {t}.length()"))
        # Falsifying a domain guard short-circuits later dependent operands.
        # Keep unrelated peers, including peers that disable an implication.
        if pos > index and any(
            unwrap(parts[index]) == [token.text for token in _lex_quint(g)]
            for g in required | equivalents
        ):
            peers.remove(part)
        else:
            guards.update(required)
    others = " and ".join("(" + " ".join(p) + ")" for p in peers) or "true"
    condition = " and ".join([*sorted(guards), f"({others})"])
    predicate = f"val ssConjunctImplies = if ({condition}) ({' '.join(parts[index])}) else true"
    with tempfile.TemporaryDirectory() as tmp:
        model = temporary_model(
            path, Path(tmp), source[: module_end(source)] + "\n" + probe + "\n" + predicate + "\n}"
        )
        for seed in cfg["seeds"]:
            trace = Path(tmp) / f"{seed}.json"
            run = subprocess.run(
                [
                    "quint",
                    "run",
                    str(model),
                    "--backend=typescript",
                    "--init=ssConjunctProbeInit",
                    "--step=ssConjunctProbeInit",
                    "--max-steps=0",
                    f"--out-itf={trace}",
                    "--invariant=ssConjunctImplies",
                    f"--seed={seed}",
                    f"--max-samples={cfg['max_samples']}",
                ],
                env=quint_env(),
                capture_output=True,
                text=True,
                timeout=180,
            )
            if re.search(r"QNT507|QNT510", run.stdout + run.stderr):
                raise ValueError("undefined partial operation in probe: " + run.stderr[:500])
            if re.search(r"Runtime error|QNT\d+", run.stdout + run.stderr):
                raise ValueError("probe execution failed: " + run.stderr[:500])
            if (
                run.returncode == 1
                and re.search(r"^\[violation\] Found an issue\b", run.stdout, re.M)
                and trace.is_file()
            ):
                raw = json.loads(trace.read_text())
                data = cast(Table, raw)
                if (
                    isinstance(raw, dict)
                    and isinstance(data.get("#meta"), dict)
                    and cast(Table, data["#meta"]).get("status") == "violation"
                    and isinstance(data.get("states"), list)
                    and data["states"]
                    and isinstance(data["states"][0], dict)
                ):
                    return True
            if run.returncode:
                raise ValueError("probe execution failed: " + run.stderr[:500])
    return False


def audit(path: Path, cfg: Table) -> list[str]:
    path = path.resolve()
    source = path.read_text()
    leaves: Leaves = {}
    ds = declarations(source, path, leaves)
    predicates: list[tuple[str, list[str]]] = []
    errors = witnesses(ds, predicates)
    invs = {n: b for n, b in (ds["val"] | ds["def"]).items() if invariant(n)}
    if not invs:
        return [*errors, "missing invariant"]
    inv = " and ".join(invs)
    with tempfile.TemporaryDirectory() as tmp:
        model = temporary_model(path, Path(tmp), source)
        errors.extend(verify(model, ",".join(invs), list(ds["temporal"]), cfg))
        if errors:
            return errors
        output = execute(
            ["quint", "test", str(model), "--backend=typescript", f"--seed={cfg['seeds'][0]}"]
        )
        for name in ds["run"]:
            if name.endswith(("ReachableTest", "RejectTest")) and f"{name} passed" not in output:
                errors.append("unverified: " + name)
        errors.extend(action_coverage(path, source, ds, inv, cfg, model))
    probe = sampler(source, ds)
    for name, pred in predicates:
        if not independent(
            path,
            source,
            probe,
            [pred],
            0,
            cfg | {"max_samples": max(200, cfg["max_samples"])},
            set(ds["var"]),
        ):
            errors.append("trivial expect: " + name)
    if cfg["conjunct_mutation"]:
        # Named invariants can expand to identical probe obligations.
        outcomes: dict[tuple[tuple[tuple[str, ...], ...], int], bool] = {}
        for name, parts in leaves.items():
            clauses = tuple(map(tuple, parts))
            for index, part in enumerate(parts):
                expr = " ".join(part)
                dead = trivial(part) or parts.count(part) > 1
                if not dead:
                    key = (clauses, index)
                    if key not in outcomes:
                        outcomes[key] = independent(
                            path, source, probe, parts, index, cfg, set(ds["var"])
                        )
                    dead = not outcomes[key]
                if dead:
                    errors.append(f"dead-conjunct {name}[{index}]: {expr}")
    return errors


def action_coverage(
    path: Path, source: str, ds: Decls, inv: str, cfg: Table, model: Path | None = None
) -> list[str]:
    base = [
        "quint",
        "run",
        str(model or path),
        "--backend=typescript",
        f"--max-steps={cfg['max_steps']}",
        f"--max-samples={cfg['max_samples']}",
    ]
    unseen = set(ds["action"] | ds["parameterized"]) if cfg["witness_per_action"] else set[str]()
    for seed in cfg["seeds"]:
        with tempfile.TemporaryDirectory() as tmp:
            args = [*base, f"--seed={seed}", f"--invariant={inv}"]
            if unseen:
                args.extend(
                    [
                        "--mbt",
                        f"--out-itf={tmp}/trace_{{seq}}.json",
                        f"--n-traces={cfg['max_samples']}",
                    ]
                )
            if unseen and ds["dispatch"]:
                instrumented = source
                for start in sorted(map(int, ds["dispatch"]), reverse=True):
                    end = int(ds["dispatch"][str(start)][0])
                    instrumented = (
                        instrumented[:start]
                        + "any { "
                        + instrumented[start:end]
                        + " }"
                        + instrumented[end:]
                    )
                args[2] = str(temporary_model(path, Path(tmp) / "model", instrumented))
            execute(args)
            for trace in Path(tmp).glob("*.json"):
                states = json.loads(trace.read_text())["states"]
                for index, state in enumerate(states):
                    pending = [state["mbt::actionTaken"]]
                    if index == 1:
                        pending.append("step")
                    while pending:
                        fired = pending.pop()
                        if fired in unseen:
                            unseen.remove(fired)
                            pending.extend(
                                child
                                for child in ds["mandatory"].get(fired, [])
                                if child not in ds["alternatives"]
                            )
    return ["never-fired: " + name for name in sorted(unseen)]


def parser(sub: Any) -> None:
    p = sub.add_parser("quint-pack")
    p.add_argument("action", choices=["check"])
    p.add_argument("--spec")
    p.add_argument("--json", action="store_true")


def handle(args: argparse.Namespace, root: Path) -> int:
    cfg = load_config(root, Path(args.config).resolve() if args.config else None).sections["quint"]
    paths = (
        [args.spec]
        if args.spec is not None
        else sorted({str(p.relative_to(root)) for g in cfg["spec_globs"] for p in expand(root, g)})
    )
    results: dict[str, list[str]] = {}
    digests: dict[str, str] = {}
    for name in paths:
        try:
            digests[name] = hashlib.sha256(safe(root, name).read_bytes()).hexdigest()
            results[name] = audit(safe(root, name), cfg)
        except (OSError, ValueError, IndexError, KeyError, subprocess.TimeoutExpired) as e:
            results[name] = [str(e)]
    ok = bool(paths) and not any(results.values())
    sys.stdout.write(
        json.dumps(dict(**cfg, specs=results, sha256=digests, ok=ok), sort_keys=True) + "\n"
    )
    return int(not ok)


def register() -> None:
    from shadow_stack import conform

    registry.register_section(registry.SectionSpec("quint", settings, defaults))
    registry.register_section(registry.SectionSpec("conform", conform.rules, list, is_array=True))
    registry.register_command(registry.CommandSpec("quint-pack", parser, handle))
    registry.register_command(registry.CommandSpec("conform", conform.parser, conform.handle))
