"""Bounded Quint evidence and legacy vacuity checks."""

import argparse
import hashlib
import json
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
        prefix = t in ("and", "or") and tokens[i + 1 : i + 2] == ["{"]
        if depth == 0 and t == separator and not prefix:
            parts.append([])
            continue
        depth += int(t in ("(", "[", "{")) - int(t in (")", "]", "}"))
        parts[-1].append(t)
    return parts


def declarations(source: str) -> Decls:
    tokens = [t.text for t in _lex_quint(source)]
    if tokens.count("module") != 1:
        raise ValueError("expected one Quint module")
    result: Decls = {k: {} for k in _QUINT_DECL_START}
    depth = 0
    starts: list[int] = []
    local_chain = False
    for i, t in enumerate(tokens):
        if depth == 1 and t in _QUINT_DECL_START:
            if t == "nondet" or (
                t in ("val", "def", "pure")
                and (tokens[i - 1] in ("=", "=>", "else") or local_chain)
            ):
                local_chain = True
                continue
            starts.append(i)
            local_chain = False
        # Adjacent operands (or a semicolon and an operand) start the
        # continuation after a local RHS. Ignore nested argument lists.
        if depth == 1 and local_chain:
            prev = tokens[i - 1]
            operators = {
                "and",
                "or",
                "implies",
                "iff",
                "else",
                "if",
                "not",
                "val",
                "def",
                "pure",
                "nondet",
            }
            if (
                prev not in operators
                and t not in operators
                and (prev[-1].isalnum() or prev[-1] in ')]};"_')
                and (t[0].isalnum() or t[0] in '_"')
            ):
                local_chain = False
        depth += int(t in ("(", "[", "{")) - int(t in (")", "]", "}"))
    if not starts or depth:
        raise ValueError("invalid Quint module")
    for i, j in zip(starts, [*starts[1:], len(tokens) - 1], strict=True):
        body = tokens[i + 2 : j]
        if tokens[i] == "action" and body[:1] == ["("] and body[1:2] != [")"]:
            continue
        if tokens[i] == "pure":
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
        normalized = [polarity(p) for p in parts]
        if target in values or any((p, not sign) in normalized for p, sign in normalized):
            return target
        return None if None in values else not target
    atom, sign = polarity(ts)
    if atom != ts:
        val = constant(atom)
        return None if val is None else val == sign
    for op in FLIP:
        sides = split(ts, op)
        if len(sides) == 2 and unwrap(sides[0]) == unwrap(sides[1]):
            return op in ("==", ">=", "<=")
    sides = split(ts, ".")
    if len(sides) == 2 and sides[1] == ["in", "(", "Set", "(", *sides[0], ")", ")"]:
        return True
    return None


def trivial(ts: list[str]) -> bool:
    return constant(ts) is not None or not any(
        re.fullmatch(r"[a-zA-Z_]\w*", t) and t not in BUILTINS for t in ts
    )


def witnesses(ds: Decls) -> list[str]:
    errors: list[str] = []
    for suffix in ("ReachableTest", "RejectTest"):
        if not any(n.endswith(suffix) for n in ds["run"]):
            errors.append("missing " + suffix)
    for name, body in ds["run"].items():
        found = False
        for i in range(len(body) - 2):
            if name.endswith("RejectTest") and body[i : i + 4] == [".", "fail", "(", ")"]:
                found = True
            if body[i : i + 3] == [".", "expect", "("]:
                found = True
                if trivial(split(body[i + 3 :], ")")[0]):
                    errors.append("trivial expect: " + name)
        if not found and name.endswith(("ReachableTest", "RejectTest")):
            errors.append("missing expect: " + name)
    return errors


def execute(argv: list[str]) -> str:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=180)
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
            str(path),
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
    body = unwrap(body)
    if any(len(split(body, op)) > 1 for op in ("or", "implies", "iff")):
        return [body]
    if block(body, ("and", "all")):
        return [p for p in split(body[2:-1], ",") if p]
    return split(body, "and")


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
    bindings: list[str] = []

    def pick(options: str) -> str:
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
        if len(arrow) == 2:
            return pick(f"Map(), Map({sample(arrow[0], seen)} -> {sample(arrow[1], seen)})")
        if ts[:2] in (["Set", "["], ["List", "["]) and ts[-1] == "]":
            item = sample(ts[2:-1], seen)
            return pick(f"{ts[0]}(), {ts[0]}({item}), {ts[0]}({item}, {sample(ts[2:-1], seen)})")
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


def independent(
    path: Path, source: str, probe: str, parts: list[list[str]], index: int, cfg: Table
) -> bool:
    others = (
        " and ".join("(" + " ".join(p) + ")" for i, p in enumerate(parts) if i != index) or "true"
    )
    predicate = f"val ssConjunctImplies = ({others}) implies ({' '.join(parts[index])})"
    with tempfile.TemporaryDirectory() as tmp:
        model = Path(tmp) / path.name
        model.write_text(source[: module_end(source)] + "\n" + probe + "\n" + predicate + "\n}")
        for seed in cfg["seeds"]:
            run = subprocess.run(
                [
                    "quint",
                    "run",
                    str(model),
                    "--backend=typescript",
                    "--init=ssConjunctProbeInit",
                    "--step=ssConjunctProbeInit",
                    "--max-steps=0",
                    "--invariant=ssConjunctImplies",
                    f"--seed={seed}",
                    f"--max-samples={cfg['max_samples']}",
                ],
                capture_output=True,
                text=True,
                timeout=180,
            )
            if (
                run.returncode == 1
                and "[violation]" in run.stdout
                and "Invariant violated" in run.stderr
            ):
                return True
            if run.returncode:
                raise ValueError("probe execution failed: " + run.stderr[:500])
    return False


def audit(path: Path, cfg: Table) -> list[str]:
    source = path.read_text()
    ds = declarations(source)
    errors = witnesses(ds)
    invs = {n: b for n, b in ds["val"].items() if invariant(n)}
    if not invs:
        return [*errors, "missing invariant"]
    inv = " and ".join(invs)
    errors.extend(verify(path, ",".join(invs), list(ds["temporal"]), cfg))
    if errors:
        return errors
    output = execute(
        ["quint", "test", str(path), "--backend=typescript", f"--seed={cfg['seeds'][0]}"]
    )
    for name in ds["run"]:
        if name.endswith(("ReachableTest", "RejectTest")) and f"{name} passed" not in output:
            errors.append("unverified: " + name)
    base = [
        "quint",
        "run",
        str(path),
        "--backend=typescript",
        f"--max-steps={cfg['max_steps']}",
        f"--max-samples={cfg['max_samples']}",
    ]
    unseen = set(ds["action"]) if cfg["witness_per_action"] else set[str]()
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
            execute(args)
            for trace in Path(tmp).glob("*.json"):
                states = json.loads(trace.read_text())["states"]
                if len(states) > 1:
                    unseen.discard("step")
                for state in states:
                    taken = state["mbt::actionTaken"]
                    unseen.discard(taken)
                    # MBT reports the dispatcher for a direct alias, not its target.
                    alias = ds["action"].get(taken, [])
                    if len(alias) == 1:
                        unseen.discard(alias[0])
    errors.extend("never-fired: " + name for name in sorted(unseen))
    if cfg["conjunct_mutation"]:
        probe = sampler(source, ds)
        for name, body in invs.items():
            parts = conjuncts(body)
            for index, part in enumerate(parts):
                expr = " ".join(part)
                dead = trivial(part) or parts.count(part) > 1
                if not dead:
                    dead = not independent(path, source, probe, parts, index, cfg)
                if dead:
                    errors.append(f"dead-conjunct {name}[{index}]: {expr}")
    return errors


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
