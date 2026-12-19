"""Bounded Quint evidence and legacy vacuity checks."""

import argparse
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
        or not name.strip()
        or "\\" in name
        or PureWindowsPath(name).anchor
        or ".." in Path(name).parts
        or "\x00" in name
        or not (root / name).resolve().is_relative_to(root.resolve())
    ):
        raise ConfigError(f"unsafe path: {name}")
    return root / name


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
    for t in tokens:
        if depth == 0 and t == separator:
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
    for i, t in enumerate(tokens):
        if depth == 1 and t in _QUINT_DECL_START:
            starts.append(i)
        depth += int(t in ("(", "[", "{")) - int(t in (")", "]", "}"))
    if not starts or depth:
        raise ValueError("invalid Quint module")
    for i, j in zip(starts, [*starts[1:], len(tokens) - 1], strict=True):
        body = tokens[i + 2 : j]
        result[tokens[i]][tokens[i + 1]] = body[body.index("=") + 1 :] if "=" in body else body
    return result


def unwrap(ts: list[str]) -> list[str]:
    while ts and ts[0] == "(" and split(ts[1:], ")") == [ts[1:-1], []]:
        ts = ts[1:-1]
    return ts


def trivial(ts: list[str]) -> bool:
    ts = unwrap(ts)
    if not any(
        re.fullmatch(r"[a-zA-Z_]\w*", t) and t not in {"true", "false", "not", "and", "or"}
        for t in ts
    ):
        return True
    for op in ["==", ">=", "<=", "!="]:
        sides = split(ts, op)
        if len(sides) == 2 and unwrap(sides[0]) == unwrap(sides[1]):
            return True
    alternatives = split(ts, "or")
    if ts[:2] == ["or", "{"]:
        alternatives = split(ts[2:-1], ",")
    return any(unwrap(p) in (["true"], ["not", "(", "false", ")"]) for p in alternatives)


def witnesses(ds: Decls) -> list[str]:
    errors: list[str] = []
    for suffix in ("ReachableTest", "RejectTest"):
        if not any(n.endswith(suffix) for n in ds["run"]):
            errors.append("missing " + suffix)
    for name, body in ds["run"].items():
        found = False
        for i in range(len(body) - 2):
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
    if body[:2] in (["and", "{"], ["all", "{"]) and body[-1:] == ["}"]:
        return [p for p in split(body[2:-1], ",") if p]
    return split(body, "and")


def audit(path: Path, cfg: Table) -> list[str]:
    ds = declarations(path.read_text())
    errors = witnesses(ds)
    invs = {n: b for n, b in ds["val"].items() if n.lower().startswith("inv")}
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
        for name, body in invs.items():
            parts = conjuncts(body)
            for index, part in enumerate(parts):
                expr = " ".join(part)
                dead = trivial(part) or parts.count(part) > 1
                if not dead:
                    mutant = " and ".join(
                        f"not({expr})" if i == index else f"({' '.join(other)})"
                        for i, other in enumerate(parts)
                    )
                    for seed in cfg["seeds"]:
                        run = subprocess.run(
                            [*base, f"--seed={seed}", f"--invariant={mutant}"],
                            capture_output=True,
                            text=True,
                            timeout=180,
                        )
                        if (
                            run.returncode
                            and "[violation]" in run.stdout
                            and "Invariant violated" in run.stderr
                        ):
                            break
                        if run.returncode:
                            raise ValueError("mutation execution failed: " + expr)
                    else:
                        dead = True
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
        if args.spec
        else sorted({str(p.relative_to(root)) for g in cfg["spec_globs"] for p in root.glob(g)})
    )
    results: dict[str, list[str]] = {}
    for name in paths:
        try:
            results[name] = audit(safe(root, name), cfg)
        except (OSError, ValueError, IndexError, KeyError, subprocess.TimeoutExpired) as e:
            results[name] = [str(e)]
    ok = bool(paths) and not any(results.values())
    sys.stdout.write(json.dumps(dict(**cfg, specs=results, ok=ok), sort_keys=True) + "\n")
    return int(not ok)


def register() -> None:
    from shadow_stack import conform

    registry.register_section(registry.SectionSpec("quint", settings, defaults))
    registry.register_section(registry.SectionSpec("conform", conform.rules, list, is_array=True))
    registry.register_command(registry.CommandSpec("quint-pack", parser, handle))
    registry.register_command(registry.CommandSpec("conform", conform.parser, conform.handle))
