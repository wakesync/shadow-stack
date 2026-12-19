"""Independent Dafny lexical, audit and solver evidence."""

import re
from pathlib import Path

from shadow_stack import dafny_vacuity
from shadow_stack.config import ConfigError
from shadow_stack.extensions.proof_packs import Table, local, run, validate


def register() -> None:
    """Registered by proof_packs."""


def defaults() -> Table:
    return dict(
        spec_globs=["specs/**/*.dfy"],
        solver_audit=True,
        resource_limit=2000000,
        stability_reruns=0,
        timeout_seconds=300.0,
        run_static_precheck=True,
    )


def parse(raw: Table, root: Path) -> Table:
    c = validate(raw, defaults())
    for pattern in c["spec_globs"]:
        local(root, pattern)
        if not pattern.endswith(".dfy"):
            raise ConfigError("expected .dfy pattern")
    return c


def inspect(root: Path, path: Path, c: Table) -> Table:
    text = path.read_text(encoding="utf8")
    name = path.relative_to(root).as_posix()
    errors: list[str] = []
    tokens = [t.text for t in dafny_vacuity.lex(text)]
    count = sum(
        t in ("lemma", "method", "function", "predicate", "constructor")
        and not (t == "method" and i and tokens[i - 1] in ("by", "function", "predicate"))
        for i, t in enumerate(tokens)
    )
    if not count:
        errors.append("no-declarations")
    if c["run_static_precheck"]:
        errors.extend(f"{rule}:{line}" for rule, line in dafny_vacuity.scan(text))
    audit = "disabled"
    if c["solver_audit"]:
        err, out = run(root, c, ["dafny", "audit", "./" + name])
        audit = (
            "passed"
            if not err
            and re.fullmatch(
                r"Dafny auditor completed with 0 findings(?:\s+Dafny program verifier did not attempt verification)?",
                out,
            )
            else "failed"
        )
        if audit == "failed":
            errors.append("solver-audit:" + (err or "unclean"))
    runs: list[Table] = []
    outcomes: set[tuple[str, int | None]] = set()
    for seed in range(c["stability_reruns"] + 1):
        cmd = ["dafny", "verify", "--allow-axioms:false", f"--resource-limit:{c['resource_limit']}"]
        if seed:
            cmd += ["--boogie", f"/randomSeed:{seed}"]
        err, out = run(root, c, [*cmd, "./" + name])
        m = re.fullmatch(r"Dafny program verifier finished with (\d+) verified, 0 errors", out)
        verified = int(m[1]) if m else None
        issue = re.search(r"unknown|timed? out|timeout|inconclusive", out, re.I)
        status = (
            err or (issue[0] if issue else "unparseable")
            if not m
            else err or ("passed" if verified == count else "count-mismatch")
        )
        if status != "passed":
            errors.append(f"{seed}:{status}")
        outcomes.add((status, verified))
        runs.append(dict(seed=seed or None, status=status, verified=verified))
    if len(outcomes) > 1:
        errors.append("stability-drift")
    return dict(file=name, declared=count, audit=audit, runs=runs, findings=errors)


def check(root: Path, c: Table) -> Table:
    parse(c, root)
    paths: set[Path] = set()
    errors: list[str] = []
    files: list[Table] = []
    for pattern in c["spec_globs"]:
        matches = list(root.glob(pattern))
        if not matches:
            errors.append("no-spec:" + pattern)
        for p in matches:
            paths.add(local(root, p.relative_to(root).as_posix()))
    for path in sorted(paths):
        row = inspect(root, path, c)
        files.append(row)
        errors.extend(f"{row['file']}:{e}" for e in row["findings"])
    return dict(
        resource_limit=c["resource_limit"],
        stability_reruns=c["stability_reruns"],
        files=files,
        findings=errors,
    )
