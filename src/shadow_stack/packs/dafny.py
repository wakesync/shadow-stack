"""Independent Dafny lexical, audit and solver evidence."""

import csv
import re
import tempfile
from collections import Counter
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


def closure(root: Path, paths: set[Path]) -> None:
    done: set[Path] = set()
    active: set[Path] = set()

    def visit(p: Path) -> None:
        if p in active:
            raise ConfigError(f"include cycle:{p}")
        if p in done:
            return
        active.add(p)
        tokens = [t.text for t in dafny_vacuity.lex(p.read_text(encoding="utf-8"))]
        for i, t in enumerate(tokens):
            if t != "include":
                continue
            arg = tokens[i + 1] if i + 1 < len(tokens) else ""
            if not re.fullmatch(r'"[a-zA-Z0-9_./ -]+"', arg) or Path(arg[1:-1]).is_absolute():
                raise ConfigError("unsafe include:" + arg)
            target = (p.parent / arg[1:-1]).resolve(strict=True)
            if not target.is_relative_to(root.resolve()) or target not in paths:
                raise ConfigError("unmatched include:" + arg)
            visit(target)
        active.remove(p)
        done.add(p)

    for p in sorted(paths):
        visit(p)


def obligations(tokens: list[str]) -> tuple[int, Counter[tuple[str, str]]]:
    # Remove entire attributes, including nested collection expressions.
    plain: list[str] = []
    depth = 0
    for i, t in enumerate(tokens):
        if depth or tokens[i : i + 2] == ["{", ":"]:
            depth += int(t == "{") - int(t == "}")
        else:
            plain.append(t)
    if depth:
        raise ValueError("unbalanced attribute")
    tokens = plain
    starts = [
        i
        for i, t in enumerate(tokens)
        if t in {"lemma", "method", "function", "predicate", "constructor", "iterator"}
        and not (t == "method" and i and tokens[i - 1] in {"by", "function", "predicate"})
    ]
    expected: Counter[tuple[str, str]] = Counter()
    # Track scope at declaration sites. Attribute braces do not open a scope.
    stack: list[str] = []
    scopes: dict[int, str] = {}
    pending = ""
    constrained = False
    members = {
        "twostate",
        "@",
        "abstract",
        "protected",
        "inductive",
        "type",
        "}",
        "lemma",
        "method",
        "function",
        "predicate",
        "constructor",
        "ghost",
        "static",
        "const",
        "var",
        "least",
        "greatest",
        "opaque",
    }
    for j, t in enumerate(tokens):
        if t in {"module", "class", "trait", "datatype", "codatatype", "newtype"}:
            k = j + 1
            pending = tokens[k] if k < len(tokens) else ""
            while t == "module" and k + 2 < len(tokens) and tokens[k + 1] == ".":
                pending += "." + tokens[k + 2]
                k += 2
            constrained = t == "newtype"
        elif constrained and t not in {"}", "var"} and t in members:
            # A bodyless newtype must not capture the next declaration.
            pending = ""
        elif t == "{":
            # A newtype predicate or witness can contain set literals before its members.
            if (
                pending
                and constrained
                and j + 1 < len(tokens)
                and tokens[j + 1] not in (members - {"var"})
            ):
                stack.append("")
            else:
                stack.append(pending)
                pending = ""
        elif t == "}" and stack:
            stack.pop()
        scopes[j] = "".join(x + "." for x in stack if x)
    for k, i in enumerate(starts):
        body = tokens[i + 1 : starts[k + 1] if k + 1 < len(starts) else None]
        name = body[0] if body else ""
        if tokens[i] == "constructor" and name == "(":
            name = "_ctor"
        qualified = scopes[i] + name
        if tokens[i] == "lemma" and i and tokens[i - 1] in {"greatest", "least"}:
            qualified += "#"
        if tokens[i] in {"function", "predicate"}:
            for j in range(len(body) - 1):
                if body[j : j + 2] == ["by", "method"]:
                    expected[qualified, "correctness"] += 1
                    body = body[:j]
                    break
            if not ({"ensures", "decreases"}.intersection(body) or name in body[1:]):
                continue
            kind = "well-formedness"
        else:
            kind = "correctness"
        expected[qualified, kind] += 1
    return len(starts), expected


def accounted(log: Path, expected: Counter[tuple[str, str]], verified: int | None) -> bool:
    actual: Counter[tuple[str, str]] = Counter()
    with log.open(newline="", encoding="utf-8-sig") as f:
        rows = csv.DictReader(f)
        if not rows.fieldnames or rows.fieldnames[:2] != [
            "TestResult.DisplayName",
            "TestResult.Outcome",
        ]:
            return False
        for row in rows:
            if row["TestResult.Outcome"] != "Passed":
                return False
            name, _, kind = row["TestResult.DisplayName"].partition(" (")
            actual[name, kind.rstrip(")")] += 1
    return actual >= expected and actual.total() == verified


def inspect(root: Path, path: Path, c: Table) -> Table:
    text = path.read_text(encoding="utf-8")
    name = path.relative_to(root).as_posix()
    errors: list[str] = []
    tokens = [t.text for t in dafny_vacuity.lex(text)]
    count, expected = obligations(tokens)
    if "expect" in tokens:
        errors.append("expect")
    if any(tokens[i : i + 3] == ["{", ":", "axiom"] for i in range(len(tokens))):
        errors.append("axiom-attribute")
    for i in range(len(tokens)):
        if (
            tokens[i : i + 3] == ["{", ":", "extern"]
            or tokens[i : i + 2] == ["@", "Extern"]
            or tokens[i] == "@Extern"
        ):
            errors.append("extern")
        if tokens[i : i + 2] == ["witness", "*"]:
            errors.append("witness *")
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
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "results.csv"
            err, out = run(root, c, [*cmd, "--log-format", f"csv;LogFileName={log}", "./" + name])
            m = re.fullmatch(
                r"Dafny program verifier finished with (\d+) verified, 0 errors(?:\s+Results File: "
                + re.escape(str(log))
                + r")?",
                out,
            )
            verified = int(m[1]) if m else None
            complete = bool(m and log.is_file() and accounted(log, expected, verified))
        issue = re.search(r"unknown|timed? out|timeout|inconclusive", out, re.I)
        status = (
            err or (issue[0] if issue else "unparseable")
            if not m
            else err or ("passed" if complete else "count-mismatch")
        )
        if status != "passed":
            errors.append(f"{seed}:{status}")
        outcomes.add((status, verified))
        runs.append(dict(seed=seed or None, status=status, verified=verified))
    if len(outcomes) > 1:
        errors.append("stability-drift")
    return dict(file=name, declared=count, audit=audit, runs=runs, findings=errors)


def check_files(root: Path, c: Table) -> Table:
    root = root.resolve()
    parse(c, root)
    paths: set[Path] = set()
    errors: list[str] = []
    files: list[Table] = []
    for pattern in c["spec_globs"]:
        matches = list(root.glob(pattern))
        if not matches:
            errors.append("no-spec:" + pattern)
        for p in matches:
            paths.add(local(root, p.relative_to(root).as_posix()).resolve(strict=True))
    closure(root, paths)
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


def check(root: Path, c: Table) -> Table:
    try:
        return check_files(root, c)
    except (
        ValueError,
        OSError,
        RuntimeError,
        csv.Error,
        TypeError,
        AttributeError,
        KeyError,
    ) as exc:
        return {"findings": [str(exc)]}
