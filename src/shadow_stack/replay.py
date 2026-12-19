"""Language-agnostic ITF trace replay, mutant verification, and log-trace checking.

Core rule: "a check you have never seen fail proves nothing."
For every configured ITF replay adapter:
1. Validate every matched ITF trace is structurally non-empty (states list >= 1).
2. Run the adapter on baseline code: must exit 0.
3. Prove each configured mutant fails on at least one trace. Strict adapters
   report the responsible invariant in a versioned stdout JSON line.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Never, cast

from shadow_stack.cache import expand_input_globs
from shadow_stack.config import GateVerdict, LogCheckerConfig, ReplayAdapterConfig, ReplayConfig

KillStatus = Literal["KILLED", "SURVIVED", "WRONG_KILL", "INFRA_FAIL", "INCONCLUSIVE"]


@dataclass(frozen=True)
class MutantResult:
    mutant: str
    status: KillStatus
    killed_by: str | None
    expected_kills: tuple[str, ...]
    phase: str | None
    step: int | None
    timed_out: bool
    exit_code: int
    trace: str


@dataclass(frozen=True)
class ReplayOutcome:
    """Structured result for one trace-replay adapter or log checker."""

    name: str
    kind: str
    verdict: GateVerdict
    files_checked: int
    mutant_checked: bool
    mutant_killed: bool
    message: str
    mutant_results: tuple[MutantResult, ...] = ()
    warnings: tuple[str, ...] = ()
    seen_actions: tuple[str, ...] = ()
    declared_actions: tuple[str, ...] = ()
    missing_actions: tuple[str, ...] = ()
    undeclared_actions: tuple[str, ...] = ()


def validate_itf_trace(trace_path: Path, *, seen: set[str] | None = None) -> tuple[bool, str]:
    """Validate that a file is a non-empty Quint ITF JSON trace."""
    try:
        data: Any = json.loads(trace_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        return False, f"Invalid JSON trace {trace_path.name}: {exc}"
    if not isinstance(data, dict):
        return False, f"ITF trace {trace_path.name} root must be an object"
    data_dict = cast(dict[str, Any], data)
    states = data_dict.get("states")
    if not isinstance(states, list) or len(cast(list[Any], states)) == 0:
        return False, f"ITF trace {trace_path.name} has empty or missing 'states' array"
    if seen is not None:
        for state in cast(list[Any], states):
            if not isinstance(state, dict):
                continue
            fields = cast(dict[str, Any], state)
            meta = fields.get("#meta")
            actions = [
                fields.get("mbt::actionTaken"),
                cast(dict[str, Any], meta).get("action") if isinstance(meta, dict) else None,
                fields.get("action_taken"),
                fields.get("event"),
            ]
            for action in actions:
                if isinstance(action, str) and action.strip():
                    seen.add(action.strip())
                    break
    return True, f"{len(cast(list[Any], states))} states"


def _run_cmd(
    cmd: list[str],
    cwd: Path,
    timeout_seconds: float,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, bool, str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        return proc.returncode, False, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, True, "", f"Command exceeded timeout ({timeout_seconds}s)"
    except OSError as exc:
        return 127, False, "", str(exc)


def _reject_number(value: str) -> Never:
    raise ValueError(value)


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        _reject_number(value)
    return number


def _verdict(stdout: str, mutant: str, root: Path, rel: str) -> dict[str, Any]:
    """Only the last tagged stdout object is authoritative. Ignore ordinary logs."""
    for raw_line in reversed(stdout.split("\n")):
        line = raw_line.rstrip("\r")
        try:
            obj: Any = json.loads(line, parse_constant=_reject_number, parse_float=_finite_float)
        except (ValueError, RecursionError):
            if line.lstrip().startswith("{") and '"ss_verdict"' in line:
                return {}
            continue
        if not isinstance(obj, dict) or "ss_verdict" not in obj:
            continue
        record = cast(dict[str, Any], obj)
        trace = record.get("trace")
        if (
            type(record["ss_verdict"]) is int
            and record["ss_verdict"] == 1
            and record.get("phase") in ("setup", "verdict")
            and record.get("mutant") == mutant
            and isinstance(trace, str)
            and trace.strip()
            and type(record.get("step")) is int
            and record["step"] >= 0
            and type(record.get("timed_out")) is bool
            and "killed_by" in record
            and isinstance(record["killed_by"], str | None)
        ):
            try:
                return record if (root / trace).resolve() == (root / rel).resolve() else {}
            except (OSError, ValueError, RuntimeError):
                return {}
        return {}
    return {}


def _run_mutant(root: Path, adapter: ReplayAdapterConfig, mutant: str, rel: str) -> MutantResult:
    expected = adapter.expected_kills.get(mutant, ())
    typed = adapter.strict_kills or bool(adapter.expected_kills)
    rc, hung, stdout, _ = _run_cmd(
        [*adapter.command, rel], root, adapter.timeout_seconds, {adapter.mutant_env_var: mutant}
    )
    record = _verdict(stdout, mutant, root, rel)
    phase = record.get("phase")
    killer = record.get("killed_by")
    reported_timeout = bool(record.get("timed_out", False))
    allowed = next((name for name in expected if name.lower() == "timeout"), None)
    status: KillStatus
    if phase == "setup" or rc == 127:
        status = "INFRA_FAIL"
    elif hung:
        status = "KILLED" if allowed else "INFRA_FAIL"
        killer = allowed or "timeout"
    elif rc == 0:
        status = "SURVIVED"
    elif rc < 0:
        status = "INCONCLUSIVE"
    elif not typed:
        status = "KILLED"
    elif not record:
        status = "INCONCLUSIVE"
    elif reported_timeout:
        status = "KILLED" if allowed else "INFRA_FAIL"
        killer = allowed or "timeout"
    elif not killer or killer != killer.strip() or killer.lower() == "timeout":
        status = "INCONCLUSIVE"
    elif expected and killer not in expected:
        status = "WRONG_KILL"
    else:
        status = "KILLED"
    return MutantResult(
        mutant,
        status,
        killer,
        expected,
        phase,
        record.get("step"),
        hung or reported_timeout,
        rc,
        rel,
    )


def run_adapter(
    root: Path,
    adapter: ReplayAdapterConfig,
    *,
    verify_mutant: bool = True,
) -> ReplayOutcome:
    """Run one ITF trace replay adapter and its mutant-kill proof."""
    traces = expand_input_globs(root, (adapter.trace_glob,))
    if not traces:
        return ReplayOutcome(
            name=adapter.name,
            kind="itf-replay",
            verdict="INFRA_FAIL",
            files_checked=0,
            mutant_checked=False,
            mutant_killed=False,
            message=f"No ITF traces matched '{adapter.trace_glob}' (fail-closed)",
        )

    seen: set[str] = set()
    for rel in traces:
        ok, detail = validate_itf_trace(root / rel, seen=seen)
        if not ok:
            return ReplayOutcome(
                name=adapter.name,
                kind="itf-replay",
                verdict="INFRA_FAIL",
                files_checked=len(traces),
                mutant_checked=False,
                mutant_killed=False,
                message=detail,
            )

    for rel in traces:
        cmd = [*adapter.command, rel]
        rc, timed_out, stdout, stderr = _run_cmd(cmd, root, adapter.timeout_seconds)
        if timed_out or rc == 127:
            return ReplayOutcome(
                name=adapter.name,
                kind="itf-replay",
                verdict="INFRA_FAIL",
                files_checked=len(traces),
                mutant_checked=False,
                mutant_killed=False,
                message=f"Baseline replay infra failure on {rel}: {stderr.strip()}",
            )
        if rc != 0:
            detail = (stderr.strip() or stdout.strip() or f"exit {rc}")[:240]
            return ReplayOutcome(
                name=adapter.name,
                kind="itf-replay",
                verdict="FAILED",
                files_checked=len(traces),
                mutant_checked=False,
                mutant_killed=False,
                message=f"Baseline replay failed on {rel}: {detail}",
            )

    declared = adapter.declared_actions
    missing = tuple(sorted(set(declared) - seen))
    extra = tuple(sorted(seen.difference(declared))) if declared else ()
    warnings: list[str] = []
    if adapter.strict_kills and not adapter.expected_kills:
        warnings.append("unconstrained_kill")
    if extra:
        warnings.append("undeclared_action")
    results: list[MutantResult] = []
    if verify_mutant and adapter.require_mutant_fail:
        if not adapter.strict_kills and not adapter.expected_kills:
            warnings.append("legacy_kill_semantics")
        priority = {"SURVIVED": 0, "INCONCLUSIVE": 1, "WRONG_KILL": 2}
        for mutant in tuple(adapter.expected_kills) or (adapter.mutant_env_value,):
            best: MutantResult | None = None
            for rel in traces:
                result = _run_mutant(root, adapter, mutant, rel)
                if result.status in ("KILLED", "INFRA_FAIL"):
                    best = result
                    break
                if best is None or priority[result.status] > priority[best.status]:
                    best = result
            assert best is not None  # Empty trace sets fail before baseline replay.
            results.append(best)

    killed = bool(results) and all(r.status == "KILLED" for r in results)
    verdict: GateVerdict = "PASSED"
    if any(r.status == "INFRA_FAIL" for r in results):
        verdict = "INFRA_FAIL"
        message = "Mutant replay infra failure"
    elif results and not killed:
        verdict = "FAILED"
        failed = next(r for r in results if r.status != "KILLED")
        message = (
            f"Mutant survived ({adapter.mutant_env_var}={failed.mutant} exited 0): replay check is vacuous"
            if failed.status == "SURVIVED"
            else "Mutant attribution failed"
        )
    elif killed:
        message = f"Baseline passed and mutant killed across {len(traces)} trace(s)"
    else:
        message = f"Baseline replay passed ({len(traces)} trace(s))"
    if missing:
        if verdict == "PASSED":
            verdict = "FAILED"
        message += "; missing_witness"
    for r in results:
        message += (
            f"; {r.mutant}: {r.status} killed_by={r.killed_by!r} trace={r.trace!r} step={r.step}"
        )
    if warnings:
        message += f"; warnings={','.join(warnings)}"
    message += (
        f"; seen_actions={sorted(seen)!r} declared_actions={list(declared)!r}"
        f" missing_actions={list(missing)!r} undeclared_actions={list(extra)!r}"
    )
    return ReplayOutcome(
        name=adapter.name,
        kind="itf-replay",
        verdict=verdict,
        files_checked=len(traces),
        mutant_checked=bool(results),
        mutant_killed=killed,
        message=message,
        mutant_results=tuple(results),
        warnings=tuple(warnings),
        seen_actions=tuple(sorted(seen)),
        declared_actions=declared,
        missing_actions=missing,
        undeclared_actions=extra,
    )


def run_log_checker(root: Path, checker: LogCheckerConfig) -> ReplayOutcome:
    """Run one production log/receipt invariant checker."""
    # Receipts and run logs commonly live under .runs/ or .flows/; only skip
    # version-control and dependency directories when expanding log globs.
    logs = expand_input_globs(
        root,
        (checker.log_glob,),
        skip_dirs=frozenset({".git", "__pycache__", "node_modules"}),
    )
    if not logs:
        if checker.allow_empty_logs:
            return ReplayOutcome(
                name=checker.name,
                kind="log-checker",
                verdict="PASSED",
                files_checked=0,
                mutant_checked=False,
                mutant_killed=False,
                message=f"No logs matched '{checker.log_glob}' (allow_empty_logs=true)",
            )
        return ReplayOutcome(
            name=checker.name,
            kind="log-checker",
            verdict="INFRA_FAIL",
            files_checked=0,
            mutant_checked=False,
            mutant_killed=False,
            message=f"No logs matched '{checker.log_glob}' (fail-closed)",
        )

    cmd = [*checker.command, *logs]
    rc, timed_out, stdout, stderr = _run_cmd(cmd, root, checker.timeout_seconds)
    if timed_out or rc == 127:
        return ReplayOutcome(
            name=checker.name,
            kind="log-checker",
            verdict="INFRA_FAIL",
            files_checked=len(logs),
            mutant_checked=False,
            mutant_killed=False,
            message=f"Log checker infra failure: {stderr.strip()}",
        )
    if rc != 0:
        detail = (stderr.strip() or stdout.strip() or f"exit {rc}")[:240]
        return ReplayOutcome(
            name=checker.name,
            kind="log-checker",
            verdict="FAILED",
            files_checked=len(logs),
            mutant_checked=False,
            mutant_killed=False,
            message=f"Log invariant violation: {detail}",
        )
    return ReplayOutcome(
        name=checker.name,
        kind="log-checker",
        verdict="PASSED",
        files_checked=len(logs),
        mutant_checked=False,
        mutant_killed=False,
        message=f"Checked {len(logs)} log file(s) with 0 violations",
    )


def run_all_replays(
    root: Path,
    cfg: ReplayConfig,
    *,
    verify_mutant: bool = True,
) -> list[ReplayOutcome]:
    """Run every configured ITF replay adapter and log-trace checker."""
    resolved_root = root.resolve()
    outcomes: list[ReplayOutcome] = []
    for adapter in cfg.adapters:
        outcomes.append(run_adapter(resolved_root, adapter, verify_mutant=verify_mutant))
    for checker in cfg.log_checkers:
        outcomes.append(run_log_checker(resolved_root, checker))
    return outcomes
