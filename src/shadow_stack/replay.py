"""Language-agnostic ITF trace replay, mutant verification, and log-trace checking.

Core rule: "a check you have never seen fail proves nothing."
For every configured ITF replay adapter:
1. Validate every matched ITF trace is structurally non-empty (states list >= 1).
2. Run the adapter on baseline code: must exit 0.
3. Run the adapter with REPLAY_MUTANT=1: must exit non-zero (mutant killed).
   If the mutant run exits 0, the check fails as vacuous.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from shadow_stack.cache import expand_input_globs
from shadow_stack.config import GateVerdict, LogCheckerConfig, ReplayAdapterConfig, ReplayConfig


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


def validate_itf_trace(trace_path: Path) -> tuple[bool, str]:
    """Validate that a file is a non-empty Quint ITF JSON trace."""
    try:
        data: Any = json.loads(trace_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"Invalid JSON trace {trace_path.name}: {exc}"
    if not isinstance(data, dict):
        return False, f"ITF trace {trace_path.name} root must be an object"
    data_dict = cast(dict[str, Any], data)
    states = data_dict.get("states")
    if not isinstance(states, list) or len(cast(list[Any], states)) == 0:
        return False, f"ITF trace {trace_path.name} has empty or missing 'states' array"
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
            timeout=timeout_seconds,
            check=False,
        )
        return proc.returncode, False, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, True, "", f"Command exceeded timeout ({timeout_seconds}s)"
    except OSError as exc:
        return 127, False, "", str(exc)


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

    for rel in traces:
        ok, detail = validate_itf_trace(root / rel)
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

    if not verify_mutant or not adapter.require_mutant_fail:
        return ReplayOutcome(
            name=adapter.name,
            kind="itf-replay",
            verdict="PASSED",
            files_checked=len(traces),
            mutant_checked=False,
            mutant_killed=False,
            message=f"Baseline replay passed ({len(traces)} trace(s))",
        )

    # Mutant proof: at least one trace MUST fail when REPLAY_MUTANT=1 is set.
    mutant_killed = False
    for rel in traces:
        cmd = [*adapter.command, rel]
        rc, timed_out, _stdout, stderr = _run_cmd(
            cmd,
            root,
            adapter.timeout_seconds,
            extra_env={adapter.mutant_env_var: adapter.mutant_env_value},
        )
        if timed_out or rc == 127:
            return ReplayOutcome(
                name=adapter.name,
                kind="itf-replay",
                verdict="INFRA_FAIL",
                files_checked=len(traces),
                mutant_checked=True,
                mutant_killed=False,
                message=f"Mutant replay infra failure on {rel}: {stderr.strip()}",
            )
        if rc != 0:
            mutant_killed = True
            break

    if not mutant_killed:
        return ReplayOutcome(
            name=adapter.name,
            kind="itf-replay",
            verdict="FAILED",
            files_checked=len(traces),
            mutant_checked=True,
            mutant_killed=False,
            message=(
                f"Mutant survived ({adapter.mutant_env_var}={adapter.mutant_env_value} exited 0): "
                "replay check is vacuous"
            ),
        )

    return ReplayOutcome(
        name=adapter.name,
        kind="itf-replay",
        verdict="PASSED",
        files_checked=len(traces),
        mutant_checked=True,
        mutant_killed=True,
        message=f"Baseline passed and mutant killed across {len(traces)} trace(s)",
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
