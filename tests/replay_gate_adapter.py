#!/usr/bin/env python3
"""ITF trace replay adapter for specs/gate_lifecycle.qnt.

Replays Quint ITF states directly against real StepCache and DoomLoopGuard code.
When REPLAY_MUTANT=ignore-identical-diff is set, weakens identical-diff escalation so the replay
harness proves it can catch a protocol regression.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from replay_support import AttributedMismatch, Mutant, MutantNotApplied, load_mutant_module, witness
from shadow_stack import doom_loop
from shadow_stack.cache import StepCache, digest
from shadow_stack.config import DoomLoopConfig
from shadow_stack.receipts import write_receipt


def _write_receipt(
    path: Path, *, passed: bool, error: str = "", targets: tuple[str, ...] = ("test",)
) -> None:
    verdict = "PASSED" if passed else "FAILED"
    payload: dict[str, Any] = {
        "schema_version": 2,
        "subject": dict(
            repo="shadow-stack",
            base_sha="a" * 40,
            head_sha="b" * 40,
            tree_sha="c" * 40,
            dirty=False,
        ),
        "timestamp_utc": "2026-01-01T00:00:00Z",
        "targeted": False,
        "requested_targets": [],
        "plan_digest": digest(["test"]),
        "policy_digest": digest({}),
        "toolchain": {},
        "waivers": [],
        "run_id": path.stem,
        "project": "shadow-stack",
        "verdict": verdict,
        "ok": passed,
        "expected_targets": list(targets),
        "gates": [
            {
                "gate": target,
                "verdict": verdict,
                "ok": passed,
                "tree_clean": True,
                **({"error": error} if not passed else {}),
                "commands": [
                    dict(
                        cmd=["test"],
                        stdout="",
                        stderr=error,
                        returncode=int(not passed),
                        timed_out=False,
                    )
                ],
                "cache_hit": False,
                "status": verdict,
                "exit": int(not passed),
                "duration": 0,
                "executed_counts": dict(discovered=1, executed=1, skipped=0),
                "outputs_digest": digest(error),
            }
            for target in targets
        ],
    }
    write_receipt(path, payload)


def replay_trace(trace_path: Path, *, mutant: bool) -> None:
    data: Any = json.loads(trace_path.read_text(encoding="utf-8"))
    states: list[dict[str, Any]] = data["states"]

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        cache = StepCache(tmp / "step-cache.sqlite")
        cfg = DoomLoopConfig(
            max_retries_per_signature=2,
            max_identical_diff_count=2,
            max_consecutive_same_test_fail=99,
            reviewer_families=("anthropic", "openai", "google"),
            state_dir=str(tmp / "loop"),
        )
        module = (
            load_mutant_module(
                Mutant(
                    name="ignore-identical-diff",
                    description="Disable identical diff escalation",
                    module="shadow_stack.doom_loop",
                    replacements=(
                        (
                            "and diff_counts[diff_hash] >= self._cfg.max_identical_diff_count",
                            "and False",
                            1,
                        ),
                    ),
                )
            )
            if mutant
            else doom_loop
        )
        guard = module.DoomLoopGuard(tmp / "loop", cfg)
        last_diff = "diff --git a/x.py b/x.py\n+x = 1\n"
        diff_counter = 0

        for idx, state in enumerate(states):
            meta = state.get("#meta", {})
            action = meta.get("action", "")
            expected_escalated = bool(state["escalated"])
            expected_cached = list(state["cachedEntries"])

            if action == "init":
                assert cache.ledger_count() == 0
                continue

            receipt_file = tmp / f"receipt-{idx}.json"
            if action == "recordPass":
                key = str(meta.get("key", "gate:clean"))
                _write_receipt(receipt_file, passed=True)
                receipt_data = json.loads(receipt_file.read_text(encoding="utf-8"))
                cache.put(
                    run_id=f"run-{idx}",
                    gate_name=key,
                    input_digest="digest-1",
                    receipt=dict(receipt_data["gates"][0], gate=key, run_id=f"run-{idx}"),
                )
                decision = guard.record_attempt(
                    task_id="itf-task",
                    receipt_path=receipt_file,
                    diff_text=f"diff pass {idx}",
                )
                assert cache.get(key, "digest-1") is not None
                assert decision.should_escalate == expected_escalated
            elif action == "recordFailNewDiff":
                diff_counter += 1
                last_diff = f"diff --git a/x.py b/x.py\n+x = {diff_counter}\n"
                same_sig = bool(meta.get("sameSig", False))
                err = "assertion failed: same" if same_sig else f"assertion failed: {diff_counter}"
                _write_receipt(receipt_file, passed=False, error=err)
                # Confirm StepCache refuses to cache failing receipt.
                failed_gate = json.loads(receipt_file.read_text(encoding="utf-8"))["gates"][0]
                try:
                    cache.put(
                        run_id=f"run-{idx}",
                        gate_name="gate:fail",
                        input_digest="digest-fail",
                        receipt=failed_gate,
                    )
                except ValueError:
                    pass
                else:
                    raise AssertionError("StepCache accepted a FAILED verdict")
                decision = guard.record_attempt(
                    task_id="itf-task",
                    receipt_path=receipt_file,
                    diff_text=last_diff,
                )
                assert decision.should_escalate == expected_escalated, (
                    f"state {idx}: escalated={decision.should_escalate}, expected={expected_escalated}"
                )
            elif action == "recordFailSameDiff":
                _write_receipt(receipt_file, passed=False, error="assertion failed: repeat")
                decision = guard.record_attempt(
                    task_id="itf-task",
                    receipt_path=receipt_file,
                    diff_text=last_diff,
                )
                witness(
                    decision.should_escalate == expected_escalated,
                    "inv",
                    idx,
                    f"state {idx}: identical diff escalation mismatch",
                )
            else:
                raise AssertionError(f"Unknown ITF action: {action}")

            for cached_key in expected_cached:
                assert cache.get(cached_key, "digest-1") is not None


def replay_doom_loop(mutant: str) -> int:
    """Supply bound pass fixtures to the legacy trace driver, including every mutant.

    Keep its negative fixtures, guard implementation and model comparisons untouched.
    """
    from unittest.mock import patch

    import replay_doom_loop_adapter as driver

    legacy_writer = vars(driver)["_write_receipt"]

    def write_state(path: Path, state: dict[str, Any], idx: int) -> Path | None:
        if state["lastKind"] != "pass":
            return legacy_writer(path, state, idx)
        _write_receipt(path, passed=True, targets=driver.MODEL_GATES)
        return path

    with patch.object(driver, "_write_receipt", write_state):
        if not mutant or mutant == "1":  # Preserve the legacy aggregate self-test.
            return driver.main([sys.argv[0], *sys.argv[2:]])
        selected = next((m for m in driver.MUTANTS if m.name == mutant), None)
        if selected is None:
            raise MutantNotApplied(mutant)
        driver.replay_trace(Path(sys.argv[2]), load_mutant_module(selected))
        return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: replay_gate_adapter.py <trace.itf.json>", file=sys.stderr)
        return 2
    mutant = os.environ.get("REPLAY_MUTANT", "")
    trace = sys.argv[-1]
    try:
        if sys.argv[1] == "--doom-loop":
            return replay_doom_loop(mutant)
        if mutant and mutant != "ignore-identical-diff":
            raise MutantNotApplied(mutant)
        replay_trace(Path(trace), mutant=bool(mutant))
        return 0
    except (AttributedMismatch, MutantNotApplied) as exc:
        setup = isinstance(exc, MutantNotApplied)
        print(
            json.dumps(
                dict(
                    ss_verdict=1,
                    mutant=mutant,
                    trace=trace,
                    timed_out=False,
                    phase="setup" if setup else "verdict",
                    step=exc.step if isinstance(exc, AttributedMismatch) else 0,
                    killed_by=exc.invariant if isinstance(exc, AttributedMismatch) else None,
                )
            )
        )
        print(exc, file=sys.stderr)
        return 2 if setup else 1


if __name__ == "__main__":
    raise SystemExit(main())
