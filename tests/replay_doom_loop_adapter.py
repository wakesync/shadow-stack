#!/usr/bin/env python3
"""ITF trace replay adapter for specs/doom_loop.qnt.

Drives the real DoomLoopGuard.record_attempt with the inputs recorded in each
trace state (receipt shape, failing gates, error, diff, author, reviewer) and
compares the returned decision, the recommended reviewer family, and the
persisted task state against the model after every step.

Receipts carry volatile noise (timestamps, line numbers, temp paths, git index
lines) that differs on every step, so signature and diff normalization are
exercised rather than assumed. Run-level failures (a non-passing receipt that
blames no gate) are materialized in several receipt shapes, all of which must
land on the same synthetic `__run__:<verdict>` target and signature.

With REPLAY_MUTANT=1 every mutant in MUTANTS is applied to the source of
shadow_stack.doom_loop in memory and the trace must expose each one.
"""

from __future__ import annotations

import json
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, cast

import shadow_stack.doom_loop as real_doom_loop
from replay_support import Mutant, check, load_states, run_adapter_main, witness
from shadow_stack.config import DoomLoopConfig
from shadow_stack.doom_loop import DoomLoopGuard, LoopDecision

# Constants of specs/doom_loop.qnt (pure vals are not part of ITF states).
MAX_RETRIES = 2
MAX_IDENTICAL_DIFF = 2
MAX_STAGNANT = 3
MODEL_GATES = ("lint", "test")
RUN_MARKER_PREFIX = "__run__:"
# Model run-level marker -> (top-level verdict, top-level ok) of the receipt.
RUN_MARKER_RECEIPTS: dict[str, tuple[str, bool]] = {
    "__run__:INFRA_FAIL": ("INFRA_FAIL", False),
    "__run__:FAILED": ("FAILED", False),
    "__run__:PASSED_NOT_OK": ("PASSED", False),
}
TASK_ID = "itf-doom-loop"

REQUIRED_VARS = (
    "families",
    "attempts",
    "sigCounts",
    "recorded",
    "continuesPerSig",
    "continuesPerDiff",
    "stagnantRun",
    "totalContinues",
    "mbt::nondetPicks",
    "diffCounts",
    "reviewers",
    "lastKind",
    "lastMissingKind",
    "lastGates",
    "lastErr",
    "lastDiff",
    "lastAuthor",
    "lastReviewer",
    "lastDecision",
    "lastRecommended",
)

_MODULE = "shadow_stack.doom_loop"
MUTANTS: tuple[Mutant, ...] = (
    Mutant(
        name="retry-budget-off-by-one",
        description="retry budget allows one extra attempt per signature",
        module=_MODULE,
        replacements=(
            (
                "if sig_counts[sig] > self._cfg.max_retries_per_signature:",
                "if sig_counts[sig] > self._cfg.max_retries_per_signature + 1:",
                1,
            ),
        ),
    ),
    Mutant(
        name="identical-diff-off-by-one",
        description="identical diff tolerated one extra time",
        module=_MODULE,
        replacements=(
            (
                "and diff_counts[diff_hash] >= self._cfg.max_identical_diff_count",
                "and diff_counts[diff_hash] > self._cfg.max_identical_diff_count",
                1,
            ),
        ),
    ),
    Mutant(
        name="stagnation-breaker-disabled",
        description="stagnant failing set never escalates",
        module=_MODULE,
        replacements=(
            (
                "if len(attempts) >= n_stagnant and failing_gates:",
                "if False and failing_gates:",
                1,
            ),
        ),
    ),
    Mutant(
        name="run-level-fallback-signature-dropped",
        description="a receipt that blames no gate gets no failure signature (no retry budget)",
        module=_MODULE,
        replacements=(
            (
                "        signatures.append(normalize_failure_signature(marker, run_error))\n",
                "",
                1,
            ),
        ),
    ),
    Mutant(
        name="run-level-failing-marker-dropped",
        description="a receipt that blames no gate has an empty failing set (no stagnation)",
        module=_MODULE,
        replacements=(
            (
                "        failing_gates.append(marker)\n",
                "",
                1,
            ),
        ),
    ),
    Mutant(
        name="run-level-signature-ignores-error",
        description="distinct run-level errors share one retry budget",
        module=_MODULE,
        replacements=(
            (
                "signatures.append(normalize_failure_signature(marker, run_error))",
                "signatures.append(normalize_failure_signature(marker, RUN_LEVEL_DEFAULT_ERROR))",
                1,
            ),
        ),
    ),
    Mutant(
        name="run-level-marker-ignores-verdict",
        description="run-level failures with different verdicts share one failing target",
        module=_MODULE,
        replacements=(
            (
                '    return f"{RUN_LEVEL_GATE_PREFIX}:{label}"',
                '    return f"{RUN_LEVEL_GATE_PREFIX}:INFRA_FAIL"',
                1,
            ),
        ),
    ),
    Mutant(
        name="reviewer-rotation-disabled",
        description="reviewer choice ignores review history",
        module=_MODULE,
        replacements=(
            (
                "    return min(candidates, key=recency_rank)",
                "    return candidates[0]",
                1,
            ),
        ),
    ),
    Mutant(
        name="reviewer-may-be-author",
        description="author family is not excluded from reviewers",
        module=_MODULE,
        replacements=(
            (
                "candidates = [f for f in unique_families if f != author]",
                "candidates = list(unique_families)",
                1,
            ),
        ),
    ),
    Mutant(
        name="signature-keeps-line-numbers",
        description="failure signatures are not normalized, so budgets never accumulate",
        module=_MODULE,
        replacements=(
            (
                'cleaned = LINE_NUM_RE.sub(":<LINE>", cleaned)',
                "cleaned = cleaned + ''",
                1,
            ),
        ),
    ),
    Mutant(
        name="diff-hash-keeps-index-lines",
        description="volatile git index lines make identical diffs look different",
        module=_MODULE,
        replacements=(
            (
                '        if line.startswith("index "):\n            continue\n',
                "",
                1,
            ),
        ),
    ),
    Mutant(
        name="malformed-receipt-accepted",
        description="a receipt without an expected_targets manifest is not rejected",
        module=_MODULE,
        replacements=(
            (
                'if not isinstance(receipt_dict.get("expected_targets"), list):',
                'if False and not isinstance(receipt_dict.get("expected_targets"), list):',
                1,
            ),
        ),
    ),
)


def _error_text(err: str, idx: int) -> str:
    """Same logical error every time, wrapped in noise that changes per step."""
    return (
        f"AssertionError {err} at /tmp/run-{idx}/pkg/test_mod.py:{10 + idx}:{idx} "
        f"2026-01-{1 + idx % 27:02d}T10:{idx % 60:02d}:00Z obj=0x{0xABCDEF00 + idx:x}"
    )


def _diff_text(diff_id: str, idx: int) -> str:
    if diff_id == "":
        return ""
    return (
        "diff --git a/src/mod.py b/src/mod.py\n"
        f"index {idx:07x}..{idx + 1:07x} 100644\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1 +1 @@\n"
        "-value = 0\n"
        f"+value = '{diff_id}'\n"
    )


def _write_receipt(path: Path, state: dict[str, Any], idx: int) -> Path | None:
    """Materialize the receipt described by a trace state. None means no file."""
    kind = str(state["lastKind"])
    if kind == "missing":
        missing_kind = str(state["lastMissingKind"])
        if missing_kind == "absent":
            # Alternate between "no path given" and "path that does not exist".
            return path if idx % 2 == 0 else None
        if missing_kind == "not-json":
            path.write_text("{ this is not json", encoding="utf-8")
        elif missing_kind == "not-object":
            path.write_text(json.dumps(["PASSED"]), encoding="utf-8")
        elif missing_kind == "claimed-pass":
            path.write_text(
                json.dumps(
                    {
                        "ok": True,
                        "verdict": "PASSED",
                        "expected_targets": list(MODEL_GATES),
                        "gates": [],
                    }
                ),
                encoding="utf-8",
            )
        elif missing_kind == "no-targets":
            # A run-level failure without the required manifest.
            path.write_text(
                json.dumps({"verdict": "INFRA_FAIL", "ok": False, "gates": []}), "utf-8"
            )
        else:
            raise AssertionError(f"unknown missing-receipt kind in trace: {missing_kind}")
        return path

    failing: frozenset[str] = state["lastGates"]
    if kind == "pass":
        payload: dict[str, Any] = {
            "verdict": "PASSED",
            "ok": True,
            "expected_targets": list(MODEL_GATES),
            "gates": [
                {"gate": g, "verdict": "PASSED", "ok": True, "tree_clean": True, "commands": []}
                for g in MODEL_GATES
            ],
        }
    elif any(name.startswith(RUN_MARKER_PREFIX) for name in failing):
        payload = _run_level_payload(failing, str(state["lastErr"]), idx)
    else:
        bad_verdict = "FAILED" if idx % 2 == 0 else "INFRA_FAIL"
        gates: list[dict[str, Any]] = []
        for pos, gate in enumerate(MODEL_GATES):
            if gate not in failing:
                gates.append(
                    {
                        "gate": gate,
                        "verdict": "PASSED",
                        "ok": True,
                        "tree_clean": True,
                        "commands": [],
                    }
                )
            elif (idx + pos) % 2 == 0:
                gates.append(
                    {
                        "gate": gate,
                        "verdict": bad_verdict,
                        "ok": False,
                        "error": _error_text(str(state["lastErr"]), idx),
                        "commands": [],
                    }
                )
            else:
                # Same logical error reported through a failing command instead.
                gates.append(
                    {
                        "gate": gate,
                        "verdict": bad_verdict,
                        "ok": False,
                        "commands": [
                            {"cmd": ["ok"], "returncode": 0, "stderr": "ignored"},
                            {
                                "cmd": ["check"],
                                "returncode": 1,
                                "stderr": _error_text(str(state["lastErr"]), idx),
                            },
                        ],
                    }
                )
        payload = {
            "verdict": bad_verdict,
            "ok": False,
            "expected_targets": list(MODEL_GATES),
            "gates": gates,
        }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _run_level_payload(failing: frozenset[str], err: str, idx: int) -> dict[str, Any]:
    """Non-passing receipt in which no gate entry carries the blame.

    The shape of `gates` rotates per step (empty list as the gate runner emits
    for a run-level INFRA_FAIL, key absent, not a list, non-object entries,
    every gate PASSED as after a failed receipt self-check). All of them must
    be charged to the same run-level target and signature.
    """
    check(len(failing) == 1, f"state {idx}: run-level failure mixed with gates: {sorted(failing)}")
    marker = next(iter(failing))
    check(marker in RUN_MARKER_RECEIPTS, f"state {idx}: unknown run-level marker {marker!r}")
    verdict, ok = RUN_MARKER_RECEIPTS[marker]
    payload: dict[str, Any] = {"verdict": verdict, "ok": ok, "expected_targets": []}
    if err:
        payload["error"] = _error_text(err, idx)
    elif idx % 2 == 0:
        payload["error"] = ""
    shape = idx % 5
    if shape == 0:
        payload["gates"] = []
    elif shape == 1:
        payload["gates"] = "not-a-list"
    elif shape == 2:
        payload["gates"] = ["not-an-object", 7]
    elif shape == 3:
        payload["expected_targets"] = list(MODEL_GATES)
        payload["gates"] = [
            {"gate": g, "verdict": "PASSED", "ok": True, "tree_clean": True, "commands": []}
            for g in MODEL_GATES
        ]
    return payload


def _learn(mapping: dict[Any, str], key: Any, observed: str, invariant: str, idx: int) -> None:
    """Record model-key -> implementation-hash and require it to be a bijection."""
    known = mapping.get(key)
    witness(
        known is None or known == observed,
        invariant,
        idx,
        f"state {idx}: {invariant} for {key!r} changed from {known} to {observed}",
    )
    for other_key, other_hash in mapping.items():
        witness(
            other_key == key or other_hash != observed,
            invariant,
            idx,
            f"state {idx}: {invariant} {observed} is shared by {other_key!r} and {key!r}",
        )
    mapping[key] = observed


def replay_trace(trace_path: Path, mutant_module: types.ModuleType | None = None) -> None:
    """Replay one ITF trace against DoomLoopGuard (real or mutated)."""
    states = load_states(trace_path, REQUIRED_VARS)
    module = mutant_module if mutant_module is not None else real_doom_loop
    guard_cls = cast(type[DoomLoopGuard], module.DoomLoopGuard)

    first = states[0]
    check(first["lastKind"] == "init", "state 0 is not the initial state")
    check(first["attempts"] == [] and first["reviewers"] == [], "state 0 is not empty")
    families = tuple(str(f) for f in first["families"])

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        cfg = DoomLoopConfig(
            max_retries_per_signature=MAX_RETRIES,
            max_identical_diff_count=MAX_IDENTICAL_DIFF,
            max_consecutive_same_test_fail=MAX_STAGNANT,
            reviewer_families=families,
            state_dir=str(tmp / "loop"),
        )
        guard = guard_cls(tmp / "loop", cfg)
        sig_hashes: dict[Any, str] = {}
        diff_hashes: dict[Any, str] = {}

        observed: list[dict[str, Any]] = []
        saved_rows: list[tuple[Any, ...]] = []
        stagnant = continues = 0
        sig_continues: dict[Any, int] = {}
        diff_continues: dict[Any, int] = {}

        def witnesses(state: dict[str, Any], idx: int) -> None:
            check(state["recorded"] == len(observed), f"state {idx}: recorded count differs")
            check(state["totalContinues"] == continues, f"state {idx}: totalContinues differs")
            check(state["stagnantRun"] == stagnant, f"state {idx}: stagnantRun differs")
            for name, counts in (
                ("continuesPerSig", sig_continues),
                ("continuesPerDiff", diff_continues),
            ):
                modeled = {k: v for k, v in state[name].items() if v != 0}
                check(modeled == counts, f"state {idx}: {name} differs")

        check(
            any(s["lastMissingKind"] == "claimed-pass" for s in states),
            "trace lacks a claimed pass with missing evidence",
        )
        witnesses(first, 0)
        for idx, state in enumerate(states[1:], start=1):
            kind = str(state["lastKind"])
            check(kind in ("pass", "fail", "missing"), f"state {idx}: unknown lastKind {kind!r}")
            check(tuple(state["families"]) == families, f"state {idx}: families changed")
            receipt_path = _write_receipt(tmp / f"receipt-{idx}.json", state, idx)
            diff_id = str(state["lastDiff"])

            decision: LoopDecision = guard.record_attempt(
                task_id=TASK_ID,
                receipt_path=receipt_path,
                diff_text=_diff_text(diff_id, idx),
                author_family=str(state["lastAuthor"]) or None,
                reviewer_family=str(state["lastReviewer"]) or None,
            )

            expected_decision = str(state["lastDecision"])
            witness(
                decision.decision == expected_decision,
                {
                    "ESCALATE_RETRY_BUDGET": "retryCapInv",
                    "ESCALATE_IDENTICAL_DIFF": "identicalDiffInv",
                    "ESCALATE_STAGNANT_FAILURE": "stagnationInv",
                }.get(expected_decision, "decisionInv"),
                idx,
                f"state {idx} ({kind}): decision {decision.decision}, model {expected_decision}",
            )
            check(
                decision.should_escalate == expected_decision.startswith("ESCALATE_"),
                f"state {idx}: should_escalate={decision.should_escalate} for {expected_decision}",
            )
            witness(
                (decision.recommended_reviewer_family or "") == state["lastRecommended"],
                "reviewerInv",
                idx,
                f"state {idx}: recommended reviewer {decision.recommended_reviewer_family}, "
                f"model {state['lastRecommended']!r}",
            )

            if kind == "fail":
                failing = sorted(cast(frozenset[str], state["lastGates"]))
                check(bool(failing), f"state {idx}: model failure names no failing target")
                by_gate = {sig.rsplit(":", 1)[0]: sig for sig in decision.failure_signatures}
                witness(
                    sorted(by_gate) == failing and len(by_gate) == len(decision.failure_signatures),
                    "signatureCoverage",
                    idx,
                    f"state {idx}: failure signatures {decision.failure_signatures} "
                    f"do not cover failing gates {failing}",
                )
                for gate in failing:
                    _learn(
                        sig_hashes,
                        (gate, state["lastErr"]),
                        by_gate[gate],
                        "signatureIdentity",
                        idx,
                    )
            if kind != "missing" and diff_id != "":
                _learn(diff_hashes, diff_id, decision.diff_hash, "diffHashIdentity", idx)

            persisted = guard.load_state(TASK_ID)
            model_attempts = cast(list[dict[str, Any]], state["attempts"])
            saved_attempts = cast(list[dict[str, Any]], persisted["attempts"])
            check(
                len(saved_attempts) == len(model_attempts),
                f"state {idx}: {len(saved_attempts)} attempts persisted, model has "
                f"{len(model_attempts)}",
            )
            if decision.decision != "ESCALATE_MISSING_RECEIPT":
                passed = decision.decision == "COMPLETE"
                sigs = decision.failure_signatures
                gates = frozenset(sig.rsplit(":", 1)[0] for sig in sigs)
                same = observed and observed[-1]["failing"] == gates
                stagnant = 0 if passed else stagnant + 1 if same else 1
                # A pass carries no error in Python; the model retains its unused input pick.
                err = state["mbt::nondetPicks"]["err"]["value"] if passed else state["lastErr"]
                observed.append(dict(passed=passed, failing=gates, err=err, diff=diff_id))
                saved_rows.append(
                    (
                        len(observed),
                        passed,
                        sorted(gates),
                        sorted(sigs),
                        decision.diff_hash,
                        state["lastAuthor"] or None,
                        state["lastReviewer"] or None,
                    )
                )
                if decision.decision == "CONTINUE":
                    continues += 1
                    for gate in gates:
                        key = (gate, err)
                        sig_continues[key] = sig_continues.get(key, 0) + 1
                    if diff_id:
                        diff_continues[diff_id] = diff_continues.get(diff_id, 0) + 1
            check(model_attempts == observed, f"state {idx}: modeled attempt ledger differs")
            rows = [
                (
                    r["attempt"],
                    r["passed"],
                    sorted(r["failing_gates"]),
                    sorted(r["failure_signatures"]),
                    r["diff_hash"],
                    r["author_family"],
                    r["reviewer_family"],
                )
                for r in saved_attempts
            ]
            witness(
                rows == saved_rows,
                "ledgerInv",
                idx,
                f"state {idx}: persisted attempt ledger differs",
            )
            witnesses(state, idx)
            check(
                list(persisted["recent_reviewers"]) == list(state["reviewers"]),
                f"state {idx}: persisted reviewers {persisted['recent_reviewers']}, "
                f"model {state['reviewers']}",
            )

            model_sigs = cast(dict[Any, int], state["sigCounts"])
            expected_sigs: dict[str, int] = {}
            for key, count in model_sigs.items():
                if count > 0:
                    check(key in sig_hashes, f"state {idx}: no signature observed for {key!r}")
                    expected_sigs[sig_hashes[key]] = count
            check(
                dict(persisted["signature_counts"]) == expected_sigs,
                f"state {idx}: signature counts {persisted['signature_counts']}, "
                f"model {expected_sigs}",
            )
            model_diffs = cast(dict[Any, int], state["diffCounts"])
            expected_diffs: dict[str, int] = {}
            for key, count in model_diffs.items():
                if count > 0:
                    check(key in diff_hashes, f"state {idx}: no diff hash observed for {key!r}")
                    expected_diffs[diff_hashes[key]] = count
            check(
                dict(persisted["diff_counts"]) == expected_diffs,
                f"state {idx}: diff counts {persisted['diff_counts']}, model {expected_diffs}",
            )


def main(argv: list[str] | None = None) -> int:
    return run_adapter_main(
        sys.argv if argv is None else argv,
        script="replay_doom_loop_adapter.py",
        replay=replay_trace,
        mutants=MUTANTS,
    )


if __name__ == "__main__":
    raise SystemExit(main())
