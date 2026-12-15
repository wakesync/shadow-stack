"""Anti-doom-loop state machine and circuit breakers for coding agents.

Stops autonomous software factories from burning tokens in ship/fix doom loops:
1. Retry budget per normalized failure signature (ESCALATE_RETRY_BUDGET).
   Every non-passing receipt has a signature, including run-level failures
   that name no failing gate.
2. Same-diff-twice detection across attempts (ESCALATE_IDENTICAL_DIFF).
3. Stagnant failing target set across consecutive attempts (ESCALATE_STAGNANT_FAILURE).
4. Cross-family reviewer rotation (never self-approve with the same family).
5. Fail-closed verification that a real passing receipt exists before advancing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from shadow_stack.config import DoomLoopConfig, canonical_json, sha256_hex
from shadow_stack.runner import verify_receipt

LoopDecisionKind = Literal[
    "CONTINUE",
    "COMPLETE",
    "ESCALATE_RETRY_BUDGET",
    "ESCALATE_IDENTICAL_DIFF",
    "ESCALATE_STAGNANT_FAILURE",
    "ESCALATE_MISSING_RECEIPT",
]

TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")
HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{6,}")
LINE_NUM_RE = re.compile(r":\d+(?::\d+)?")
TMP_PATH_RE = re.compile(r"/tmp/[A-Za-z0-9._/-]+")

# Synthetic failing-target prefix for a non-passing receipt that blames no gate.
RUN_LEVEL_GATE_PREFIX = "__run__"
RUN_LEVEL_DEFAULT_ERROR = "empty-gates"


@dataclass(frozen=True)
class LoopDecision:
    """Result of recording an attempt and evaluating circuit breakers."""

    decision: LoopDecisionKind
    should_escalate: bool
    reason: str
    attempt_number: int
    recommended_reviewer_family: str | None
    failure_signatures: tuple[str, ...] = ()
    diff_hash: str = ""


def normalize_failure_signature(gate_name: str, raw_error: str) -> str:
    """Normalize transient noise from an error message and return a stable signature."""
    cleaned = raw_error.strip()
    cleaned = TIMESTAMP_RE.sub("<TS>", cleaned)
    cleaned = HEX_ADDR_RE.sub("<HEX>", cleaned)
    cleaned = TMP_PATH_RE.sub("<TMP>", cleaned)
    cleaned = LINE_NUM_RE.sub(":<LINE>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned)[:300]
    digest = sha256_hex(f"{gate_name}|{cleaned}")[:16]
    return f"{gate_name}:{digest}"


def compute_diff_hash(diff_text: str) -> str:
    """Hash a unified diff after stripping volatile git index lines."""
    normalized_lines: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith("index "):
            continue
        normalized_lines.append(line.rstrip())
    return sha256_hex("\n".join(normalized_lines))


def run_level_failure_marker(receipt: dict[str, Any]) -> str:
    """Name the synthetic failing target for a receipt that fails as a whole run."""
    raw_verdict = receipt.get("verdict")
    label = raw_verdict.strip() if isinstance(raw_verdict, str) else ""
    label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)[:40] or "UNKNOWN"
    if label == "PASSED":
        # Verdict claims a pass but `ok` is not True: still a non-passing receipt.
        label = "PASSED_NOT_OK"
    return f"{RUN_LEVEL_GATE_PREFIX}:{label}"


def extract_failure_signatures(receipt: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Extract (failing_gate_names, normalized_failure_signatures) from a gate receipt.

    A non-passing receipt always yields at least one failing name and one
    signature. When no gate entry carries the blame (run-level INFRA_FAIL with
    `gates: []`, a non-list `gates`, or a failed receipt self-check over passing
    gates) a synthetic `__run__:<verdict>` target and a signature built from the
    run verdict and the receipt `error` stand in, so the retry-budget and
    stagnation breakers still apply.
    """
    failing_gates: list[str] = []
    signatures: list[str] = []
    raw_gates = receipt.get("gates", [])
    if not isinstance(raw_gates, list):
        raw_gates = []

    for raw_entry in cast(list[Any], raw_gates):
        if not isinstance(raw_entry, dict):
            continue
        entry = cast(dict[str, Any], raw_entry)
        gate_name = str(entry.get("gate", "unknown"))
        verdict = str(entry.get("verdict", "INFRA_FAIL"))
        if verdict == "PASSED":
            continue
        failing_gates.append(gate_name)
        err_parts: list[str] = []
        if entry.get("error"):
            err_parts.append(str(entry["error"]))
        commands = entry.get("commands", [])
        if isinstance(commands, list):
            for raw_cmd in cast(list[Any], commands):
                if isinstance(raw_cmd, dict):
                    cmd = cast(dict[str, Any], raw_cmd)
                    if cmd.get("returncode", 0) != 0:
                        stderr = str(cmd.get("stderr", "")).strip()
                        stdout = str(cmd.get("stdout", "")).strip()
                        err_parts.append(stderr or stdout or f"rc={cmd.get('returncode')}")
        combined = " | ".join(err_parts) if err_parts else verdict
        signatures.append(normalize_failure_signature(gate_name, combined))

    run_passed = receipt.get("ok") is True and receipt.get("verdict") == "PASSED"
    if not failing_gates and not run_passed:
        marker = run_level_failure_marker(receipt)
        run_error = str(receipt.get("error") or "").strip() or RUN_LEVEL_DEFAULT_ERROR
        failing_gates.append(marker)
        signatures.append(normalize_failure_signature(marker, run_error))

    return tuple(sorted(set(failing_gates))), tuple(sorted(set(signatures)))


def select_next_reviewer_family(
    configured_families: tuple[str, ...],
    *,
    author_family: str | None = None,
    recent_reviewers: list[str] | None = None,
) -> str | None:
    """Select the next distinct reviewer model family for cross-family review."""
    unique_families = list(
        dict.fromkeys(f.strip().lower() for f in configured_families if f.strip())
    )
    if not unique_families:
        return None
    author = author_family.strip().lower() if author_family else None
    candidates = [f for f in unique_families if f != author]
    if not candidates:
        candidates = unique_families

    history = [r.strip().lower() for r in (recent_reviewers or []) if r.strip()]
    if not history:
        return candidates[0]

    # Pick the candidate used least recently (or never used).
    def recency_rank(family: str) -> tuple[int, int]:
        if family not in history:
            return (0, candidates.index(family))
        last_idx = len(history) - 1 - history[::-1].index(family)
        return (1, last_idx)

    return min(candidates, key=recency_rank)


class DoomLoopGuard:
    """Persistent per-task anti-doom-loop state tracker."""

    def __init__(self, state_dir: Path, cfg: DoomLoopConfig) -> None:
        self._state_dir = state_dir
        self._cfg = cfg
        self._state_dir.mkdir(parents=True, exist_ok=True)

    def _task_path(self, task_id: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", task_id.strip()) or "default"
        return self._state_dir / f"{safe}.json"

    def load_state(self, task_id: str) -> dict[str, Any]:
        """Load persistent task loop history, or initialize a clean state."""
        path = self._task_path(task_id)
        if not path.is_file():
            return {
                "task_id": task_id,
                "attempts": [],
                "signature_counts": {},
                "diff_counts": {},
                "recent_reviewers": [],
            }
        data: Any = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Corrupted doom-loop state file: {path}")
        return cast(dict[str, Any], data)

    def reset(self, task_id: str) -> None:
        """Clear saved state for a task."""
        path = self._task_path(task_id)
        if path.exists():
            path.unlink()

    def _save_state(self, task_id: str, state: dict[str, Any]) -> None:
        path = self._task_path(task_id)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(canonical_json(state) + "\n", encoding="utf-8")
        tmp.replace(path)

    def record_attempt(
        self,
        *,
        task_id: str,
        receipt_path: Path | None,
        diff_text: str,
        author_family: str | None = None,
        reviewer_family: str | None = None,
    ) -> LoopDecision:
        """Record one attempt and enforce fail-closed doom-loop circuit breakers."""
        state = self.load_state(task_id)
        attempts: list[dict[str, Any]] = list(state.get("attempts", []))
        sig_counts: dict[str, int] = dict(state.get("signature_counts", {}))
        diff_counts: dict[str, int] = dict(state.get("diff_counts", {}))
        recent_reviewers: list[str] = list(state.get("recent_reviewers", []))

        if reviewer_family and reviewer_family.strip():
            recent_reviewers.append(reviewer_family.strip().lower())

        attempt_num = len(attempts) + 1
        next_reviewer = select_next_reviewer_family(
            self._cfg.reviewer_families,
            author_family=author_family,
            recent_reviewers=recent_reviewers,
        )

        # Fail-closed on missing or unreadable receipt.
        if receipt_path is None or not receipt_path.is_file():
            return LoopDecision(
                decision="ESCALATE_MISSING_RECEIPT",
                should_escalate=True,
                reason="Missing gate receipt: cannot advance or verify attempt without receipt",
                attempt_number=attempt_num,
                recommended_reviewer_family=next_reviewer,
            )

        try:
            receipt: Any = json.loads(receipt_path.read_text(encoding="utf-8"))
            # Escaped lone surrogates decode successfully but cannot be persisted as UTF-8.
            json.dumps(receipt, ensure_ascii=False).encode("utf-8")
        except (OSError, ValueError, RecursionError) as exc:
            return LoopDecision(
                decision="ESCALATE_MISSING_RECEIPT",
                should_escalate=True,
                reason=f"Unreadable gate receipt ({exc})",
                attempt_number=attempt_num,
                recommended_reviewer_family=next_reviewer,
            )

        if not isinstance(receipt, dict):
            return LoopDecision(
                decision="ESCALATE_MISSING_RECEIPT",
                should_escalate=True,
                reason="Malformed gate receipt: root is not an object",
                attempt_number=attempt_num,
                recommended_reviewer_family=next_reviewer,
            )
        receipt_dict = cast(dict[str, Any], receipt)
        if not isinstance(receipt_dict.get("expected_targets"), list):
            return LoopDecision(
                decision="ESCALATE_MISSING_RECEIPT",
                should_escalate=True,
                reason="Malformed gate receipt: missing expected_targets manifest",
                attempt_number=attempt_num,
                recommended_reviewer_family=next_reviewer,
            )

        if receipt_dict.get("ok") is True and receipt_dict.get("verdict") == "PASSED":
            valid, errors = verify_receipt(receipt_dict)
            if not valid:
                return LoopDecision(
                    decision="ESCALATE_MISSING_RECEIPT",
                    should_escalate=True,
                    reason=f"Unverified gate receipt: {errors}",
                    attempt_number=attempt_num,
                    recommended_reviewer_family=next_reviewer,
                )

        diff_hash = compute_diff_hash(diff_text) if diff_text.strip() else "EMPTY_DIFF"
        failing_gates, signatures = extract_failure_signatures(receipt_dict)
        passed = (
            receipt_dict.get("ok") is True
            and receipt_dict.get("verdict") == "PASSED"
            and not failing_gates
        )

        if diff_hash != "EMPTY_DIFF":
            diff_counts[diff_hash] = diff_counts.get(diff_hash, 0) + 1
        for sig in signatures:
            sig_counts[sig] = sig_counts.get(sig, 0) + 1

        record: dict[str, Any] = {
            "attempt": attempt_num,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "receipt_path": str(receipt_path),
            "passed": passed,
            "diff_hash": diff_hash,
            "failing_gates": list(failing_gates),
            "failure_signatures": list(signatures),
            "author_family": author_family,
            "reviewer_family": reviewer_family,
        }
        attempts.append(record)

        state["attempts"] = attempts
        state["signature_counts"] = sig_counts
        state["diff_counts"] = diff_counts
        state["recent_reviewers"] = recent_reviewers
        self._save_state(task_id, state)

        if passed:
            return LoopDecision(
                decision="COMPLETE",
                should_escalate=False,
                reason="All expected gates passed with verified receipt",
                attempt_number=attempt_num,
                recommended_reviewer_family=next_reviewer,
                failure_signatures=(),
                diff_hash=diff_hash,
            )

        # Breaker 1: identical diff submitted too many times.
        if (
            diff_hash != "EMPTY_DIFF"
            and diff_counts[diff_hash] >= self._cfg.max_identical_diff_count
        ):
            return LoopDecision(
                decision="ESCALATE_IDENTICAL_DIFF",
                should_escalate=True,
                reason=(
                    f"Identical diff ({diff_hash[:12]}) submitted "
                    f"{diff_counts[diff_hash]} times (limit {self._cfg.max_identical_diff_count}). "
                    "Stop retrying and escalate or switch strategy/model."
                ),
                attempt_number=attempt_num,
                recommended_reviewer_family=next_reviewer,
                failure_signatures=signatures,
                diff_hash=diff_hash,
            )

        # Breaker 2: retry budget exhausted for any failure signature.
        for sig in signatures:
            if sig_counts[sig] > self._cfg.max_retries_per_signature:
                return LoopDecision(
                    decision="ESCALATE_RETRY_BUDGET",
                    should_escalate=True,
                    reason=(
                        f"Failure signature {sig} occurred {sig_counts[sig]} times "
                        f"(retry budget {self._cfg.max_retries_per_signature}). "
                        "Escalate instead of looping."
                    ),
                    attempt_number=attempt_num,
                    recommended_reviewer_family=next_reviewer,
                    failure_signatures=signatures,
                    diff_hash=diff_hash,
                )

        # Breaker 3: exact same failing gate set N consecutive times without shrinking.
        n_stagnant = self._cfg.max_consecutive_same_test_fail
        if len(attempts) >= n_stagnant and failing_gates:
            tail = attempts[-n_stagnant:]
            if all(
                not item.get("passed") and tuple(item.get("failing_gates", [])) == failing_gates
                for item in tail
            ):
                return LoopDecision(
                    decision="ESCALATE_STAGNANT_FAILURE",
                    should_escalate=True,
                    reason=(
                        f"Same failing targets {list(failing_gates)} repeated for "
                        f"{n_stagnant} consecutive attempts without shrinking. Escalate."
                    ),
                    attempt_number=attempt_num,
                    recommended_reviewer_family=next_reviewer,
                    failure_signatures=signatures,
                    diff_hash=diff_hash,
                )

        return LoopDecision(
            decision="CONTINUE",
            should_escalate=False,
            reason="Within retry budget; proceed with targeted fix",
            attempt_number=attempt_num,
            recommended_reviewer_family=next_reviewer,
            failure_signatures=signatures,
            diff_hash=diff_hash,
        )
