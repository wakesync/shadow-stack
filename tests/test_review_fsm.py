import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from shadow_stack.config import load_config
from shadow_stack.replay import run_adapter
from shadow_stack.review_fsm import CircuitOpen, Limits, State, advance

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent


def initial(kind: str = "product", author: str = "google") -> State:
    return State("h1", kind, author)


def test_clean_round1_no_escalation() -> None:
    s = initial()
    s = advance(s, "REVIEW", family="openai", findings=[])
    assert s.rounds == 1
    assert s.signal == ""
    assert s.streak == 0
    assert s.module == ""
    s = advance(s, "REVIEW", family="anthropic", findings=[])
    assert s.rounds == 1
    assert s.signal == ""
    assert s.streak == 0
    assert s.module == ""
    s = advance(s, "CI_GREEN")
    assert s.phase == "READY_TO_MERGE"
    assert s.signal == ""
    assert s.safe() is True
    s = advance(s, "MERGE")
    assert s.phase == "MERGED"
    assert s.alert is False


def test_product_two_fix_rounds_completes_round3() -> None:
    limits = Limits()
    # Round 1: clean + P2 on mod_a -> SPAWN_FIX h2
    s = initial("product", "google")
    s = advance(s, "REVIEW", limits, family="openai", findings=[])
    assert s.rounds == 1 and s.signal == ""
    s = advance(
        s, "REVIEW", limits, family="anthropic", findings=[{"file": "a.py", "severity": "P2"}]
    )
    assert s.rounds == 1
    assert s.phase == "FIX_REQUIRED"
    assert s.signal == ""
    s = advance(s, "SPAWN_FIX", limits, head="h2")
    assert s.fixes == 1 and s.phase == "AWAITING_REVIEW"
    s = advance(s, "BUILDER", limits, family="google")

    # Round 2: clean + P2 on mod_b -> SPAWN_FIX h3 (emits ESCALATE_MODEL_TIER on finding)
    s = advance(s, "REVIEW", limits, family="openai", findings=[])
    assert s.rounds == 2 and s.signal == ""
    s = advance(
        s, "REVIEW", limits, family="anthropic", findings=[{"file": "b.py", "severity": "P2"}]
    )
    assert s.rounds == 2
    assert s.phase == "FIX_REQUIRED"
    assert s.signal == "ESCALATE_MODEL_TIER"
    s = advance(s, "SPAWN_FIX", limits, head="h3")
    assert s.fixes == 2 and s.phase == "AWAITING_REVIEW"
    s = advance(s, "BUILDER", limits, family="google")

    # Round 3: clean + clean -> CI_GREEN -> READY_TO_MERGE -> MERGED
    s = advance(s, "REVIEW", limits, family="openai", findings=[])
    assert s.rounds == 3 and s.signal == ""
    s = advance(s, "REVIEW", limits, family="anthropic", findings=[])
    assert s.rounds == 3 and s.signal == ""
    s = advance(s, "CI_GREEN", limits)
    assert s.phase == "READY_TO_MERGE" and s.signal == ""
    s = advance(s, "MERGE", limits)
    assert s.phase == "MERGED"


def test_followup_cleared_by_new_p2_and_blocks_merge() -> None:
    s = initial()
    s = advance(s, "REVIEW", family="openai", findings=[{"file": "a.py", "severity": "P2"}])
    assert s.phase == "FIX_REQUIRED"
    s = advance(s, "FOLLOWUP", reason="issue-42")
    assert s.phase == "AWAITING_REVIEW"
    assert s.followup == "issue-42"

    # Second reviewer reports a new P2: must clear followup and route back to FIX_REQUIRED
    s = advance(s, "REVIEW", family="anthropic", findings=[{"file": "b.py", "severity": "P2"}])
    assert s.followup == ""
    assert s.phase == "FIX_REQUIRED"
    assert s.safe() is False

    # CI_GREEN must NOT clobber FIX_REQUIRED into READY_TO_MERGE
    s = advance(s, "CI_GREEN")
    assert s.ci is True
    assert s.phase == "FIX_REQUIRED"
    assert s.safe() is False
    with pytest.raises(CircuitOpen):
        advance(s, "MERGE")


def test_followup_rejected_from_rewrite_and_split() -> None:
    # Reach REWRITE_REQUIRED via streak == 2 on same module
    s = initial("product", "google")
    s = advance(s, "REVIEW", family="openai", findings=[{"file": "a.py", "severity": "P2"}])
    s = advance(s, "SPAWN_FIX", head="h2")
    s = advance(s, "BUILDER", family="google")
    s = advance(s, "REVIEW", family="openai", findings=[{"file": "a.py", "severity": "P2"}])
    assert s.phase == "REWRITE_REQUIRED"
    assert s.streak == 2
    with pytest.raises(CircuitOpen):
        advance(s, "FOLLOWUP", reason="issue-99")

    # CI_GREEN must not clobber REWRITE_REQUIRED
    s_ci = advance(s, "CI_GREEN")
    assert s_ci.phase == "REWRITE_REQUIRED"
    assert s_ci.safe() is False

    # SPLIT_AND_SIGNOFF must also reject FOLLOWUP and not be clobbered by CI_GREEN
    s_split = initial("product", "google")
    s_split = advance(
        s_split, "REVIEW", family="openai", findings=[{"file": "a.py", "severity": "P2"}]
    )
    s_split = advance(s_split, "SPLIT")
    assert s_split.phase == "SPLIT_AND_SIGNOFF"
    with pytest.raises(CircuitOpen):
        advance(s_split, "FOLLOWUP", reason="issue-100")
    s_split = advance(s_split, "CI_GREEN")
    assert s_split.phase == "SPLIT_AND_SIGNOFF"
    assert s_split.safe() is False


def test_attrition_and_rewrite_resets_streak_and_module() -> None:
    s = initial("product", "google")
    s = advance(s, "REVIEW", family="openai", findings=[{"file": "module.py", "severity": "P2"}])
    assert s.streak == 1 and s.module == "module.py" and s.phase == "FIX_REQUIRED"
    s = advance(s, "SPAWN_FIX", head="h2")
    assert s.author == ""
    # REVIEW before BUILDER (empty author) must be rejected
    with pytest.raises(CircuitOpen):
        advance(s, "REVIEW", family="openai", findings=[])
    s = advance(s, "BUILDER", family="google")
    # P3-only and clean reviews must NOT increment streak
    s = advance(s, "REVIEW", family="anthropic", findings=[{"file": "nit.py", "severity": "P3"}])
    assert s.streak == 1 and s.module == "module.py" and s.phase == "AWAITING_REVIEW"
    # Second P2 on same module hits attrition
    s = advance(s, "REVIEW", family="openai", findings=[{"file": "module.py", "severity": "P2"}])
    assert s.streak == 2
    assert s.phase == "REWRITE_REQUIRED"
    assert s.signal == "ESCALATE_MODEL_TIER"
    with pytest.raises(CircuitOpen):
        advance(s, "SPAWN_FIX", head="h3")

    rewritten = advance(s, "REWRITE", head="h3")
    assert rewritten.rewrites == 1
    assert rewritten.streak == 0
    assert rewritten.module == ""
    assert rewritten.followup == ""
    assert rewritten.phase == "AWAITING_REVIEW"


def test_round_cap_exhaustion_escalates_instead_of_stranding() -> None:
    limits = Limits(
        max_rounds=2, escalate_after_round=1, p2_fix_cap={"product": 3, "tooling_or_test": 1}
    )
    s = initial("product", "google")
    # Round 1 finding -> fix
    s = advance(s, "REVIEW", limits, family="openai", findings=[{"file": "a.py", "severity": "P2"}])
    assert s.rounds == 1 and s.phase == "FIX_REQUIRED"
    s = advance(s, "SPAWN_FIX", limits, head="h2")
    s = advance(s, "BUILDER", limits, family="google")
    # Round 2 (= max_rounds) finding -> must ESCALATE cleanly instead of stranding
    s = advance(s, "REVIEW", limits, family="openai", findings=[{"file": "b.py", "severity": "P2"}])
    assert s.rounds == 2
    assert s.phase == "ESCALATED"
    assert s.signal == "ESCALATE_MODEL_TIER"
    assert s.alert is True

    # Also verify SPAWN_FIX when rounds >= max_rounds escalates cleanly
    forced = State("h2", "product", "google", phase="FIX_REQUIRED", p2=1, rounds=2)
    esc = advance(forced, "SPAWN_FIX", limits, head="h3")
    assert esc.phase == "ESCALATED"
    assert esc.signal == "ESCALATE_MODEL_TIER"
    assert esc.alert is True


def test_merge_with_triaged_p2() -> None:
    s = initial()
    with pytest.raises(CircuitOpen):
        advance(s, "REVIEW", family="google", findings=[])
    s = advance(s, "REVIEW", family="openai", findings=[])
    with pytest.raises(CircuitOpen):
        advance(s, "REVIEW", family="openai", findings=[])
    s = advance(s, "REVIEW", family="anthropic", findings=[{"severity": "P2", "file": "a"}])
    s = advance(s, "CI_GREEN")
    assert s.phase == "FIX_REQUIRED"
    with pytest.raises(CircuitOpen):
        advance(s, "MERGE")
    changed = advance(s, "SPAWN_FIX", head="new")
    assert not changed.families and not changed.ci and not changed.followup
    s = advance(s, "FOLLOWUP", reason="issue-42")
    assert s.phase == "READY_TO_MERGE"
    assert advance(s, "MERGE").phase == "MERGED"


def test_timeout_clears_failed_brief_on_retry_and_parked_sla_alerting() -> None:
    s = advance(initial(), "TIMEOUT", brief="first")
    assert s.failed_brief == "first"
    with pytest.raises(CircuitOpen):
        advance(s, "TIMEOUT", brief="first")
    with pytest.raises(CircuitOpen):
        advance(s, "CI_REBASE", head="other")

    s = advance(s, "TIMEOUT", brief="second")
    assert s.phase == "SPLIT_AND_SIGNOFF"
    with pytest.raises(CircuitOpen):
        advance(s, "CI_REBASE", head="h2", brief="second")

    # Successful retry with a new brief clears failed_brief
    s = advance(s, "CI_REBASE", head="h2", brief="third")
    assert s.failed_brief == ""
    assert s.phase == "AWAITING_REVIEW"
    s = advance(s, "SPLIT")
    s = advance(s, "CI_REBASE", head="h3", brief="fourth")
    s = advance(s, "SPLIT")
    with pytest.raises(CircuitOpen):
        advance(s, "CI_REBASE", head="h4", brief="fifth")

    parked = advance(s, "PARK", reason="human", now=1000.0)
    assert parked.phase == "PARKED_ON_HUMAN"
    assert parked.alert is False
    assert parked.sla_expired is False

    # SLA_EXPIRE before SLA window must fail
    with pytest.raises(CircuitOpen):
        advance(parked, "SLA_EXPIRE", now=1000.0 + 3600.0)

    # SLA_EXPIRE after SLA window transitions to ESCALATED with alert=True
    expired = advance(parked, "SLA_EXPIRE", now=1000.0 + 24 * 3600.0)
    assert expired.phase == "ESCALATED"
    assert expired.alert is True
    assert expired.sla_expired is True
    assert expired.signal == "ESCALATE_MODEL_TIER"


def test_replay() -> None:
    adapter = TESTS_DIR / "replay_review_fsm_adapter.py"
    trace = REPO_ROOT / "specs" / "traces" / "review_lifecycle.itf.json"
    for flag in ("0", "1"):
        p = subprocess.run(
            [sys.executable, "-B", str(adapter), str(trace)],
            env=dict(os.environ, REPLAY_MUTANT=flag, PYTHONDONTWRITEBYTECODE="1"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p.returncode == int(flag), p.stderr
        if flag == "1":
            records = [json.loads(line) for line in p.stdout.splitlines()]
            assert len(records) == 4
            assert all(
                v["ss_verdict"] == 1
                and v["phase"] == "verdict"
                and v["trace"] == str(trace)
                and v["timed_out"] is False
                for v in records
            )
            assert [v["step"] for v in records] == [28, 44, 3, 15]


def test_typed_replay() -> None:
    adapter = next(
        a for a in load_config(REPO_ROOT).replay.adapters if a.name == "review-lifecycle-itf"
    )
    assert adapter.strict_kills and len(adapter.expected_kills) == 4
    outcome = run_adapter(REPO_ROOT, adapter)
    assert outcome.verdict == "PASSED", outcome.message
    assert len(outcome.mutant_results) == 4
    for r in outcome.mutant_results:
        assert r.status == "KILLED" and r.killed_by in adapter.expected_kills[r.mutant]


def test_zero_budget_sla() -> None:
    s = State("h", "product", "", 1)
    parked = advance(s, "PARK", reason="human", now=1)
    for now in (0, -1, True, float("nan"), float("inf")):
        with pytest.raises(CircuitOpen):
            advance(s, "PARK", reason="human", now=now)
        with pytest.raises(CircuitOpen):
            advance(parked, "SLA_EXPIRE", now=now)
    expired = advance(parked, "SLA_EXPIRE", now=1 + 24 * 3600)
    assert expired.phase == "ESCALATED" and expired.budget == 0
