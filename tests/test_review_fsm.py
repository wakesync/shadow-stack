import os
import subprocess
import sys

import pytest

from shadow_stack.review_fsm import CircuitOpen, State, advance


def initial() -> State:
    return State("h", "product", "google")


def test_attrition() -> None:
    s = initial()
    for i in range(14):
        try:
            if s.phase == "AWAITING_REVIEW":
                s = advance(
                    s, "REVIEW", family="openai", findings=[{"file": "module", "severity": "P2"}]
                )
            else:
                s = advance(s, "SPAWN_FIX", head=str(i))
        except CircuitOpen:
            assert i >= 3
        if i >= 2:
            assert s.phase == "REWRITE_REQUIRED"
    assert s.signal == "ESCALATE_MODEL_TIER"
    assert advance(s, "REWRITE", head="next").rewrites == 1


def test_merge() -> None:
    s = initial()
    with pytest.raises(CircuitOpen):
        advance(s, "REVIEW", family="google", findings=[])
    s = advance(s, "REVIEW", family="openai", findings=[])
    with pytest.raises(CircuitOpen):
        advance(s, "REVIEW", family="openai", findings=[])
    s = advance(s, "REVIEW", family="anthropic", findings=[{"severity": "P2", "file": "a"}])
    s = advance(s, "CI_GREEN")
    with pytest.raises(CircuitOpen):
        advance(s, "MERGE")
    changed = advance(s, "SPAWN_FIX", head="new")
    assert not changed.families and not changed.ci
    s = advance(s, "FOLLOWUP", reason="issue-42")
    assert advance(s, "MERGE").phase == "MERGED"


def test_timeout() -> None:
    s = advance(initial(), "TIMEOUT", brief="first")
    with pytest.raises(CircuitOpen):
        advance(s, "TIMEOUT", brief="first")
    with pytest.raises(CircuitOpen):
        advance(s, "CI_REBASE", head="other")
    s = advance(s, "TIMEOUT", brief="second")
    for i in range(2):
        s = advance(s, "CI_REBASE", head=str(i), brief="third")
        s = advance(s, "SPLIT")
    with pytest.raises(CircuitOpen):
        advance(s, "CI_REBASE", head="other", brief="third")
    assert advance(s, "PARK", reason="human").phase == "PARKED_ON_HUMAN"


def test_replay() -> None:
    for flag in ("0", "1"):
        p = subprocess.run(
            [
                sys.executable,
                "tests/replay_review_fsm_adapter.py",
                "specs/traces/review_lifecycle.itf.json",
            ],
            env=dict(os.environ, REPLAY_MUTANT=flag),
            capture_output=True,
            text=True,
        )
        assert p.returncode == int(flag), p.stderr
        if flag == "1":
            assert "mutant killed: p2-cap: inv_no_p2_doom_loop" in p.stderr
