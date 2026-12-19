import json
import sys
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from shadow_stack.config import ReplayAdapterConfig
from shadow_stack.replay import run_adapter

INV = "inv_no_p2_doom_loop"
RECORD = dict(
    ss_verdict=1,
    phase="verdict",
    mutant="m",
    killed_by=INV,
    trace="a.json",
    step=1,
    timed_out=False,
)


def adapter(root: Path, output: str = "", code: int = 1) -> ReplayAdapterConfig:
    (root / "a.json").write_text('{"states":[{"mbt::actionTaken":"init"},{"event":"go"}]}')
    script = f"""import os, sys, time
if os.getenv('REPLAY_MUTANT'):
    print('log')
    print({output!r})
    print('  ')
    if {code} == -1: time.sleep(10)
    sys.exit({code})
"""
    return ReplayAdapterConfig(
        "test", "*.json", (sys.executable, "-c", script), mutant_env_value="m", strict_kills=True
    )


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({}, "KILLED"),
        ({"phase": "setup"}, "INFRA_FAIL"),
        ({"killed_by": "inv_other"}, "WRONG_KILL"),
        ({"timed_out": True}, "INFRA_FAIL"),
        ({"mutant": "other"}, "INCONCLUSIVE"),
        ({"ss_verdict": True}, "INCONCLUSIVE"),
        ({"step": False}, "INCONCLUSIVE"),
        ({"timed_out": 0}, "INCONCLUSIVE"),
        ({"extra": float("nan")}, "INCONCLUSIVE"),
    ],
)
def test_attribution(tmp_path: Path, changes: dict[str, object], status: str) -> None:
    cfg = adapter(tmp_path, json.dumps({**RECORD, **changes}))
    result = run_adapter(tmp_path, replace(cfg, strict_kills=False, expected_kills={"m": (INV,)}))
    assert result.mutant_results[0].status == status
    assert (result.verdict == "PASSED") == (status == "KILLED")
    assert status in result.message
    assert status in json.dumps(asdict(result))


@pytest.mark.parametrize("code", [0, 1, 127])
def test_no_verdict(tmp_path: Path, code: int) -> None:
    result = run_adapter(tmp_path, adapter(tmp_path, '{"ss_verdict":', code))
    assert result.verdict == "FAILED"
    assert result.mutant_results[0].status == ("SURVIVED" if not code else "INCONCLUSIVE")


def test_each_mutant_needs_its_own_verdict(tmp_path: Path) -> None:
    cfg = adapter(tmp_path, json.dumps(RECORD))
    result = run_adapter(tmp_path, replace(cfg, expected_kills={"m": (INV,), "n": (INV,)}))
    assert result.verdict == "FAILED"
    assert [(r.mutant, r.status) for r in result.mutant_results] == [
        ("m", "KILLED"),
        ("n", "INCONCLUSIVE"),
    ]


def test_timeout(tmp_path: Path) -> None:
    cfg = replace(adapter(tmp_path, code=-1), timeout_seconds=0.4)
    assert run_adapter(tmp_path, cfg).mutant_results[0].status == "INFRA_FAIL"
    expected = replace(cfg, expected_kills={"m": ("TIMEOUT",)})
    assert run_adapter(tmp_path, expected).verdict == "PASSED"


def test_legacy_and_coverage(tmp_path: Path) -> None:
    cfg = replace(adapter(tmp_path), strict_kills=False, declared_actions=("go",))
    result = run_adapter(tmp_path, cfg)
    assert result.verdict == "PASSED"
    assert "legacy_kill_semantics" in result.warnings
    assert "undeclared_action" in result.warnings
    assert result.seen_actions == ("go", "init")
    assert result.undeclared_actions == ("init",)
    missing = run_adapter(tmp_path, replace(cfg, declared_actions=("stop",)))
    assert missing.verdict == "FAILED" and "missing_witness" in missing.message
    assert missing.missing_actions == ("stop",)
