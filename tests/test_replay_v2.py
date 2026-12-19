import json
import os
import shutil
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
    script = f"""import os, signal, sys, time
if os.getenv('REPLAY_MUTANT'):
    print('log')
    print({output!r}, flush=True)
    if {code} == -9: os.kill(os.getpid(), signal.SIGKILL)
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
        ({"extra": "a\u2028b\u2029c"}, "KILLED"),
        ({"trace": "./a.json"}, "KILLED"),
        *[
            ({"trace": t}, "INCONCLUSIVE")
            for t in ("", "   ", "other.json", "../../etc/passwd", "\0")
        ],
        *[
            ({"killed_by": k}, "INCONCLUSIVE")
            for k in (None, "", "   ", "timeout", " timeout ", f" {INV} ")
        ],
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
    cfg = adapter(tmp_path, json.dumps({**RECORD, **changes}, ensure_ascii=False))
    result = run_adapter(tmp_path, replace(cfg, strict_kills=False, expected_kills={"m": (INV,)}))
    assert result.mutant_results[0].status == status
    assert result.verdict == {"KILLED": "PASSED", "INFRA_FAIL": "INFRA_FAIL"}.get(status, "FAILED")
    assert result.mutant_results[0].trace == "a.json"
    assert status in result.message
    assert status in json.dumps(asdict(result))


@pytest.mark.parametrize(
    ("code", "status"),
    [(0, "SURVIVED"), (1, "INCONCLUSIVE"), (2, "INCONCLUSIVE"), (127, "INFRA_FAIL")],
)
def test_no_verdict(tmp_path: Path, code: int, status: str) -> None:
    cfg = adapter(tmp_path, '{"ss_verdict":' if code == 1 else "", code)
    result = run_adapter(tmp_path, cfg)
    assert result.verdict == ("INFRA_FAIL" if code == 127 else "FAILED")
    assert result.mutant_results[0].status == status
    if code == 127:
        assert run_adapter(tmp_path, replace(cfg, strict_kills=False)).verdict == "INFRA_FAIL"


def test_trace_symlink_loop(tmp_path: Path) -> None:
    os.symlink("loop", tmp_path / "loop")
    cfg = adapter(tmp_path, json.dumps({**RECORD, "trace": "loop"}))
    assert run_adapter(tmp_path, cfg).mutant_results[0].status == "INCONCLUSIVE"


def test_legacy_signal_crash(tmp_path: Path) -> None:
    cfg = replace(adapter(tmp_path, code=-9), strict_kills=False)
    assert run_adapter(tmp_path, cfg).mutant_results[0].status == "INCONCLUSIVE"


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


@pytest.mark.parametrize(
    ("phase", "code", "status"),
    [
        ("setup", 0, "INFRA_FAIL"),
        ("setup", 127, "INFRA_FAIL"),
        ("verdict", 127, "INFRA_FAIL"),
        ("verdict", 0, "SURVIVED"),
        ("verdict", -9, "INCONCLUSIVE"),
        ("verdict", 2, "KILLED"),
    ],
)
def test_reported_timeout(tmp_path: Path, phase: str, code: int, status: str) -> None:
    cfg = adapter(tmp_path, json.dumps(dict(RECORD, phase=phase, timed_out=True)), code)
    result = run_adapter(tmp_path, replace(cfg, expected_kills={"m": ("timeout",)}))
    r = result.mutant_results[0]
    assert r.status == status and r.timed_out and r.exit_code == code
    assert result.verdict == {"KILLED": "PASSED", "INFRA_FAIL": "INFRA_FAIL"}.get(status, "FAILED")


def test_unconstrained(tmp_path: Path) -> None:
    result = run_adapter(tmp_path, adapter(tmp_path, json.dumps(RECORD)))
    assert result.verdict == "PASSED" and "unconstrained_kill" in result.warnings
    cfg = adapter(tmp_path, json.dumps(dict(RECORD, killed_by=" timeout ")))
    assert run_adapter(tmp_path, cfg).mutant_results[0].status == "INCONCLUSIVE"


def test_action_priority(tmp_path: Path) -> None:
    cfg = replace(adapter(tmp_path), declared_actions=("go", "init"))
    (tmp_path / "a.json").write_text(
        json.dumps(
            {
                "states": [
                    {"mbt::actionTaken": " init ", "#meta": {"action": "fake"}},
                    {
                        "mbt::actionTaken": " ",
                        "#meta": {"action": " go "},
                        "action_taken": "fake",
                        "event": "fake",
                    },
                    {"event": "   "},
                ]
            }
        )
    )
    result = run_adapter(tmp_path, cfg, verify_mutant=False)
    assert result.verdict == "PASSED" and result.seen_actions == ("go", "init")
    assert (
        run_adapter(tmp_path, replace(cfg, declared_actions=("fake",)), verify_mutant=False).verdict
        == "FAILED"
    )


@pytest.mark.parametrize(
    ("first", "second", "status", "trace"),
    [
        ("other", INV, "KILLED", "b.json"),
        (None, INV, "KILLED", "b.json"),
        ("other", None, "WRONG_KILL", "a.json"),
        (None, "other", "WRONG_KILL", "b.json"),
        (None, "survive", "INCONCLUSIVE", "a.json"),
        ("setup", INV, "INFRA_FAIL", "a.json"),
    ],
)
def test_multi_trace(
    tmp_path: Path, first: str | None, second: str | None, status: str, trace: str
) -> None:
    cfg = adapter(tmp_path)
    shutil.copy(tmp_path / "a.json", tmp_path / "b.json")
    script = f"""import json, os, sys
if os.getenv('REPLAY_MUTANT'):
    trace=sys.argv[1]
    killer={first!r} if trace=='a.json' else {second!r}
    print(json.dumps(dict({RECORD!r},trace=trace,killed_by=killer,phase='setup' if killer=='setup' else 'verdict')))
    sys.exit(int(killer!='survive'))
"""
    result = run_adapter(
        tmp_path, replace(cfg, command=(sys.executable, "-c", script), expected_kills={"m": (INV,)})
    )
    (r,) = result.mutant_results
    assert (r.status, r.trace) == (status, trace)
    assert (result.verdict == "PASSED") == (status == "KILLED")


@pytest.mark.skipif(not shutil.which("node"), reason="requires Node")
def test_node_adapter() -> None:
    from shadow_stack.replay import _run_mutant  # pyright: ignore[reportPrivateUsage]

    root = Path(__file__).resolve().parents[1] / "examples/ts-replay-adapter"
    cfg = ReplayAdapterConfig(
        "node",
        "example.itf.json",
        ("node", "example_adapter.ts"),
        strict_kills=True,
        expected_kills={"1": ("active_set",)},
        declared_actions=("init", "acquire", "release"),
    )
    result = run_adapter(root, cfg)
    assert result.verdict == "PASSED"
    assert result.mutant_results[0].killed_by == "active_set"
    assert type(result.mutant_results[0].step) is int
    wrong = run_adapter(root, replace(cfg, expected_kills={"1": ("owner_map",)}))
    assert wrong.mutant_results[0].status == "WRONG_KILL"
    assert wrong.verdict == "FAILED"
    missing = _run_mutant(root, cfg, "1", "missing.json")
    assert missing.phase == "setup" and missing.status == "INFRA_FAIL"


def test_legacy_reported_timeout(tmp_path: Path) -> None:
    cfg = replace(adapter(tmp_path, json.dumps(dict(RECORD, timed_out=True))), strict_kills=False)
    assert run_adapter(tmp_path, cfg).mutant_results[0].status == "INFRA_FAIL"
