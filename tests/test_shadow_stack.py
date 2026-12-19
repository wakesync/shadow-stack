"""Comprehensive unit, adversarial, and integration tests for Shadow Stack."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.cache import StepCache, compute_gate_input_digest, expand_input_globs
from shadow_stack.cli import main as cli_main
from shadow_stack.config import (
    ConfigError,
    DoomLoopConfig,
    GateSpec,
    HygieneConfig,
    LogCheckerConfig,
    PatchGuardConfig,
    ReplayAdapterConfig,
    ReplayConfig,
    SpecDriftConfig,
    VacuityConfig,
    load_config,
)
from shadow_stack.doom_loop import (
    DoomLoopGuard,
    LoopDecision,
    compute_diff_hash,
    extract_failure_signatures,
    normalize_failure_signature,
    run_level_failure_marker,
    select_next_reviewer_family,
)
from shadow_stack.hygiene import run_hygiene_check
from shadow_stack.patch_guard import (
    PatchEntry,
    check_entries,
    collect_git_entries,
    glob_to_regex,
    parse_unified_diff,
    path_matches_any,
    run_patch_guard,
)
from shadow_stack.replay import run_all_replays
from shadow_stack.runner import inspect_manifest, run_gates, verify_receipt
from shadow_stack.scaffold import (
    ScaffoldError,
    detect_language,
    init_repo,
    resolve_scaffold_target,
    run_doctor,
    write_scaffold_file,
)
from shadow_stack.spec_drift import compute_covered_digest, run_spec_drift_check
from shadow_stack.vacuity import check_test_output_vacuity, run_vacuity_check


def _write_toml(root: Path, body: str) -> Path:
    path = root / "shadow-stack.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_step_cache_refuses_failures_and_dirty_trees(tmp_path: Path) -> None:
    cache = StepCache(tmp_path / "cache.sqlite")
    with pytest.raises(ValueError, match="Refusing to cache non-passing"):
        cache.put(
            run_id="r1",
            gate_name="test",
            input_digest="abc",
            receipt={"gate": "test", "verdict": "FAILED", "ok": False, "tree_clean": True},
        )
    with pytest.raises(ValueError, match="Refusing to cache non-passing"):
        cache.put(
            run_id="r2",
            gate_name="test",
            input_digest="abc",
            receipt={"gate": "test", "verdict": "INFRA_FAIL", "ok": False, "tree_clean": True},
        )
    with pytest.raises(ValueError, match="dirty-tree"):
        cache.put(
            run_id="r3",
            gate_name="test",
            input_digest="abc",
            receipt={"gate": "test", "verdict": "PASSED", "ok": True, "tree_clean": False},
        )
    assert cache.ledger_count() == 0

    good = {
        "run_id": "r",
        "outputs_digest": "a" * 64,
        "exit": 0,
        "status": "PASSED",
        "commands": [dict(cmd=["true"], stdout="", stderr="", returncode=0, timed_out=False)],
        "gate": "test",
        "verdict": "PASSED",
        "ok": True,
        "tree_clean": True,
    }
    cache.put(run_id="r4", gate_name="test", input_digest="abc", receipt=good)
    assert cache.get("test", "abc") == good
    assert cache.ledger_count() == 1


def test_runner_dag_cache_and_receipt_verification(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    _write_toml(
        tmp_path,
        f"""
[project]
name = "demo"
watched_paths = ["src", "shadow-stack.toml"]

[gates.step_a]
commands = [["{sys.executable}", "-c", "print('ok a')"]]
inputs = ["src/**/*.py"]

[gates.step_b]
commands = [["{sys.executable}", "-c", "print('ok b')"]]
inputs = ["src/**/*.py"]
depends_on = ["step_a"]
""",
    )
    cfg = load_config(tmp_path)
    _git(tmp_path, "init", "-q")
    (tmp_path / ".gitignore").write_text(".runs/\n.flows/\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-m", "init")
    first = run_gates(cfg, ["all"], use_cache=True)
    assert first.ok is True
    assert first.verdict == "PASSED"
    assert first.expected_targets == ("step_a", "step_b")
    assert all(not g["cache_hit"] for g in first.gates)

    second = run_gates(cfg, ["all"], use_cache=True)
    assert second.ok is True
    assert all(g["cache_hit"] for g in second.gates)

    # Mutating an input invalidates cache digest.
    (tmp_path / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
    _git(tmp_path, "commit", "-m", "update input", "src/app.py")
    third = run_gates(cfg, ["all"], use_cache=True)
    assert third.ok is True
    assert all(not g["cache_hit"] for g in third.gates)

    raw_receipt = json.loads(third.receipt_path.read_text(encoding="utf-8"))
    ok, errs = verify_receipt(raw_receipt, required_targets=["step_a", "step_b"])
    assert ok is True
    assert errs == []


def test_runner_fail_closed_timeout_mutation_and_cycle(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.txt").write_text("clean\n", encoding="utf-8")

    # Dependency cycle rejected on load.
    _write_toml(
        tmp_path,
        f"""
[gates.a]
commands = [["{sys.executable}", "-c", "pass"]]
depends_on = ["b"]

[gates.b]
commands = [["{sys.executable}", "-c", "pass"]]
depends_on = ["a"]
""",
    )
    with pytest.raises(ConfigError, match="Cyclic gate dependency"):
        load_config(tmp_path)

    # Timeout -> INFRA_FAIL, never cached.
    _write_toml(
        tmp_path,
        f"""
[project]
watched_paths = ["src"]

[gates.slow]
commands = [["{sys.executable}", "-c", "import time; time.sleep(2)"]]
inputs = ["src/**/*"]
timeout_seconds = 0.2
""",
    )
    cfg = load_config(tmp_path)
    res_timeout = run_gates(cfg, ["slow"], use_cache=True)
    assert res_timeout.verdict == "INFRA_FAIL"
    assert res_timeout.ok is False

    # Mutating watched tree -> INFRA_FAIL.
    _write_toml(
        tmp_path,
        f"""
[project]
watched_paths = ["src"]

[gates.mutator]
commands = [["{sys.executable}", "-c", "open('src/a.txt', 'w').write('mutated')"]]
inputs = ["src/**/*"]
""",
    )
    cfg_mut = load_config(tmp_path)
    res_mut = run_gates(cfg_mut, ["mutator"], use_cache=True)
    assert res_mut.verdict == "INFRA_FAIL"
    assert res_mut.gates[0]["tree_clean"] is False


def test_verify_receipt_rejects_missing_and_duplicate_targets() -> None:
    bad_missing: dict[str, Any] = {
        "verdict": "PASSED",
        "ok": True,
        "expected_targets": ["a", "b"],
        "gates": [{"gate": "a", "verdict": "PASSED", "ok": True, "tree_clean": True}],
    }
    ok, errs = inspect_manifest(bad_missing)
    assert ok is False
    assert any("Missing expected" in e for e in errs)

    bad_dup: dict[str, Any] = {
        "verdict": "PASSED",
        "ok": True,
        "expected_targets": ["a"],
        "gates": [
            {"gate": "a", "verdict": "PASSED", "ok": True, "tree_clean": True},
            {"gate": "a", "verdict": "PASSED", "ok": True, "tree_clean": True},
        ],
    }
    ok_dup, errs_dup = inspect_manifest(bad_dup)
    assert ok_dup is False
    assert any("Duplicate gate" in e for e in errs_dup)


def test_hygiene_detects_secrets_home_paths_em_dash_and_denylist_without_leaking(
    tmp_path: Path,
) -> None:
    fake_secret = "sk" + "-ant-FAKEVALUE123456789012345"
    fake_home = "/" + "home" + "/alice/secret.txt"
    (tmp_path / "leak.txt").write_text(
        f"token={fake_secret}\npath={fake_home}\ntext=bad \u2014 dash\nhost=internal-box-99\n",
        encoding="utf-8",
    )
    cfg = HygieneConfig(denylist=("internal-box-99",))
    findings = run_hygiene_check(tmp_path, cfg)
    rules = {f.rule for f in findings}
    assert rules == {"secret", "home-path", "em-dash", "denylist"}
    # Ensure secret payload is never echoed in finding messages.
    assert all(fake_secret not in f.message for f in findings)


def test_vacuity_catches_quint_dafny_and_zero_tests(tmp_path: Path) -> None:
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "bad.qnt").write_text(
        "module bad {\n  val inv = true\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "specs" / "bad.dfy").write_text(
        "method {:verify false} Foo() ensures true { assume false; }\n",
        encoding="utf-8",
    )
    (tmp_path / "Makefile").write_text(
        "verify:\n\tquint run specs/bad.qnt\n",
        encoding="utf-8",
    )
    (tmp_path / "shadow-stack.toml").write_text(
        '[gates.qbad]\ncommands = [["quint", "run", "specs/bad.qnt"]]\n'
        '[gates.qok]\ncommands = [["quint", "run", "--invariant=inv", "specs/ok.qnt"]]\n',
        encoding="utf-8",
    )
    findings = run_vacuity_check(tmp_path, VacuityConfig())
    rules = {f.rule for f in findings}
    assert "missing-spec-header" in rules
    assert "quint-trivial-invariant" in rules
    assert "quint-no-actions" in rules
    assert "dafny-verify-false" in rules
    assert "dafny-assume-false" in rules
    assert "quint-run-missing-invariant" in rules
    toml_quint = [
        f
        for f in findings
        if f.path == "shadow-stack.toml" and f.rule == "quint-run-missing-invariant"
    ]
    assert len(toml_quint) == 1
    assert "qbad" in toml_quint[0].message

    # Zero-test and all-skipped output detection.
    assert check_test_output_vacuity("test", "collected 0 items\nno tests ran in 0.01s")
    assert check_test_output_vacuity("test", "5 skipped in 0.02s")
    assert not check_test_output_vacuity("test", "12 passed, 1 skipped in 0.10s")
    assert not check_test_output_vacuity("test", "INFO server listening seats=2 skipped=0")


def test_spec_drift_digest_and_git_sha(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "specs").mkdir()
    impl = tmp_path / "src" / "core.py"
    impl.write_text("v = 1\n", encoding="utf-8")

    # Digest mode passes when matching, fails when implementation changes.
    digest = compute_covered_digest(tmp_path, ("src/core.py",))
    spec = tmp_path / "specs" / "core.qnt"
    spec.write_text(
        f"// covered_files: src/core.py\n// last_checked_digest: {digest}\nmodule core {{}}\n",
        encoding="utf-8",
    )
    assert run_spec_drift_check(tmp_path, SpecDriftConfig()) == []

    impl.write_text("v = 2\n", encoding="utf-8")
    drifted = run_spec_drift_check(tmp_path, SpecDriftConfig())
    assert len(drifted) == 1
    assert drifted[0].rule == "spec-digest-drift"

    # Git SHA mode catches uncommitted/committed edits since anchor.
    subprocess.run(["git", "init", "-b", "main"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)
    head_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout.strip()
    spec.write_text(
        f"// covered_files: src/core.py\n// last_checked_sha: {head_sha}\nmodule core {{}}\n",
        encoding="utf-8",
    )
    assert run_spec_drift_check(tmp_path, SpecDriftConfig()) == []
    impl.write_text("v = 3\n", encoding="utf-8")
    sha_drift = run_spec_drift_check(tmp_path, SpecDriftConfig())
    assert len(sha_drift) == 1
    assert sha_drift[0].rule == "spec-sha-drift"


def test_doom_loop_breakers_and_reviewer_rotation(tmp_path: Path) -> None:
    cfg = DoomLoopConfig(
        max_retries_per_signature=2,
        max_identical_diff_count=2,
        max_consecutive_same_test_fail=3,
        reviewer_families=("anthropic", "openai", "google"),
    )
    guard = DoomLoopGuard(tmp_path / "loop", cfg)

    # Missing receipt -> fail closed.
    missing = guard.record_attempt(
        task_id="t0", receipt_path=tmp_path / "does-not-exist.json", diff_text="diff a"
    )
    assert missing.decision == "ESCALATE_MISSING_RECEIPT"
    assert missing.should_escalate is True

    # Identical diff twice -> escalate.
    r_fail = tmp_path / "fail.json"
    r_fail.write_text(
        json.dumps(
            {
                "verdict": "FAILED",
                "ok": False,
                "expected_targets": ["test"],
                "gates": [
                    {
                        "gate": "test",
                        "verdict": "FAILED",
                        "ok": False,
                        "error": "boom at 2026-12-08T12:00:00Z",
                        "commands": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    d1 = guard.record_attempt(
        task_id="t1", receipt_path=r_fail, diff_text="+a = 1", author_family="google"
    )
    assert d1.decision == "CONTINUE"
    assert d1.recommended_reviewer_family in ("anthropic", "openai")
    d2 = guard.record_attempt(
        task_id="t1", receipt_path=r_fail, diff_text="+a = 1", author_family="google"
    )
    assert d2.decision == "ESCALATE_IDENTICAL_DIFF"
    assert d2.should_escalate is True

    # Failure signature normalization strips timestamps/line numbers and triggers retry budget.
    s1 = normalize_failure_signature("test", "err at foo.py:12 2026-12-08T10:00:00Z")
    s2 = normalize_failure_signature("test", "err at foo.py:99 2026-12-09T11:22:33Z")
    assert s1 == s2
    assert compute_diff_hash("index aaa..bbb\n+line\n") == compute_diff_hash(
        "index ccc..ddd\n+line\n"
    )

    for i in range(1, 4):
        dec = guard.record_attempt(task_id="t2", receipt_path=r_fail, diff_text=f"+try = {i}")
        if i <= 2:
            assert dec.decision == "CONTINUE"
        else:
            assert dec.decision == "ESCALATE_RETRY_BUDGET"

    # Reviewer rotation skips author and rotates least-recently-used.
    assert (
        select_next_reviewer_family(("anthropic", "openai", "google"), author_family="google")
        == "anthropic"
    )
    assert (
        select_next_reviewer_family(
            ("anthropic", "openai", "google"),
            author_family="google",
            recent_reviewers=["anthropic"],
        )
        == "openai"
    )


def _run_level_receipt(tmp_path: Path, name: str, **fields: Any) -> Path:
    payload: dict[str, Any] = {"verdict": "INFRA_FAIL", "ok": False, "expected_targets": []}
    payload.update(fields)
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _loop_guard(tmp_path: Path) -> DoomLoopGuard:
    cfg = DoomLoopConfig(
        max_retries_per_signature=2,
        max_identical_diff_count=2,
        max_consecutive_same_test_fail=3,
        reviewer_families=("anthropic", "openai", "google"),
    )
    return DoomLoopGuard(tmp_path / "loop", cfg)


def test_doom_loop_run_level_failure_extraction_is_deterministic() -> None:
    empty: dict[str, Any] = {
        "verdict": "INFRA_FAIL",
        "ok": False,
        "error": "No gate targets configured or requested (fail-closed)",
        "expected_targets": [],
        "gates": [],
    }
    failing, sigs = extract_failure_signatures(empty)
    assert failing == ("__run__:INFRA_FAIL",)
    assert sigs == (
        normalize_failure_signature(
            "__run__:INFRA_FAIL", "No gate targets configured or requested (fail-closed)"
        ),
    )
    assert extract_failure_signatures(dict(empty)) == (failing, sigs)

    # No error text falls back to a fixed placeholder, never to an empty signature set.
    for no_error in ({}, {"error": ""}, {"error": None}, {"error": "   "}):
        bare: dict[str, Any] = {"verdict": "INFRA_FAIL", "ok": False, "gates": [], **no_error}
        assert extract_failure_signatures(bare) == (
            ("__run__:INFRA_FAIL",),
            (normalize_failure_signature("__run__:INFRA_FAIL", "empty-gates"),),
        )

    # Volatile noise in the run-level error is normalized like any gate error.
    noisy_a: dict[str, Any] = {
        **empty,
        "error": "self-check failed at /tmp/a1/r.json:12 2026-12-08T10:00:00Z",
    }
    noisy_b: dict[str, Any] = {
        **empty,
        "error": "self-check failed at /tmp/b2/r.json:99 2026-12-09T11:22:33Z",
    }
    assert extract_failure_signatures(noisy_a) == extract_failure_signatures(noisy_b)
    # Distinct errors and distinct verdicts get distinct budgets.
    assert extract_failure_signatures(noisy_a)[1] != sigs
    failed_run: dict[str, Any] = {**empty, "verdict": "FAILED"}
    assert extract_failure_signatures(failed_run)[0] == ("__run__:FAILED",)
    assert extract_failure_signatures(failed_run)[1] != sigs

    # Every shape of "nobody is blamed" is covered, not only `gates: []`.
    all_passed: list[dict[str, Any]] = [
        {"gate": "lint", "verdict": "PASSED", "ok": True, "tree_clean": True, "commands": []}
    ]
    for gates_value in ("not-a-list", None, {"lint": "FAILED"}, ["junk", 3], all_passed):
        shaped: dict[str, Any] = {**empty, "gates": gates_value}
        assert extract_failure_signatures(shaped) == (failing, sigs), gates_value
    no_gates_key = {k: v for k, v in empty.items() if k != "gates"}
    assert extract_failure_signatures(no_gates_key) == (failing, sigs)

    # Verdict and ok disagree: still non-passing, still attributed.
    assert extract_failure_signatures({"verdict": "PASSED", "ok": False, "gates": []})[0] == (
        "__run__:PASSED_NOT_OK",
    )
    assert extract_failure_signatures({"verdict": "PASSED", "ok": "true", "gates": []})[0] == (
        "__run__:PASSED_NOT_OK",
    )
    assert extract_failure_signatures({"verdict": "INFRA_FAIL", "ok": True, "gates": []})[0] == (
        "__run__:INFRA_FAIL",
    )
    # Missing, non-string, or hostile verdicts yield a bounded, safe marker.
    assert run_level_failure_marker({}) == "__run__:UNKNOWN"
    assert run_level_failure_marker({"verdict": 7}) == "__run__:UNKNOWN"
    assert run_level_failure_marker({"verdict": "  "}) == "__run__:UNKNOWN"
    hostile = run_level_failure_marker({"verdict": "A B/../c\n" + "x" * 200})
    assert hostile.startswith("__run__:A_B_.._c_") and len(hostile) <= len("__run__:") + 40

    # A genuinely passing receipt and a receipt with a real failing gate are unchanged.
    assert extract_failure_signatures(
        {"verdict": "PASSED", "ok": True, "expected_targets": ["lint"], "gates": all_passed}
    ) == ((), ())
    assert extract_failure_signatures({"verdict": "PASSED", "ok": True, "gates": []}) == ((), ())
    real: dict[str, Any] = {
        "verdict": "FAILED",
        "ok": False,
        "error": "run-level text must not add a second signature",
        "gates": [{"gate": "test", "verdict": "FAILED", "error": "boom", "commands": []}],
    }
    assert extract_failure_signatures(real) == (
        ("test",),
        (normalize_failure_signature("test", "boom"),),
    )


def test_doom_loop_run_level_infra_fail_hits_retry_budget(tmp_path: Path) -> None:
    guard = _loop_guard(tmp_path)
    receipt = _run_level_receipt(
        tmp_path, "empty.json", error="No gate targets configured or requested", gates=[]
    )
    decisions = [
        guard.record_attempt(task_id="budget", receipt_path=receipt, diff_text=f"+try = {i}")
        for i in range(1, 5)
    ]
    assert [d.decision for d in decisions] == [
        "CONTINUE",
        "CONTINUE",
        "ESCALATE_RETRY_BUDGET",
        "ESCALATE_RETRY_BUDGET",
    ]
    assert all(len(d.failure_signatures) == 1 for d in decisions)
    assert decisions[2].should_escalate is True
    assert decisions[2].failure_signatures[0].startswith("__run__:INFRA_FAIL:")
    state = guard.load_state("budget")
    assert state["signature_counts"] == {decisions[0].failure_signatures[0]: 4}
    assert [a["failing_gates"] for a in state["attempts"]] == [["__run__:INFRA_FAIL"]] * 4

    # Same behaviour with no diff at all (the shape that used to loop forever).
    no_diff = [
        guard.record_attempt(task_id="no-diff", receipt_path=receipt, diff_text="")
        for _ in range(3)
    ]
    assert [d.decision for d in no_diff] == ["CONTINUE", "CONTINUE", "ESCALATE_RETRY_BUDGET"]


def test_doom_loop_run_level_infra_fail_hits_stagnation(tmp_path: Path) -> None:
    guard = _loop_guard(tmp_path)
    # A different run-level error every time never exhausts one signature
    # budget, so only the stagnation breaker can stop this loop.
    decisions: list[LoopDecision] = []
    for i in range(1, 4):
        receipt = _run_level_receipt(tmp_path, f"r{i}.json", error=f"distinct cause {i}", gates=[])
        decisions.append(guard.record_attempt(task_id="stag", receipt_path=receipt, diff_text=""))
    assert [d.decision for d in decisions] == ["CONTINUE", "CONTINUE", "ESCALATE_STAGNANT_FAILURE"]
    assert len({d.failure_signatures for d in decisions}) == 3
    assert "__run__:INFRA_FAIL" in decisions[2].reason

    # A change of run verdict is a change of failing set and restarts the run.
    guard.reset("stag")
    kinds = ["INFRA_FAIL", "INFRA_FAIL", "FAILED", "FAILED", "FAILED"]
    mixed: list[LoopDecision] = []
    for i, verdict in enumerate(kinds):
        receipt = _run_level_receipt(
            tmp_path, f"m{i}.json", verdict=verdict, error=f"cause {i}", gates=[]
        )
        mixed.append(guard.record_attempt(task_id="stag", receipt_path=receipt, diff_text=""))
    assert [d.decision for d in mixed] == [
        "CONTINUE",
        "CONTINUE",
        "CONTINUE",
        "CONTINUE",
        "ESCALATE_STAGNANT_FAILURE",
    ]

    # Passing receipts are unaffected and still complete.
    ok = tmp_path / "ok.json"
    ok.write_text(
        json.dumps(
            {
                "verdict": "PASSED",
                "ok": True,
                "expected_targets": ["lint"],
                "gates": [
                    {
                        "gate": "lint",
                        "verdict": "PASSED",
                        "ok": True,
                        "tree_clean": True,
                        "commands": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    done = guard.record_attempt(task_id="stag", receipt_path=ok, diff_text="")
    assert done.decision == "ESCALATE_MISSING_RECEIPT" and "unbound" in done.reason


def test_doom_loop_never_continues_forever_on_real_empty_run_receipt(tmp_path: Path) -> None:
    # End to end: the gate runner's own run-level INFRA_FAIL receipt (no gates
    # configured) must be stopped by the loop guard within the retry budget.
    _write_toml(tmp_path, '[project]\nname = "empty"\n')
    cfg = load_config(tmp_path)
    guard = DoomLoopGuard(tmp_path / cfg.doom_loop.state_dir, cfg.doom_loop)
    seen: list[str] = []
    for _ in range(cfg.doom_loop.max_retries_per_signature + 1):
        summary = run_gates(cfg, ["all"], use_cache=False)
        assert summary.verdict == "INFRA_FAIL" and summary.gates == ()
        decision = guard.record_attempt(
            task_id="e2e", receipt_path=summary.receipt_path, diff_text=""
        )
        seen.append(decision.decision)
    assert seen[-1] == "ESCALATE_RETRY_BUDGET"
    assert set(seen[:-1]) == {"CONTINUE"}


def test_replay_kills_mutant_and_catches_surviving_mutant(tmp_path: Path) -> None:
    traces_dir = tmp_path / "traces"
    traces_dir.mkdir()
    (traces_dir / "t.itf.json").write_text(
        json.dumps({"vars": ["x"], "states": [{"x": 0}, {"x": 1}]}),
        encoding="utf-8",
    )

    good_adapter = tmp_path / "good_adapter.py"
    good_adapter.write_text(
        "import os, sys\nsys.exit(1 if os.environ.get('REPLAY_MUTANT') == '1' else 0)\n",
        encoding="utf-8",
    )
    vacuous_adapter = tmp_path / "vacuous_adapter.py"
    vacuous_adapter.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")

    cfg = ReplayConfig(
        adapters=(
            ReplayAdapterConfig(
                name="good",
                trace_glob="traces/*.itf.json",
                command=(sys.executable, str(good_adapter)),
            ),
            ReplayAdapterConfig(
                name="vacuous",
                trace_glob="traces/*.itf.json",
                command=(sys.executable, str(vacuous_adapter)),
            ),
        )
    )
    outcomes = run_all_replays(tmp_path, cfg, verify_mutant=True)
    by_name = {o.name: o for o in outcomes}
    assert by_name["good"].verdict == "PASSED"
    assert by_name["good"].mutant_killed is True
    assert by_name["vacuous"].verdict == "FAILED"
    assert "Mutant survived" in by_name["vacuous"].message


def test_init_doctor_and_cli_smoke(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/demo\n", encoding="utf-8")
    lang, created = init_repo(tmp_path)
    assert lang == "go"
    assert (tmp_path / "shadow-stack.toml").is_file()
    assert (tmp_path / "playbooks" / "PRINCIPLES.md").is_file()
    assert len(created) >= 6

    report = run_doctor(tmp_path)
    assert report.ok is True
    assert report.config_ok is True
    assert report.tree_clean is True

    rc = cli_main(["--root", str(tmp_path), "doctor", "--json"])
    assert rc == 0

    # Verify read-set digest changes when file edits happen.
    spec = GateSpec(name="g", commands=(("echo", "ok"),), inputs=("go.mod",))
    d1 = compute_gate_input_digest(tmp_path, spec)
    (tmp_path / "go.mod").write_text("module example.com/demo2\n", encoding="utf-8")
    d2 = compute_gate_input_digest(tmp_path, spec)
    assert d1.digest != d2.digest


def test_log_checker_reads_dot_runs_receipts(tmp_path: Path) -> None:
    runs_dir = tmp_path / ".runs" / "gates"
    runs_dir.mkdir(parents=True)
    receipt = runs_dir / "receipt-1.json"
    receipt.write_text(json.dumps({"ok": True}), encoding="utf-8")

    checker_script = tmp_path / "check_logs.py"
    checker_script.write_text(
        "import json, sys\n"
        "for p in sys.argv[1:]:\n"
        "    data = json.loads(open(p, encoding='utf-8').read())\n"
        "    if data.get('ok') is not True:\n"
        "        sys.exit(1)\n",
        encoding="utf-8",
    )

    cfg = ReplayConfig(
        log_checkers=(
            LogCheckerConfig(
                name="dot-runs-receipts",
                log_glob=".runs/gates/receipt-*.json",
                command=(sys.executable, str(checker_script)),
                allow_empty_logs=False,
            ),
        )
    )
    passed = run_all_replays(tmp_path, cfg, verify_mutant=False)
    assert len(passed) == 1
    assert passed[0].verdict == "PASSED"
    assert passed[0].files_checked == 1

    # Corrupt receipt must now fail instead of matching 0 files.
    receipt.write_text(json.dumps({"ok": False}), encoding="utf-8")
    failed = run_all_replays(tmp_path, cfg, verify_mutant=False)
    assert failed[0].verdict == "FAILED"
    assert failed[0].files_checked == 1


def test_doctor_fix_cleans_forbidden_artifacts_without_touching_sources(tmp_path: Path) -> None:
    (tmp_path / "src" / "pkg" / "__pycache__").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "src" / "pkg" / "__pycache__" / "mod.cpython-312.pyc").write_bytes(b"pyc")
    (tmp_path / "tests" / ".pytest_cache").mkdir(parents=True)
    (tmp_path / "tests" / ".pytest_cache" / "README.md").write_text("cache\n", encoding="utf-8")
    outside = tmp_path.parent / f"outside-{tmp_path.name}"
    outside.mkdir(exist_ok=True)
    outside_file = outside / "keep.txt"
    outside_file.write_text("keep\n", encoding="utf-8")
    outside_pyc = outside / "__pycache__" / "escape.pyc"
    outside_pyc.parent.mkdir(parents=True, exist_ok=True)
    outside_pyc.write_bytes(b"pyc")
    (tmp_path / "src" / "assets.pyc").mkdir(parents=True, exist_ok=True)
    assets_keep = tmp_path / "src" / "assets.pyc" / "keep.txt"
    assets_keep.write_text("dir-not-pyc\n", encoding="utf-8")
    symlink_cache = tmp_path / "src" / "__pycache__"
    symlink_cache.symlink_to(outside, target_is_directory=True)

    _write_toml(
        tmp_path,
        f"""
[project]
name = "clean-demo"
watched_paths = ["src", "tests", "../{outside.name}", "shadow-stack.toml"]
forbidden_artifacts = ["__pycache__", ".pytest_cache"]

[gates.ok]
commands = [["{sys.executable}", "-c", "pass"]]
inputs = ["src/**/*.py"]
""",
    )
    dirty = run_doctor(tmp_path)
    assert dirty.ok is False
    assert dirty.tree_clean is False
    assert dirty.artifact_violations

    fixed = run_doctor(tmp_path, fix=True)
    assert fixed.ok is True
    assert fixed.tree_clean is True
    assert fixed.artifact_violations == ()
    assert "src/pkg/__pycache__" in fixed.cleaned_artifacts
    assert "tests/.pytest_cache" in fixed.cleaned_artifacts
    assert (tmp_path / "src" / "pkg" / "mod.py").read_text(encoding="utf-8") == "x = 1\n"
    # Symlink, outside target (including forbidden artifact), and .pyc-named directory must survive.
    assert symlink_cache.is_symlink()
    assert outside_file.read_text(encoding="utf-8") == "keep\n"
    assert outside_pyc.is_file()
    assert assets_keep.read_text(encoding="utf-8") == "dir-not-pyc\n"

    # When only .ruff_cache is forbidden, standalone .pyc files must not be deleted.
    loose_pyc = tmp_path / "src" / "pkg" / "loose.pyc"
    loose_pyc.write_bytes(b"pyc")
    _write_toml(
        tmp_path,
        f"""
[project]
name = "clean-demo-ruff-only"
watched_paths = ["src", "shadow-stack.toml"]
forbidden_artifacts = [".ruff_cache"]

[gates.ok]
commands = [["{sys.executable}", "-c", "pass"]]
inputs = ["src/**/*.py"]
""",
    )
    ruff_only = run_doctor(tmp_path, fix=True)
    assert ruff_only.ok is True
    assert loose_pyc.is_file()

    # Non-regular files (FIFOs) inside watched paths must not block tree hashing.
    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "src" / "pipe.fifo"
        os.mkfifo(fifo_path)
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "shadow_stack.cli",
                "--root",
                str(tmp_path),
                "doctor",
                "--json",
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout)["ok"] is True

    # Directly watching a forbidden directory must still detect and clean it.
    direct_cache = tmp_path / "direct_cache" / "__pycache__"
    direct_cache.mkdir(parents=True)
    (direct_cache / "keep.txt").write_text("x\n", encoding="utf-8")
    _write_toml(
        tmp_path,
        f"""
[project]
name = "direct-watch"
watched_paths = ["direct_cache/__pycache__", "shadow-stack.toml"]
forbidden_artifacts = ["__pycache__"]

[gates.ok]
commands = [["{sys.executable}", "-c", "pass"]]
inputs = ["shadow-stack.toml"]
""",
    )
    direct_dirty = run_doctor(tmp_path)
    assert direct_dirty.tree_clean is False
    assert "direct_cache/__pycache__" in direct_dirty.artifact_violations
    direct_fixed = run_doctor(tmp_path, fix=True)
    assert direct_fixed.ok is True
    assert direct_fixed.tree_clean is True
    assert "direct_cache/__pycache__" in direct_fixed.cleaned_artifacts
    assert not direct_cache.exists()

    # Directly watching a file inside a forbidden directory removes only that file.
    nested_dir = tmp_path / "nested_cache" / "__pycache__"
    nested_dir.mkdir(parents=True)
    watched_note = nested_dir / "note.txt"
    sibling_note = nested_dir / "sibling.txt"
    watched_note.write_text("x\n", encoding="utf-8")
    sibling_note.write_text("y\n", encoding="utf-8")
    _write_toml(
        tmp_path,
        f"""
[project]
name = "direct-file-watch"
watched_paths = ["nested_cache/__pycache__/note.txt", "shadow-stack.toml"]
forbidden_artifacts = ["__pycache__"]

[gates.ok]
commands = [["{sys.executable}", "-c", "pass"]]
inputs = ["shadow-stack.toml"]
""",
    )
    nested_dirty = run_doctor(tmp_path)
    assert nested_dirty.tree_clean is False
    assert "nested_cache/__pycache__/note.txt" in nested_dirty.artifact_violations
    nested_fixed = run_doctor(tmp_path, fix=True)
    assert nested_fixed.ok is True
    assert not watched_note.exists()
    assert sibling_note.is_file()

    # Literal filename in forbidden_artifacts removes only that exact file.
    literal_dir = tmp_path / "literal_pyc"
    literal_dir.mkdir()
    one_pyc = literal_dir / "one.pyc"
    other_pyc = literal_dir / "other.pyc"
    one_pyc.write_bytes(b"1")
    other_pyc.write_bytes(b"2")
    _write_toml(
        tmp_path,
        f"""
[project]
name = "literal-pyc"
watched_paths = ["literal_pyc", "shadow-stack.toml"]
forbidden_artifacts = ["one.pyc"]

[gates.ok]
commands = [["{sys.executable}", "-c", "pass"]]
inputs = ["shadow-stack.toml"]
""",
    )
    literal_fixed = run_doctor(tmp_path, fix=True)
    assert literal_fixed.ok is True
    assert not one_pyc.exists()
    assert other_pyc.is_file()


def test_runner_inherits_pythondontwritebytecode_when_pycache_forbidden(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("v = 1\n", encoding="utf-8")
    probe = "import os, sys; sys.exit(0 if os.environ.get('PYTHONDONTWRITEBYTECODE') == '1' else 1)"
    _write_toml(
        tmp_path,
        f"""
[project]
name = "env-demo"
watched_paths = ["src", "shadow-stack.toml"]
forbidden_artifacts = ["__pycache__"]

[gates.check_env]
commands = [["{sys.executable}", "-c", "{probe}"]]
inputs = ["src/**/*.py"]
env = {{ PYTHONDONTWRITEBYTECODE = "" }}
""",
    )
    cfg = load_config(tmp_path)
    orig = os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
    try:
        summary = run_gates(cfg, ["check_env"], use_cache=False)
    finally:
        if orig is not None:
            os.environ["PYTHONDONTWRITEBYTECODE"] = orig
    assert summary.ok is True
    assert summary.verdict == "PASSED"

    # Without __pycache__ in forbidden_artifacts, PYTHONDONTWRITEBYTECODE is not forced.
    probe_unset = (
        "import os, sys; sys.exit(0 if 'PYTHONDONTWRITEBYTECODE' not in os.environ else 1)"
    )
    _write_toml(
        tmp_path,
        f"""
[project]
name = "env-demo-2"
watched_paths = ["src", "shadow-stack.toml"]
forbidden_artifacts = [".ruff_cache"]

[gates.check_unset]
commands = [["{sys.executable}", "-c", "{probe_unset}"]]
inputs = ["src/**/*.py"]
""",
    )
    cfg2 = load_config(tmp_path)
    orig2 = os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
    try:
        summary2 = run_gates(cfg2, ["check_unset"], use_cache=False)
    finally:
        if orig2 is not None:
            os.environ["PYTHONDONTWRITEBYTECODE"] = orig2
    assert summary2.ok is True


def test_clean_dogfooding_invocation_without_pythondontwritebytecode(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    env = os.environ.copy()
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env.pop("PYTHONPYCACHEPREFIX", None)
    env.pop("SHADOW_STACK_ALLOW_BYTECODE", None)

    # Plain library import must preserve sys.dont_write_bytecode (redirect cache to tmp_path).
    lib_env = env.copy()
    lib_env["PYTHONPYCACHEPREFIX"] = str(tmp_path / "pycache")
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "import json, sys, shadow_stack; "
            "print(json.dumps({'file': shadow_stack.__file__, 'no_pyc': sys.dont_write_bytecode}))",
            "-m",
            "shadow_stack.cli",
        ],
        cwd=repo_root,
        env=lib_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    probe_data = json.loads(probe.stdout)
    assert (
        Path(probe_data["file"]).resolve()
        == (repo_root / "src" / "shadow_stack" / "__init__.py").resolve()
    )
    assert probe_data["no_pyc"] is False
    assert not (repo_root / "src" / "shadow_stack" / "__pycache__").exists()

    # Attached -m<otherpkg> followed by trailing -m shadow_stack.cli must not match.
    other_pkg = tmp_path / "otherpkg"
    other_pkg.mkdir()
    (other_pkg / "__init__.py").write_text(
        "import json, sys, shadow_stack; print(json.dumps({'no_pyc': sys.dont_write_bytecode}))\n",
        encoding="utf-8",
    )
    (other_pkg / "__main__.py").write_text("pass\n", encoding="utf-8")
    attached_env = lib_env.copy()
    attached_env["PYTHONPATH"] = (
        f"{tmp_path}{os.pathsep}{attached_env['PYTHONPATH']}"
        if attached_env.get("PYTHONPATH")
        else str(tmp_path)
    )
    for flag in ("-motherpkg", "-qmotherpkg"):
        attached = subprocess.run(
            [sys.executable, flag, "-m", "shadow_stack.cli"],
            cwd=repo_root,
            env=attached_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert attached.returncode == 0, attached.stderr
        assert json.loads(attached.stdout)["no_pyc"] is False

    # Invoke the CLI module in a fresh Python process without -B or PYTHONDONTWRITEBYTECODE,
    # including CPython's two-token --check-hash-based-pycs option.
    for prefix in ([], ["--check-hash-based-pycs", "always"]):
        proc = subprocess.run(
            [
                sys.executable,
                *prefix,
                "-m",
                "shadow_stack.cli",
                "--root",
                str(repo_root),
                "doctor",
                "--json",
            ],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"doctor failed ({prefix}): {proc.stdout}\n{proc.stderr}"
        report = json.loads(proc.stdout)
        assert report["ok"] is True
        assert report["tree_clean"] is True
        assert not (repo_root / "src" / "shadow_stack" / "__pycache__").exists()


def test_detect_language_profiles(tmp_path: Path) -> None:
    # Node 24 native TS (pool-proxy shape).
    node_ts_dir = tmp_path / "pool_proxy_like"
    node_ts_dir.mkdir()
    (node_ts_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "pool-proxy",
                "type": "module",
                "engines": {"node": ">=24.5"},
                "scripts": {
                    "start": "node src/main.ts",
                    "test": "node --test --test-concurrency=1 test/*.test.ts",
                },
            }
        ),
        encoding="utf-8",
    )
    assert detect_language(node_ts_dir) == "node-ts"

    # Bun monorepo via bun.lock.
    bun_dir = tmp_path / "bun_repo"
    bun_dir.mkdir()
    (bun_dir / "package.json").write_text(json.dumps({"name": "bun-app"}), encoding="utf-8")
    (bun_dir / "bun.lock").write_text("", encoding="utf-8")
    assert detect_language(bun_dir) == "bun"

    # Generic TS repo (pnpm + vitest + build) and Node 22.0 (pre-type-stripping) stay 'ts'.
    ts_dir = tmp_path / "ts_repo"
    ts_dir.mkdir()
    (ts_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "web-app",
                "packageManager": "pnpm@10.0.0",
                "engines": {"node": ">=22.0"},
                "scripts": {"build": "tsc", "test": "vitest run"},
            }
        ),
        encoding="utf-8",
    )
    assert detect_language(ts_dir) == "ts"
    node22_dir = tmp_path / "node22_repo"
    node22_dir.mkdir()
    (node22_dir / "package.json").write_text(
        json.dumps({"name": "n22", "engines": {"node": ">=22.0"}}),
        encoding="utf-8",
    )
    assert detect_language(node22_dir) == "ts"

    # Zephyr RTOS via CMakeLists.txt.
    zephyr_dir = tmp_path / "zephyr_repo"
    zephyr_dir.mkdir()
    (zephyr_dir / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\nfind_package(Zephyr REQUIRED)\n",
        encoding="utf-8",
    )
    assert detect_language(zephyr_dir) == "zephyr"

    # Plain C repo via CMakeLists.txt.
    c_dir = tmp_path / "c_repo"
    c_dir.mkdir()
    (c_dir / "CMakeLists.txt").write_text("project(demo C)\n", encoding="utf-8")
    assert detect_language(c_dir) == "c"

    # Rust, Python, and generic.
    rust_dir = tmp_path / "rust_repo"
    rust_dir.mkdir()
    (rust_dir / "Cargo.toml").write_text("[package]\nname = 'r'\n", encoding="utf-8")
    assert detect_language(rust_dir) == "rust"

    py_dir = tmp_path / "py_repo"
    py_dir.mkdir()
    (py_dir / "pyproject.toml").write_text("[project]\nname = 'p'\n", encoding="utf-8")
    assert detect_language(py_dir) == "python"

    empty_dir = tmp_path / "empty_repo"
    empty_dir.mkdir()
    assert detect_language(empty_dir) == "generic"


def test_init_with_replay_ts_pack_runs_on_node(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "demo-proxy",
                "type": "module",
                "engines": {"node": ">=24.5"},
                "scripts": {"test": "node --test test/*.test.ts"},
            }
        ),
        encoding="utf-8",
    )
    # Pre-existing hand-written AGENTS.md must never be overwritten even with force=True.
    (tmp_path / "AGENTS.md").write_text("# Custom Repo Agents\n", encoding="utf-8")
    lang, created = init_repo(tmp_path, with_replay="ts", force=True)
    assert lang == "node-ts"
    assert (tmp_path / "AGENTS.md").read_text(encoding="utf-8") == "# Custom Repo Agents\n"
    assert (tmp_path / "AGENTS.shadow-stack.md").is_file()
    assert (tmp_path / "tests" / "itf.ts").is_file()
    assert (tmp_path / "tests" / "replay_adapter.ts").is_file()
    assert (tmp_path / "specs" / "traces" / "example.itf.json").is_file()
    assert len(created) >= 10

    cfg = load_config(tmp_path)
    assert len(cfg.replay.adapters) == 1
    assert cfg.replay.adapters[0].command == ("node", "tests/replay_adapter.ts")

    if shutil.which("node"):
        outcomes = run_all_replays(tmp_path, cfg.replay, verify_mutant=True)
        assert len(outcomes) == 1
        assert outcomes[0].verdict == "PASSED"
        assert outcomes[0].mutant_killed is True


def test_examples_ts_replay_adapter_on_node_and_bun() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    adapters: list[ReplayAdapterConfig] = []
    if shutil.which("node"):
        adapters.append(
            ReplayAdapterConfig(
                name="example-ts-node",
                trace_glob="examples/ts-replay-adapter/*.itf.json",
                command=("node", "examples/ts-replay-adapter/example_adapter.ts"),
            )
        )
    if shutil.which("bun"):
        adapters.append(
            ReplayAdapterConfig(
                name="example-ts-bun",
                trace_glob="examples/ts-replay-adapter/*.itf.json",
                command=("bun", "run", "examples/ts-replay-adapter/example_adapter.ts"),
            )
        )
    if not adapters:
        pytest.skip("Neither node nor bun is available on PATH")
    outcomes = run_all_replays(
        repo_root, ReplayConfig(adapters=tuple(adapters)), verify_mutant=True
    )
    for outcome in outcomes:
        assert outcome.verdict == "PASSED", outcome.message
        assert outcome.mutant_killed is True


def test_vacuity_node_bun_cargo_pytest_and_test_only_edges(tmp_path: Path) -> None:
    # Node --test zero tests & all skipped vs passing.
    assert any(
        f.rule == "node-zero-tests"
        for f in check_test_output_vacuity("test", "# tests 0\n# pass 0\n# fail 0\n")
    )
    assert any(
        f.rule == "node-zero-tests"
        for f in check_test_output_vacuity("test", "\u2139 tests 0\n\u2139 pass 0\n\u2139 fail 0\n")
    )
    assert any(
        f.rule == "node-all-skipped"
        for f in check_test_output_vacuity("test", "# tests 3\n# pass 0\n# fail 0\n# skipped 3\n")
    )
    assert any(
        f.rule == "node-all-skipped"
        for f in check_test_output_vacuity("test", "# tests 2\n# pass 0\n# fail 0\n# todo 2\n")
    )
    assert not check_test_output_vacuity("test", "# tests 3\n# pass 2\n# fail 0\n# skipped 1\n")

    # Bun test multi-line zero tests & all skipped vs passing.
    assert any(
        f.rule == "bun-zero-tests"
        for f in check_test_output_vacuity(
            "test", " 0 pass\n 0 fail\nRan 0 tests across 0 files.\n"
        )
    )
    assert any(
        f.rule == "bun-all-skipped"
        for f in check_test_output_vacuity("test", " 0 pass\n 2 skip\n 0 fail\n")
    )
    assert not check_test_output_vacuity("test", " 2 pass\n 1 skip\n 0 fail\n")

    # Cargo workspace: doc-test 0 alongside passing unit tests must NOT false-positive.
    cargo_ok = (
        "running 4 tests\ntest result: ok. 4 passed; 0 failed; 0 ignored;\n"
        "Doc-tests demo\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n"
    )
    assert not check_test_output_vacuity("test", cargo_ok)
    assert any(
        f.rule == "cargo-zero-tests"
        for f in check_test_output_vacuity("test", "running 0 tests\ntest result: ok. 0 passed;\n")
    )
    assert any(
        f.rule == "cargo-all-ignored"
        for f in check_test_output_vacuity(
            "test", "running 3 tests\ntest result: ok. 0 passed; 0 failed; 3 ignored;\n"
        )
    )

    # Pytest log line mentioning '0 skipped' must not false-positive.
    assert not check_test_output_vacuity("test", "processed 10 items, 0 skipped\n1 passed in 0.1s")

    # Static .only() / fit() / test.describe.only() detection in JS/TS test files.
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "focus.test.ts").write_text(
        "// test.only('commented out is fine', () => {});\n"
        "test.only('focused test hides siblings', () => {});\n"
        "test.describe.only('focused suite', () => {});\n"
        "fit('focused jasmine/jest test', () => {});\n",
        encoding="utf-8",
    )
    findings = run_vacuity_check(tmp_path, VacuityConfig())
    only_hits = [f for f in findings if f.rule == "js-test-only"]
    assert [(f.path, f.line) for f in only_hits] == [
        ("tests/focus.test.ts", 2),
        ("tests/focus.test.ts", 3),
        ("tests/focus.test.ts", 4),
    ]


@pytest.mark.parametrize("directory", ["playbooks", "specs", "specs/traces", "tests"])
def test_init_rejects_linked_directory(tmp_path: Path, directory: str) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    outside.mkdir()
    link = repo / directory
    link.parent.mkdir(parents=True)
    link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        init_repo(repo, force=True, with_replay="ts")
    assert not list(outside.iterdir())
    assert not (repo / "shadow-stack.toml").exists()


@pytest.mark.parametrize("force", [False, True])
def test_init_preserves_agents_with_linked_sidecar(tmp_path: Path, force: bool) -> None:
    agents = tmp_path / "AGENTS.md"
    agents.write_text("handwritten\n", encoding="utf-8")
    (tmp_path / "AGENTS.shadow-stack.md").symlink_to(agents)
    with pytest.raises(ValueError, match="symlink"):
        init_repo(tmp_path, force=force)
    assert agents.read_text(encoding="utf-8") == "handwritten\n"


def test_init_cli_refuses_dangling_agents_link(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing"
    (tmp_path / "AGENTS.md").symlink_to(missing)
    assert cli_main(["init", "--dir", str(tmp_path), "--force"]) != 0
    err = capsys.readouterr().err
    assert "symlink" in err and "AGENTS.md" in err and "Traceback" not in err
    assert not missing.exists()


def test_generated_zephyr_and_vacuity_gates(tmp_path: Path) -> None:
    init_repo(tmp_path, lang="zephyr")
    gates = load_config(tmp_path).gates
    assert not gates["vacuity"].allow_cache
    assert {"src/**/*", "packages/**/*"} <= set(gates["vacuity"].inputs)
    assert gates["test"].commands == (
        (
            "sh",
            "-c",
            "cmake --build build && ctest --test-dir build --output-on-failure --no-tests=error",
        ),
    )
    assert not gates["test"].allow_cache
    findings = check_test_output_vacuity("test", "Test project build\nNo tests were found!!!\n")
    assert [f.rule for f in findings] == ["ctest-zero-tests"]
    assert not check_test_output_vacuity("test", "100% tests passed, 0 tests failed out of 1")


def test_generated_vacuity_gate_is_uncached_and_covers_scanned_files(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    init_repo(tmp_path, lang="node")
    scanned_samples = [
        "src/a.test.ts",
        "src/deep/b.spec.js",
        "test/c.test.ts",
        "tests/d.spec.ts",
        "packages/core/__tests__/e.ts",
        "packages/core/widget.test.ts",
        "packages/core/__tests__/widget.tsx",
        "packages/group/nested/widget.spec.jsx",
        "lib/__tests__/f.js",
        "packages/core/quint/model.qnt",
        "packages/core/dafny/proof.dfy",
        "specs/model.qnt",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yaml",
        "Makefile",
        "justfile",
    ]
    for rel in scanned_samples:
        sample = tmp_path / rel
        sample.parent.mkdir(parents=True, exist_ok=True)
        sample.write_text("placeholder\n", encoding="utf-8")

    cfg = load_config(tmp_path)
    gate = cfg.gates["vacuity"]
    assert gate.allow_cache is False
    assert {
        "src/**/*",
        "packages/**/*",
        "**/__tests__/**/*",
        ".github/workflows/*.yml",
        ".github/workflows/*.yaml",
    } <= set(gate.inputs)

    # Every file the checker reads must also be a declared input of the gate.
    scanned = set(
        expand_input_globs(
            tmp_path,
            cfg.vacuity.test_globs
            + cfg.vacuity.command_files
            + cfg.vacuity.quint_globs
            + cfg.vacuity.dafny_globs,
        )
    )
    assert set(scanned_samples) | {"package.json", "shadow-stack.toml"} <= scanned
    assert scanned <= set(expand_input_globs(tmp_path, gate.inputs))

    # A focused test under src/ is reported on every run, never hidden by a cached pass.
    (tmp_path / "src" / "a.test.ts").write_text(
        "test.only('focused', () => {});\n", encoding="utf-8"
    )
    findings = run_vacuity_check(tmp_path, cfg.vacuity)
    assert ("src/a.test.ts", "js-test-only") in [(f.path, f.rule) for f in findings]


def test_ctest_zero_tests_output_is_flagged() -> None:
    output = "Test project /work/build\nNo tests were found!!!\n"
    findings = check_test_output_vacuity("test", output)
    assert [f.rule for f in findings] == ["ctest-zero-tests"]
    assert findings[0].path == "gate:test"


def test_ctest_passing_output_is_not_flagged() -> None:
    output = (
        "Test project /work/build\n"
        "    Start 1: smoke\n"
        "1/1 Test #1: smoke ............................   Passed    0.00 sec\n"
        "\n"
        "100% tests passed, 0 tests failed out of 1\n"
        "\n"
        "Total Test time (real) =   0.01 sec\n"
    )
    assert check_test_output_vacuity("test", output) == []
    # The phrase quoted inside a longer line is not the ctest summary line.
    quoted = "1 test passed (regression for 'No tests were found!!!' handling)\n"
    assert check_test_output_vacuity("test", quoted) == []


@pytest.mark.skipif(
    shutil.which("cmake") is None or shutil.which("ctest") is None,
    reason="cmake and ctest are required for the generated Zephyr gate check",
)
def test_generated_zephyr_test_gate_fails_closed_without_tests(tmp_path: Path) -> None:
    init_repo(tmp_path, lang="zephyr")
    cfg = load_config(tmp_path)
    gate = cfg.gates["test"]
    assert gate.commands == (
        (
            "sh",
            "-c",
            "cmake --build build && ctest --test-dir build --output-on-failure --no-tests=error",
        ),
    )
    command = list(gate.commands[0])

    def run_gate_command() -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, check=False)

    def configure(cmake_lists: str) -> None:
        (tmp_path / "CMakeLists.txt").write_text(cmake_lists, encoding="utf-8")
        shutil.rmtree(tmp_path / "build", ignore_errors=True)
        proc = subprocess.run(
            ["cmake", "-S", ".", "-B", "build"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    header = "cmake_minimum_required(VERSION 3.20)\nproject(demo NONE)\nenable_testing()\n"

    # Missing build tree: the gate command fails instead of passing.
    assert run_gate_command().returncode != 0

    # Build tree with zero registered tests: fails, and the output is flagged as vacuous.
    configure(header)
    empty = run_gate_command()
    assert empty.returncode != 0
    assert "ctest-zero-tests" in [
        f.rule for f in check_test_output_vacuity("test", empty.stdout + empty.stderr)
    ]

    # One registered passing test: passes and is not flagged.
    configure(header + "add_test(NAME smoke COMMAND ${CMAKE_COMMAND} -E true)\n")
    passing = run_gate_command()
    assert passing.returncode == 0, passing.stdout + passing.stderr
    assert check_test_output_vacuity("test", passing.stdout + passing.stderr) == []


def _tree_snapshot(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.is_symlink()
    }


def test_init_normal_run_is_idempotent_and_preserves_agents_under_force(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    lang, created = init_repo(repo, lang="node", with_replay="ts")
    assert lang == "node"
    written = {p.relative_to(repo.resolve()).as_posix() for p in created}
    assert {
        "shadow-stack.toml",
        "AGENTS.md",
        "playbooks/PRINCIPLES.md",
        "specs/traces/example.itf.json",
        "tests/itf.ts",
        "tests/replay_adapter.ts",
    } <= written
    assert not (repo / "AGENTS.shadow-stack.md").exists()
    first = _tree_snapshot(repo)

    # A second run without force writes nothing and changes nothing.
    _, created_again = init_repo(repo, lang="node", with_replay="ts")
    assert created_again == []
    assert _tree_snapshot(repo) == first

    # Force rewrites scaffold files but never the existing AGENTS.md.
    (repo / "AGENTS.md").write_text("handwritten\n", encoding="utf-8")
    (repo / "shadow-stack.toml").write_text("stale\n", encoding="utf-8")
    _, forced = init_repo(repo, lang="node", force=True, with_replay="ts")
    forced_names = {p.relative_to(repo.resolve()).as_posix() for p in forced}
    assert "AGENTS.md" not in forced_names
    assert "AGENTS.shadow-stack.md" in forced_names
    assert (repo / "AGENTS.md").read_text(encoding="utf-8") == "handwritten\n"
    assert (repo / "shadow-stack.toml").read_text(encoding="utf-8") == first["shadow-stack.toml"]


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("directory", ["specs", "tests", "playbooks"])
def test_init_rejects_outside_symlinked_dir_and_writes_nothing(
    tmp_path: Path, directory: str, force: bool
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / directory).symlink_to(outside, target_is_directory=True)
    with pytest.raises(ScaffoldError, match="symlink"):
        init_repo(repo, lang="node", force=force, with_replay="ts")
    # Nothing lands outside the repo, and nothing is written inside it either.
    assert list(outside.iterdir()) == []
    assert sorted(p.name for p in repo.iterdir()) == [directory]


def test_init_rejects_dangling_agents_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    missing = tmp_path / "elsewhere" / "AGENTS.md"
    (repo / "AGENTS.md").symlink_to(missing)
    for force in (False, True):
        with pytest.raises(ScaffoldError, match=r"dangling symlink: AGENTS\.md"):
            init_repo(repo, lang="node", force=force)
    assert not missing.exists()
    assert not missing.parent.exists()
    assert sorted(p.name for p in repo.iterdir()) == ["AGENTS.md"]


def test_init_treats_symlinked_agents_as_existing_and_never_writes_through(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    real = tmp_path / "shared-agents.md"
    real.write_text("shared\n", encoding="utf-8")
    (repo / "AGENTS.md").symlink_to(real)
    _, created = init_repo(repo, lang="node", force=True)
    assert real.read_text(encoding="utf-8") == "shared\n"
    assert (repo / "AGENTS.md").is_symlink()
    assert (repo / "AGENTS.shadow-stack.md") in created


def test_init_rejects_dangling_and_hard_linked_targets_under_force(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    missing = tmp_path / "missing.toml"
    (repo / "shadow-stack.toml").symlink_to(missing)
    with pytest.raises(ScaffoldError, match=r"symlink: shadow-stack\.toml"):
        init_repo(repo, lang="node", force=True)
    assert not missing.exists()
    (repo / "shadow-stack.toml").unlink()

    outside = tmp_path / "outside.md"
    outside.write_text("outside\n", encoding="utf-8")
    (repo / "playbooks").mkdir()
    os.link(outside, repo / "playbooks" / "PRINCIPLES.md")
    # Without force the existing file is skipped; with force the hard link is refused.
    init_repo(repo, lang="node")
    assert outside.read_text(encoding="utf-8") == "outside\n"
    with pytest.raises(ScaffoldError, match="hard-linked"):
        init_repo(repo, lang="node", force=True)
    assert outside.read_text(encoding="utf-8") == "outside\n"


def test_scaffold_write_helper_rejects_unsafe_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    for bad in ["", ".", "..", "../x", "a/../x", "a/./x", "a//x", "/abs/x", str(tmp_path / "x")]:
        with pytest.raises(ScaffoldError, match="Invalid scaffold path"):
            write_scaffold_file(repo, bad, "body\n")
        with pytest.raises(ScaffoldError, match="Invalid scaffold path"):
            resolve_scaffold_target(repo, bad)

    (repo / "blocker").write_text("file\n", encoding="utf-8")
    with pytest.raises(ScaffoldError, match="non-directory"):
        write_scaffold_file(repo, "blocker/x.md", "body\n")
    (repo / "adir").mkdir()
    with pytest.raises(ScaffoldError, match="non-regular"):
        write_scaffold_file(repo, "adir", "body\n")

    # A symlink that stays inside the repo is still refused, at any depth.
    (repo / "real").mkdir()
    (repo / "alias").symlink_to(repo / "real", target_is_directory=True)
    with pytest.raises(ScaffoldError, match="symlink"):
        write_scaffold_file(repo, "alias/deep/x.md", "body\n")
    assert list((repo / "real").iterdir()) == []
    assert sorted(p.name for p in tmp_path.iterdir()) == ["repo"]

    target = write_scaffold_file(repo, "new/nested/x.md", "body\n")
    assert target == repo.resolve() / "new" / "nested" / "x.md"
    assert target.read_text(encoding="utf-8") == "body\n"
    write_scaffold_file(repo, "new/nested/x.md", "shorter")
    assert target.read_text(encoding="utf-8") == "shorter"


def test_init_cli_reports_scaffold_error_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    agents = repo / "AGENTS.md"
    agents.write_text("handwritten\n", encoding="utf-8")
    (repo / "AGENTS.shadow-stack.md").symlink_to(agents)
    assert cli_main(["init", "--dir", str(repo), "--force"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip().splitlines() == [
        "init error: Refusing to write to symlink: AGENTS.shadow-stack.md"
    ]
    assert agents.read_text(encoding="utf-8") == "handwritten\n"

    # The installed entry point behaves the same way: non-zero exit, one line, no traceback.
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "shadow_stack.cli", "init", "--dir", str(repo), "--force"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert proc.stdout == ""
    assert proc.stderr.strip().splitlines() == [
        "init error: Refusing to write to symlink: AGENTS.shadow-stack.md"
    ]
    assert agents.read_text(encoding="utf-8") == "handwritten\n"


def test_write_rechecks_directory_after_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from shadow_stack import scaffold

    repo = tmp_path / "repo"
    parent = repo / "nested"
    parent.mkdir(parents=True)
    outside = tmp_path / "elsewhere"
    outside.mkdir()

    def changed(root: Path, relative: str, *, overwrite: bool) -> Path:
        target = resolve_scaffold_target(root, relative, overwrite=overwrite)
        parent.rmdir()
        parent.symlink_to(outside, target_is_directory=True)
        return target

    monkeypatch.setattr(scaffold, "resolve_scaffold_target", changed)
    with pytest.raises(ScaffoldError):
        write_scaffold_file(repo, "nested/deep/output", "body")
    assert not list(outside.iterdir())


@pytest.mark.parametrize(
    ("name", "force"), [("AGENTS.md", False), ("AGENTS.md", True), ("shadow-stack.toml", False)]
)
def test_init_preserves_late_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, force: bool
) -> None:
    from shadow_stack import scaffold

    def late(root: Path, relative: str, body: str, *, replace: bool) -> Path:
        if relative == name:
            (root / name).write_bytes(b"original\xff")
        return write_scaffold_file(root, relative, body, replace=replace)

    monkeypatch.setattr(scaffold, "write_scaffold_file", late)
    _, created = init_repo(tmp_path, force=force)
    assert (tmp_path / name).read_bytes() == b"original\xff"
    assert tmp_path / name not in created


@pytest.mark.parametrize("workspace", ["packages", "apps"])
@pytest.mark.parametrize("folder", ["src", "test", "tests", "__tests__"])
@pytest.mark.parametrize("call", ["it.only", "test.only", "describe.only"])
def test_workspace_focus(tmp_path: Path, workspace: str, folder: str, call: str) -> None:
    target = tmp_path / workspace / "core" / folder / "widget.spec.ts"
    target.parent.mkdir(parents=True)
    target.write_text(f'{call}("widget", () => {{}})')
    assert any(
        f.path == target.relative_to(tmp_path).as_posix() and f.rule == "js-test-only"
        for f in run_vacuity_check(tmp_path, VacuityConfig())
    )


@pytest.mark.parametrize(
    "lang", ["python", "node-ts", "ts", "bun", "rust", "c", "zephyr", "go", "solidity", "generic"]
)
def test_generated_commands_with_unknown_dependencies_are_uncached(
    tmp_path: Path, lang: str
) -> None:
    init_repo(tmp_path, lang=lang, with_replay="python")
    assert all(not gate.allow_cache for gate in load_config(tmp_path).gates.values())


def test_nested_focus_ignores_quoted_and_commented_calls(tmp_path: Path) -> None:
    target = tmp_path / "tests/widget.test.ts"
    target.parent.mkdir()
    target.write_text(
        'const label = "it.only("; // test.only(\n/*\ndescribe.only(\n*/\ndescribe("x", () => { it.only("y", () => {}) });'
    )
    assert [f.line for f in run_vacuity_check(tmp_path, VacuityConfig())] == [5]


@pytest.mark.parametrize(
    "callee",
    [
        "it\n .only",
        "test\n .only",
        "describe\n .only",
        "test.only.each",
        "it.only.each",
        "describe.only.each",
        "it.concurrent.only",
        "test.describe.serial.only",
        "test.describe.parallel.only",
        "context.only",
        "specify.only",
    ],
)
def test_focus_call_source_line(callee: str) -> None:
    from shadow_stack.vacuity import check_test_file_vacuity

    source = "const label = `plain it.only() ${\n" + callee + "('case')}`;"
    assert [f.line for f in check_test_file_vacuity("widget.test.ts", source)] == [2]


def test_focus_masking_literals_and_member_calls() -> None:
    from shadow_stack.vacuity import check_test_file_vacuity

    source = """const pattern = /can't/i;
const view = <p>Don't say "it.only()"</p>;
suite.it.only(); suite . it.only(); // it.only()
const label = 'it.only()'; /* it.only() */
it.only('case');"""
    assert [f.line for f in check_test_file_vacuity("widget.test.tsx", source)] == [5]


@pytest.mark.parametrize(
    ("header", "call"),
    [
        ("import { test as check } from 'vitest';", "check.only"),
        ("import { test as check } from 'vitest';", "check\n  .only.each"),
        ('import { describe as suite2, it as spec } from "node:test";', "spec.only"),
        ('import { describe as suite2, it as spec } from "node:test";', "suite2.only"),
        ("import { expect, it as spec } from 'bun:test';", "spec.concurrent.only"),
        ("import { describe as group, type Mock } from '@jest/globals';", "group.only"),
        ("import { fit as focus } from '@jest/globals';", "focus"),
        ("import { test as base } from '@playwright/test';", "base.only"),
        ("import { test as base } from '@playwright/test';", "base.describe.only"),
        ("import { test as base } from '@playwright/test';", "base.describe.serial.only"),
        ("import { test as base } from 'playwright/test';", "base.only"),
        ("import { it as spec } from /* runner */ 'vitest';", "spec.only"),
        ("import{test as $t}from'vitest';", "$t.only"),
        ("import * as vt from 'vitest';", "vt.test.only"),
        ("import * as vt from 'vitest';", "vt.describe.only"),
        ("import check from 'node:test';", "check.only"),
        ("import check, { it as spec } from 'node:test';", "spec.only"),
        ("import { default as check } from 'node:test';", "check.only"),
        ("const { test: check } = require('vitest');", "check.only"),
        ("const { test: check } = require('vitest',);", "check.only"),
        ("const { describe: group, it: spec } = require('node:test');", "spec.only"),
        ("const nt = require('node:test');", "nt.only"),
        ("const nt = require('node:test');", "nt.it.only"),
        ("const { it: spec } = await import('bun:test');", "spec.only"),
    ],
)
def test_focus_through_renamed_framework_import(header: str, call: str) -> None:
    from shadow_stack.vacuity import check_test_file_vacuity

    source = f"{header}\n\n{call}('case', () => {{}});\n"
    findings = check_test_file_vacuity("widget.test.ts", source)
    assert [(f.rule, f.line) for f in findings] == [("js-test-only", 3)]


@pytest.mark.parametrize(
    "source",
    [
        "foo.only('case', () => {});",
        "import { test as check } from './helpers';\ncheck.only('case', () => {});",
        "import { expect as check } from 'vitest';\ncheck.only('case', () => {});",
        "import type { test as check } from 'vitest';\ncheck.only('case', () => {});",
        "// import { test as check } from 'vitest';\ncheck.only('case', () => {});",
        "const text = \"import { test as check } from 'vitest'\";\ncheck.only('case');",
        "import { test as check } from 'vitest';\nchecker.only('case');\nmy.check.only('x');",
        "import { test as check } from 'vitest';\ncheck('case', () => {});\ncheck.skip('x');",
        "const { test: check } = require('./helpers');\ncheck.only('case', () => {});",
        "const nt = require('node:fs');\nnt.only('case');\nnt.it.only('case');",
        "import { it as spec } from /*a*/ './helpers'; /*b*/ 'vitest';\nspec.only('x');",
        "import { it as spec } from // 'vitest'\n'./helpers';\nspec.only('x');",
        "const { test: check } = require('vitest' + '/config');\ncheck.only('x');",
    ],
)
def test_focus_ignores_unrelated_only_calls(source: str) -> None:
    from shadow_stack.vacuity import check_test_file_vacuity

    assert check_test_file_vacuity("widget.test.ts", source) == []


@pytest.mark.parametrize(
    "name",
    ["widget.test.ts", "app.spec.js", "ui.test.tsx", "cli.spec.mjs", "legacy.test.cjs"],
)
def test_repository_root_test_files_are_scanned(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text(
        "import { test as check } from 'vitest';\ntest.only('a', () => {});\ncheck.only('b');\n",
        encoding="utf-8",
    )
    (tmp_path / "notes.test.md").write_text("test.only('prose')\n", encoding="utf-8")
    findings = run_vacuity_check(tmp_path, VacuityConfig())
    assert [(f.path, f.line, f.rule) for f in findings] == [
        (name, 2, "js-test-only"),
        (name, 3, "js-test-only"),
    ]


def test_generated_vacuity_gate_tracks_root_test_files(tmp_path: Path) -> None:
    init_repo(tmp_path, lang="node-ts")
    (tmp_path / "widget.test.ts").write_text("test.only('a', () => {});\n", encoding="utf-8")
    gate = load_config(tmp_path).gates["vacuity"]
    assert "widget.test.ts" in expand_input_globs(tmp_path, gate.inputs)


@pytest.mark.skipif(not shutil.which("bun"), reason="requires a TypeScript runtime")
@pytest.mark.parametrize("generated", [False, True])
def test_replay_bigint_precision(tmp_path: Path, generated: bool) -> None:
    from shadow_stack.scaffold import TS_ITF_HELPER_TEMPLATE

    helper = tmp_path / "itf.ts"
    if generated:
        helper.write_text(TS_ITF_HELPER_TEMPLATE, encoding="utf-8")
    else:
        shutil.copy(
            Path(__file__).resolve().parents[1] / "examples/ts-replay-adapter/itf.ts", helper
        )
    script = """import assert from "node:assert/strict";
import {decodeItfBigInt as decode} from "./itf.ts";
assert.throws(() => decode(Number.MAX_SAFE_INTEGER + 1), /#bigint/);
assert.equal(decode(Number.MAX_SAFE_INTEGER), 9007199254740991n);
assert.equal(decode({"#bigint": "9007199254740993"}), 9007199254740993n);
"""
    subprocess.run(["bun", "-e", script], cwd=tmp_path, check=True)


# --------------------------------------------------------------------------
# Formal-spec replay adapters (specs/doom_loop.qnt, specs/step_cache.qnt)
# --------------------------------------------------------------------------

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SPEC_ADAPTERS = (
    ("tests/replay_gate_adapter.py", "specs/traces/doom_loop.itf.json", 12),
    ("tests/replay_step_cache_adapter.py", "specs/traces/step_cache.itf.json", 9),
)


def _run_adapter(script: str, trace: Path, *, mutant: bool) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "REPLAY_MUTANT"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if mutant:
        env["REPLAY_MUTANT"] = "1"
    return subprocess.run(
        [
            sys.executable,
            "-B",
            str(_REPO_ROOT / script),
            *(["--doom-loop"] if script == "tests/replay_gate_adapter.py" else []),
            str(trace),
        ],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(("script", "trace_rel", "mutant_count"), _SPEC_ADAPTERS)
def test_spec_replay_adapters_pass_baseline_and_kill_every_mutant(
    script: str, trace_rel: str, mutant_count: int
) -> None:
    trace = _REPO_ROOT / trace_rel
    baseline = _run_adapter(script, trace, mutant=False)
    assert baseline.returncode == 0, baseline.stderr
    mutated = _run_adapter(script, trace, mutant=True)
    assert mutated.returncode == 1, mutated.stdout + mutated.stderr
    # Every mutant is killed individually, by a model mismatch rather than a crash.
    assert mutated.stderr.count("mutant killed: ") == mutant_count
    assert f"all {mutant_count} mutants killed" in mutated.stderr
    assert "NOT killed" not in mutated.stdout


@pytest.mark.parametrize(("script", "trace_rel", "mutant_count"), _SPEC_ADAPTERS)
def test_spec_replay_adapters_reject_tampered_traces(
    script: str, trace_rel: str, mutant_count: int, tmp_path: Path
) -> None:
    del mutant_count
    original: Any = json.loads((_REPO_ROOT / trace_rel).read_text(encoding="utf-8"))

    def run_with(mutate: Any) -> subprocess.CompletedProcess[str]:
        data: Any = json.loads(json.dumps(original))
        mutate(data["states"])
        path = tmp_path / "tampered.itf.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return _run_adapter(script, path, mutant=False)

    def flip_outcome(states: list[dict[str, Any]]) -> None:
        # Make the model claim the opposite of what the implementation does.
        for state in states[1:]:
            if state.get("lastDecision") == "CONTINUE":
                state["lastDecision"] = "ESCALATE_RETRY_BUDGET"
                return
            if state.get("lastOp") == "put":
                state["lastAccepted"] = not state["lastAccepted"]
                return
        raise AssertionError("trace has no step to tamper with")

    def drop_variable(states: list[dict[str, Any]]) -> None:
        for state in states:
            state.pop("lastDecision", None)
            state.pop("lastAccepted", None)

    def truncate(states: list[dict[str, Any]]) -> None:
        del states[1:]

    for mutate in (flip_outcome, drop_variable, truncate):
        result = run_with(mutate)
        assert result.returncode == 1, f"{mutate.__name__}: {result.stdout}{result.stderr}"
        assert "replay mismatch" in result.stderr


def test_step_cache_replay_rejects_out_of_workspace_trace_paths(tmp_path: Path) -> None:
    sentinel = tmp_path / "sentinel.txt"
    sentinel.write_text("untouched\n", encoding="utf-8")
    original: Any = json.loads(
        (_REPO_ROOT / "specs/traces/step_cache.itf.json").read_text(encoding="utf-8")
    )

    for bad_key in (str(sentinel), "../escape.py"):
        data: Any = json.loads(json.dumps(original))
        data["states"][0]["files"]["#map"].append([bad_key, "v1"])
        bad_trace = tmp_path / "bad_paths.itf.json"
        bad_trace.write_text(json.dumps(data), encoding="utf-8")
        res = _run_adapter("tests/replay_step_cache_adapter.py", bad_trace, mutant=False)
        assert res.returncode == 1, res.stdout + res.stderr
        assert "replay mismatch" in res.stderr
    assert sentinel.read_text(encoding="utf-8") == "untouched\n"


def test_replay_mutant_mode_never_reports_a_kill_it_did_not_earn(tmp_path: Path) -> None:
    sys.path.insert(0, str(_REPO_ROOT / "tests"))
    try:
        import replay_support as support
    finally:
        sys.path.pop(0)

    trace = tmp_path / "t.itf.json"
    trace.write_text("{}", encoding="utf-8")
    argv = ["adapter.py", str(trace)]

    def mismatch(_trace: Path, _module: Any) -> None:
        raise support.ReplayMismatch("diverged")

    def crash(_trace: Path, _module: Any) -> None:
        raise KeyError("unrelated")

    def survive(_trace: Path, _module: Any) -> None:
        return None

    applies = support.Mutant(
        name="applies",
        description="real anchor",
        module="shadow_stack.cache",
        replacements=(
            (
                'CACHE_SCHEMA_VERSION = "shadow-stack-step-cache-v1"',
                "CACHE_SCHEMA_VERSION = 'x'",
                1,
            ),
        ),
    )
    stale = support.Mutant(
        name="stale",
        description="anchor no longer in the source",
        module="shadow_stack.cache",
        replacements=(("this text is not in cache.py", "x", 1),),
    )

    def run(replay: Any, mutants: tuple[Any, ...], *, mutant_mode: bool) -> int:
        previous = os.environ.pop("REPLAY_MUTANT", None)
        if mutant_mode:
            os.environ["REPLAY_MUTANT"] = "1"
        try:
            return int(support.run_adapter_main(argv, script="a", replay=replay, mutants=mutants))
        finally:
            os.environ.pop("REPLAY_MUTANT", None)
            if previous is not None:
                os.environ["REPLAY_MUTANT"] = previous

    # Baseline: 0 when the replay agrees, 1 on a mismatch.
    assert run(survive, (applies,), mutant_mode=False) == 0
    assert run(mismatch, (applies,), mutant_mode=False) == 1
    # Mutant mode exits non-zero (killed) only when every mutant applied and mismatched.
    assert run(mismatch, (applies,), mutant_mode=True) == 1
    assert run(survive, (applies,), mutant_mode=True) == 0
    assert run(crash, (applies,), mutant_mode=True) == 0
    assert run(mismatch, (stale,), mutant_mode=True) == 0
    assert run(mismatch, (applies, stale), mutant_mode=True) == 0
    assert run(mismatch, (), mutant_mode=True) == 0
    # The mutated copy is separate from the imported implementation.
    import shadow_stack.cache as cache_module

    mutated = support.load_mutant_module(applies)
    assert mutated.CACHE_SCHEMA_VERSION == "x"
    assert cache_module.CACHE_SCHEMA_VERSION == "shadow-stack-step-cache-v1"
    assert support.decode_itf({"#map": [[{"#tup": ["a", {"#bigint": "2"}]}, {"#set": [1]}]]}) == {
        ("a", 2): frozenset({1})
    }


@pytest.mark.parametrize("reported", [[], ["lint"]])
def test_incomplete_passing_receipt_is_not_recorded(tmp_path: Path, reported: list[str]) -> None:
    guard = _loop_guard(tmp_path)
    receipt = _run_level_receipt(
        tmp_path,
        "pass.json",
        ok=True,
        verdict="PASSED",
        expected_targets=["lint", "test"] if reported else ["lint"],
        gates=[{"gate": g, "ok": True, "verdict": "PASSED", "tree_clean": True} for g in reported],
    )
    decision = guard.record_attempt(task_id="bad", receipt_path=receipt, diff_text="")
    assert decision.decision == "ESCALATE_MISSING_RECEIPT"
    assert guard.load_state("bad")["attempts"] == []


@pytest.mark.parametrize("corruption", ["utf8", "nesting", "integer", "run-error", "gate-message"])
def test_corrupt_receipt_preserves_existing_attempts(tmp_path: Path, corruption: str) -> None:
    guard = _loop_guard(tmp_path)
    receipt = _run_level_receipt(tmp_path, "run.json", gates=[])
    guard.record_attempt(task_id="decode", receipt_path=receipt, diff_text="")
    before = guard.load_state("decode")
    if corruption == "utf8":
        receipt.write_bytes(b"\xff")
    elif corruption == "nesting":
        depth = sys.getrecursionlimit() + 1
        receipt.write_text("[" * depth + "0" + "]" * depth)
    elif corruption == "integer":
        prior = sys.get_int_max_str_digits()
        try:
            sys.set_int_max_str_digits(640)
            receipt.write_text("1" * 641)
            decision = guard.record_attempt(task_id="decode", receipt_path=receipt, diff_text="")
        finally:
            sys.set_int_max_str_digits(prior)
        assert decision.decision == "ESCALATE_MISSING_RECEIPT"
        assert guard.load_state("decode") == before
        return
    else:
        payload = json.loads(receipt.read_text())
        if corruption == "run-error":
            payload["error"] = "\ud800"
        else:
            payload["gates"] = [{"gate": "lint", "ok": False, "message": "\ud800"}]
        receipt.write_text(json.dumps(payload))
    decision = guard.record_attempt(task_id="decode", receipt_path=receipt, diff_text="")
    assert decision.decision == "ESCALATE_MISSING_RECEIPT"
    assert guard.load_state("decode") == before


def test_write_replay_requires_correct_last_path(tmp_path: Path) -> None:
    script, trace, _ = _SPEC_ADAPTERS[1]
    data = json.loads((_REPO_ROOT / trace).read_text())
    write = next(s for s in data["states"] if s["lastOp"] == "write")
    write["lastPath"] = next(p for p, _ in write["files"]["#map"] if p != write["lastPath"])
    path = tmp_path / "wrong-path.json"
    path.write_text(json.dumps(data))
    result = _run_adapter(script, path, mutant=False)
    assert result.returncode == 1 and "changed paths do not match lastPath" in result.stderr


@pytest.mark.parametrize("field", ["attempts", "totalContinues", "stagnantRun"])
def test_doom_loop_replay_rejects_corrupt_history(tmp_path: Path, field: str) -> None:
    script, trace, _ = _SPEC_ADAPTERS[0]
    data = json.loads((_REPO_ROOT / trace).read_text())
    last = data["states"][-1]
    if field == "attempts":
        last[field][0]["diff"] = "wrong"
    else:
        last[field]["#bigint"] = "999"
    path = tmp_path / "wrong-history.json"
    path.write_text(json.dumps(data))
    result = _run_adapter(script, path, mutant=False)
    assert result.returncode == 1 and "replay mismatch" in result.stderr


# --------------------------------------------------------------------------
# Patch guard
# --------------------------------------------------------------------------

_GUARD_CFG = PatchGuardConfig(
    frozen_paths=("specs/traces/**", ".github/workflows/**", "protocol/test_vectors.json"),
)


_BASE_ENV_NAMES = (
    "SHADOW_STACK_FROZEN_APPROVAL",
    "SHADOW_STACK_PATCH_GUARD_BASE",
    "GITHUB_BASE_SHA",
    "CI",
    "GITHUB_ACTIONS",
)


@pytest.fixture(autouse=True)
def _isolate_patch_guard_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # Tests build their own throwaway repositories, so the base commit and CI
    # markers of the surrounding run must not leak into them.
    for name in _BASE_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        [
            "git",
            "-c",
            "user.name=guard",
            "-c",
            "user.email=guard@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-q", "-b", "main")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (root / "specs" / "traces").mkdir(parents=True)
    (root / "specs" / "traces" / "t.itf.json").write_text('{"states": [{}]}\n', encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "init")


def _rules(root: Path, diff_text: str, cfg: PatchGuardConfig = _GUARD_CFG) -> set[str]:
    return {f.rule for f in run_patch_guard(root, cfg, diff_text=diff_text).findings}


def _plain_diff(old: str, new: str) -> str:
    return f"--- {old}\n+++ {new}\n@@ -1 +1 @@\n-a\n+b\n"


def test_patch_guard_glob_semantics() -> None:
    assert path_matches_any("specs/traces/a.itf.json", ("specs/traces/**",))
    assert path_matches_any("specs/traces/deep/a.json", ("specs/traces/**",))
    assert path_matches_any("specs/traces", ("specs/traces/**",))
    assert path_matches_any("specs/traces/a.json", ("specs/traces/",))
    assert not path_matches_any("specs/traces_other/a.json", ("specs/traces/**",))
    assert not path_matches_any("xspecs/traces/a.json", ("specs/traces/**",))
    # '*' never crosses a directory boundary; '**/' matches zero or more directories.
    assert path_matches_any("a.png", ("*.png",))
    assert not path_matches_any("docs/a.png", ("*.png",))
    assert path_matches_any("a.png", ("**/*.png",))
    assert path_matches_any("docs/img/a.png", ("**/*.png",))
    assert not path_matches_any("ab.png", ("?.png",))
    # Regex metacharacters in patterns are literal.
    assert not path_matches_any("protocol/test_vectorsXjson", ("protocol/test_vectors.json",))
    assert glob_to_regex("a/**/b").match("a/b") is not None
    assert glob_to_regex("a/**/b").match("a/x/y/b") is not None
    # Case-folded and separator/dot-normalized so spelling tricks cannot dodge a frozen path.
    assert path_matches_any(".GitHub/Workflows/ci.yml", (".github/workflows/**",))
    assert path_matches_any("./specs//traces/./a.json", ("specs/traces/**",))
    assert path_matches_any("specs\\traces\\a.json", ("specs/traces/**",))
    assert path_matches_any("src/../specs/traces/a.json", ("specs/traces/**",))


def test_patch_guard_clean_diff_passes(tmp_path: Path) -> None:
    diff = (
        "diff --git a/src/app.py b/src/app.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -1 +1,2 @@\n"
        " x = 1\n"
        "+y = 2\n"
        "diff --git a/docs/new.md b/docs/new.md\n"
        "new file mode 100644\n"
        "index 0000000..3333333\n"
        "--- /dev/null\n"
        "+++ b/docs/new.md\n"
        "@@ -0,0 +1 @@\n"
        "+hello\n"
    )
    report = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=diff)
    assert report.verdict == "PASSED"
    assert report.ok is True
    assert report.files_checked == 2
    assert report.findings == ()
    # An empty diff is a clean (zero-file) change set.
    empty = run_patch_guard(tmp_path, _GUARD_CFG, diff_text="")
    assert empty.verdict == "PASSED" and empty.files_checked == 0


def test_patch_guard_rejects_path_traversal_and_absolute_paths(tmp_path: Path) -> None:
    assert "path-traversal" in _rules(tmp_path, _plain_diff("a/src/x.py", "b/../../etc/passwd"))
    assert "path-traversal" in _rules(tmp_path, _plain_diff("a/src/x.py", "b/src/../../x.py"))
    # Traversal hidden in the old name, a backslash spelling, and a -p0 style path.
    assert "path-traversal" in _rules(tmp_path, _plain_diff("a/../x.py", "b/src/x.py"))
    assert "path-traversal" in _rules(tmp_path, _plain_diff("a/src/x.py", "b/src\\..\\..\\x.py"))
    assert "path-traversal" in _rules(tmp_path, _plain_diff("../x.py", "../x.py"))
    assert "absolute-path" in _rules(tmp_path, _plain_diff("/etc/passwd", "/etc/passwd"))
    assert "absolute-path" in _rules(tmp_path, _plain_diff("a/x", "C:\\Windows\\system.ini"))
    # A path that is absolute once the diff prefix is stripped.
    assert "absolute-path" in _rules(tmp_path, _plain_diff("a//etc/passwd", "b//etc/passwd"))

    # git C-quoted paths are decoded before checking (octal-escaped "../").
    quoted = (
        'diff --git "a/\\056\\056/evil.py" "b/\\056\\056/evil.py"\n'
        '--- "a/\\056\\056/evil.py"\n'
        '+++ "b/\\056\\056/evil.py"\n'
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    assert "path-traversal" in _rules(tmp_path, quoted)

    # The `diff --git` line is checked even when ---/+++ name an innocent file.
    mismatch = (
        "diff --git a/../outside.py b/../outside.py\n"
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    assert "path-traversal" in _rules(tmp_path, mismatch)

    # Rename destinations are checked.
    rename = (
        "diff --git a/src/app.py b/src/app.py\n"
        "similarity index 100%\n"
        "rename from src/app.py\n"
        "rename to ../outside.py\n"
    )
    assert "path-traversal" in _rules(tmp_path, rename)

    # Writes into git internals are rejected, including case and trailing-dot spellings.
    assert "git-internal" in _rules(
        tmp_path, _plain_diff("a/.git/hooks/pre-commit", "b/.git/hooks/pre-commit")
    )
    assert "git-internal" in _rules(tmp_path, _plain_diff("a/.GIT/config", "b/.GIT/config"))
    assert "git-internal" in _rules(
        tmp_path, _plain_diff("a/sub/.git./config", "b/sub/.git./config")
    )
    # ...but ordinary dotfiles that merely start with ".git" are fine.
    assert _rules(tmp_path, _plain_diff("a/.gitignore", "b/.gitignore")) == set()
    assert _rules(tmp_path, _plain_diff("a/.github/x.md", "b/.github/x.md")) == set()


def test_patch_guard_hunk_bodies_cannot_spoof_or_hide_headers(tmp_path: Path) -> None:
    # A removed line "-- a/../../x" renders as "--- a/../../x" inside a hunk and an added
    # line "++ b/../../x" renders as "+++ b/../../x". They are content, not headers.
    benign = (
        "--- a/notes.md\n+++ b/notes.md\n@@ -1,2 +1,2 @@\n--- a/../../x\n+++ b/../../x\n keep\n"
    )
    report = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=benign)
    assert report.verdict == "PASSED"
    assert report.files_checked == 1

    # A real second file section after a complete hunk is still discovered.
    hidden = (
        "--- a/notes.md\n"
        "+++ b/notes.md\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
        "--- a/specs/traces/t.itf.json\n"
        "+++ b/specs/traces/t.itf.json\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    hidden_report = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=hidden)
    assert hidden_report.files_checked == 2
    assert {f.rule for f in hidden_report.findings} == {"frozen-path"}

    # Hunk counts that lie about the body fail closed instead of swallowing headers.
    lying = (
        "--- a/notes.md\n"
        "+++ b/notes.md\n"
        "@@ -1,50 +1,50 @@\n"
        "-a\n"
        "+b\n"
        "diff --git a/specs/traces/t.itf.json b/specs/traces/t.itf.json\n"
        "--- a/specs/traces/t.itf.json\n"
        "+++ b/specs/traces/t.itf.json\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    assert {"malformed-diff", "frozen-path"} <= _rules(tmp_path, lying)


def test_patch_guard_malformed_diffs_fail_closed(tmp_path: Path) -> None:
    assert _rules(tmp_path, "this is not a diff at all\n") == {"malformed-diff"}
    assert "malformed-diff" in _rules(tmp_path, "@@ -1 +1 @@\n-a\n+b\n")
    assert "malformed-diff" in _rules(tmp_path, "--- a/x\n+++ b/x\n@@ garbage @@\n")
    assert "malformed-diff" in _rules(tmp_path, "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n-a\n")
    assert "malformed-diff" in _rules(tmp_path, "--- /dev/null\n+++ /dev/null\n")
    # A `diff --git` header with no parseable names (ambiguous rename without extended headers).
    assert "malformed-diff" in _rules(tmp_path, "diff --git a/one two b/three\n")
    assert "malformed-diff" in _rules(tmp_path, 'diff --git "a/unterminated b/x\n')
    assert "malformed-diff" in _rules(tmp_path, "*** a/x\n--- b/x\n***************\n")
    assert "malformed-diff" in _rules(tmp_path, "Binary files a/x.bin and b/x.bin differ\n")
    report = run_patch_guard(tmp_path, _GUARD_CFG, diff_text="garbage\n")
    assert report.verdict == "FAILED" and report.ok is False


def test_patch_guard_binary_diffs_and_allowlist(tmp_path: Path) -> None:
    git_binary = (
        "diff --git a/assets/logo.png b/assets/logo.png\n"
        "new file mode 100644\n"
        "index 0000000..89abcde\n"
        "GIT binary patch\n"
        "literal 4\n"
        "LcmZQzU|?VZ\n"
        "\n"
    )
    assert _rules(tmp_path, git_binary) == {"binary-diff"}

    stat_only = (
        "diff --git a/tool.bin b/tool.bin\n"
        "index 1111111..2222222 100644\n"
        "Binary files a/tool.bin and b/tool.bin differ\n"
    )
    assert _rules(tmp_path, stat_only) == {"binary-diff"}

    # A NUL byte smuggled through a "text" hunk is still binary content.
    nul_hunk = "--- a/data.txt\n+++ b/data.txt\n@@ -1 +1 @@\n-a\n+b\0c\n"
    assert _rules(tmp_path, nul_hunk) == {"binary-diff"}

    allow_png = PatchGuardConfig(allow_binary_globs=("assets/**/*.png",))
    assert _rules(tmp_path, git_binary, allow_png) == set()
    # The allowlist is anchored: a different directory or extension is still rejected.
    assert _rules(tmp_path, stat_only, allow_png) == {"binary-diff"}
    elsewhere = git_binary.replace("assets/logo.png", "src/logo.png")
    assert _rules(tmp_path, elsewhere, allow_png) == {"binary-diff"}
    # The allowlist applies to the resolved path, not to a shorter spelling of it.
    nested = "--- x/assets/logo.png\n+++ x/assets/logo.png\n@@ -1 +1 @@\n-a\n+b\0c\n"
    assert _rules(tmp_path, nested, allow_png) == {"binary-diff"}
    # An allowed extension cannot be claimed through a traversal spelling.
    sneaky = git_binary.replace("assets/logo.png", "assets/../../logo.png")
    assert "path-traversal" in _rules(tmp_path, sneaky, allow_png)

    assert _rules(tmp_path, git_binary, PatchGuardConfig(forbid_binary=False)) == set()
    # Allowing a binary never waives the frozen-path rule.
    frozen_bin = git_binary.replace("assets/logo.png", "specs/traces/blob.png")
    cfg = PatchGuardConfig(frozen_paths=("specs/traces/**",), allow_binary_globs=("**/*.png",))
    assert _rules(tmp_path, frozen_bin, cfg) == {"frozen-path"}


def test_patch_guard_frozen_paths_violation_and_allowlist(tmp_path: Path) -> None:
    edit = (
        "diff --git a/specs/traces/t.itf.json b/specs/traces/t.itf.json\n"
        "--- a/specs/traces/t.itf.json\n"
        "+++ b/specs/traces/t.itf.json\n"
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    report = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=edit)
    assert report.verdict == "FAILED"
    assert [f.rule for f in report.findings] == ["frozen-path"]
    assert report.findings[0].path == "specs/traces/t.itf.json"
    assert "specs/traces/**" in report.findings[0].message

    # Deleting, creating, and renaming out of a frozen path are all edits.
    delete = (
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
        "deleted file mode 100644\n"
        "--- a/.github/workflows/ci.yml\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n-a\n"
    )
    assert _rules(tmp_path, delete) == {"frozen-path"}
    create = "--- /dev/null\n+++ b/protocol/test_vectors.json\n@@ -0,0 +1 @@\n+{}\n"
    assert _rules(tmp_path, create) == {"frozen-path"}
    rename_out = (
        "diff --git a/specs/traces/t.itf.json b/tmp/t.json\n"
        "similarity index 100%\n"
        "rename from specs/traces/t.itf.json\n"
        "rename to tmp/t.json\n"
    )
    assert _rules(tmp_path, rename_out) == {"frozen-path"}
    rename_in = rename_out.replace("rename to tmp/t.json", "rename to specs/traces/z.json").replace(
        "rename from specs/traces/t.itf.json", "rename from tmp/a.json"
    )
    assert "frozen-path" in _rules(tmp_path, rename_in)
    # Pure mode changes are edits too.
    chmod = (
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
        "old mode 100644\nnew mode 100755\n"
    )
    assert _rules(tmp_path, chmod) == {"frozen-path"}
    # Spelling tricks: case, dot segments, and -p0 paths without a/ b/ prefixes.
    assert "frozen-path" in _rules(tmp_path, edit.replace("specs/traces", "SPECS/Traces"))
    assert "frozen-path" in _rules(tmp_path, edit.replace("specs/traces", "specs/./traces"))
    assert "frozen-path" in _rules(tmp_path, edit.replace("specs/traces", "src/../specs/traces"))
    p0 = "--- specs/traces/t.itf.json\n+++ specs/traces/t.itf.json\n@@ -1 +1 @@\n-a\n+b\n"
    assert _rules(tmp_path, p0) == {"frozen-path"}
    # Sibling paths that only share a prefix are not frozen.
    assert _rules(tmp_path, edit.replace("specs/traces/", "specs/traces_v2/")) == set()

    # Explicit allow: per-run flag (exact or glob) and config allow_frozen.
    exact = run_patch_guard(
        tmp_path, _GUARD_CFG, diff_text=edit, allow_frozen=("specs/traces/t.itf.json",)
    )
    assert exact.verdict == "PASSED"
    by_glob = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=edit, allow_frozen=("specs/**",))
    assert by_glob.verdict == "PASSED"
    # Allowing one frozen path does not allow another.
    other = run_patch_guard(
        tmp_path, _GUARD_CFG, diff_text=delete, allow_frozen=("specs/traces/**",)
    )
    assert {f.rule for f in other.findings} == {"frozen-path"}
    cfg_allow = PatchGuardConfig(
        frozen_paths=("specs/traces/**",), allow_frozen=("specs/traces/t.itf.json",)
    )
    assert _rules(tmp_path, edit, cfg_allow) == set()
    assert _rules(tmp_path, edit.replace("t.itf.json", "u.itf.json"), cfg_allow) == {"frozen-path"}
    # allow_frozen never waives structural rules.
    escape = run_patch_guard(
        tmp_path, _GUARD_CFG, diff_text=_plain_diff("a/../x", "b/../x"), allow_frozen=("**",)
    )
    assert {f.rule for f in escape.findings} == {"path-traversal"}


def test_patch_guard_symlink_escape_in_diff_and_on_disk(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("s\n", encoding="utf-8")

    def link_diff(path: str, target: str) -> str:
        return (
            f"diff --git a/{path} b/{path}\n"
            "new file mode 120000\n"
            "index 0000000..1111111\n"
            "--- /dev/null\n"
            f"+++ b/{path}\n"
            "@@ -0,0 +1 @@\n"
            f"+{target}\n"
            "\\ No newline at end of file\n"
        )

    cfg = PatchGuardConfig()
    assert _rules(repo, link_diff("link", "../outside/secret.txt"), cfg) == {"symlink-escape"}
    assert _rules(repo, link_diff("link", "/etc/passwd"), cfg) == {"symlink-escape"}
    assert _rules(repo, link_diff("a/b/link", "../../../outside"), cfg) == {"symlink-escape"}
    assert _rules(repo, link_diff("link", "src/../../outside"), cfg) == {"symlink-escape"}
    # In-repo relative targets are fine, including ones that climb but stay inside.
    assert _rules(repo, link_diff("link", "src/app.py"), cfg) == set()
    assert _rules(repo, link_diff("a/b/link", "../../src/app.py"), cfg) == set()
    # An existing file retargeted into a symlink via a mode change is also checked.
    typechange = (
        "diff --git a/cfg b/cfg\n"
        "deleted file mode 100644\n"
        "--- a/cfg\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"
        "diff --git a/cfg b/cfg\n"
        "new file mode 120000\n"
        "--- /dev/null\n+++ b/cfg\n@@ -0,0 +1 @@\n+/etc/hosts\n"
    )
    assert "symlink-escape" in _rules(repo, typechange, cfg)
    # A symlink section with no readable target fails closed.
    no_target = "diff --git a/l b/l\nnew file mode 120000\nindex 0000000..1111111\n"
    assert _rules(repo, no_target, cfg) == {"symlink-escape"}

    # On-disk: a patch that writes *through* an existing symlinked directory escapes the root.
    (repo / "vendor").symlink_to(outside, target_is_directory=True)
    through = _plain_diff("a/vendor/secret.txt", "b/vendor/secret.txt")
    assert _rules(repo, through, cfg) == {"symlink-escape"}
    new_through = "--- /dev/null\n+++ b/vendor/deep/new.txt\n@@ -0,0 +1 @@\n+x\n"
    assert _rules(repo, new_through, cfg) == {"symlink-escape"}
    # A symlinked directory that stays inside the root is not an escape.
    (repo / "real").mkdir()
    (repo / "alias").symlink_to(repo / "real", target_is_directory=True)
    assert _rules(repo, _plain_diff("a/alias/f.txt", "b/alias/f.txt"), cfg) == set()
    # In-repo symlink aliases into .git/ or a frozen directory are resolved and rejected.
    (repo / ".git").mkdir(exist_ok=True)
    (repo / "git_alias").symlink_to(repo / ".git", target_is_directory=True)
    assert "git-internal" in _rules(
        repo, _plain_diff("a/git_alias/config", "b/git_alias/config"), cfg
    )
    (repo / "specs" / "traces").mkdir(parents=True, exist_ok=True)
    (repo / "trace_alias").symlink_to(repo / "specs" / "traces", target_is_directory=True)
    assert "frozen-path" in _rules(
        repo, _plain_diff("a/trace_alias/t.itf.json", "b/trace_alias/t.itf.json"), _GUARD_CFG
    )
    # Proposed symlinks whose targets traverse an escaping symlink (including with '..') are rejected.
    assert "symlink-escape" in _rules(repo, link_diff("hop", "vendor/secret.txt"), cfg)
    assert "symlink-escape" in _rules(repo, link_diff("hop_up", "vendor/../ok.txt"), cfg)
    # Multi-hop proposed symlink chain inside a single patch must flag both hop1 and hop2.
    chain = link_diff("hop1", "hop2") + link_diff("hop2", "../outside/secret.txt")
    chain_findings = {
        (f.rule, f.path) for f in run_patch_guard(repo, cfg, diff_text=chain).findings
    }
    assert ("symlink-escape", "hop1") in chain_findings
    assert ("symlink-escape", "hop2") in chain_findings
    # A write through a proposed symlink alias to a frozen file must flag the write path.
    file_only_cfg = PatchGuardConfig(frozen_paths=("specs/traces/t.itf.json",))
    proposed_alias = link_diff("p_alias", "specs/traces") + _plain_diff(
        "a/p_alias/t.itf.json", "b/p_alias/t.itf.json"
    )
    alias_findings = {
        (f.rule, f.path)
        for f in run_patch_guard(repo, file_only_cfg, diff_text=proposed_alias).findings
    }
    assert ("frozen-path", "p_alias/t.itf.json") in alias_findings
    # Alternating on-disk symlink -> proposed symlink -> frozen file must be caught.
    (repo / "sub").mkdir(exist_ok=True)
    (repo / "disk_hop").symlink_to(repo / "sub", target_is_directory=True)
    mixed_chain = link_diff("sub/p_alias", "../specs/traces") + _plain_diff(
        "a/disk_hop/p_alias/t.itf.json", "b/disk_hop/p_alias/t.itf.json"
    )
    mixed_findings = {
        (f.rule, f.path)
        for f in run_patch_guard(repo, file_only_cfg, diff_text=mixed_chain).findings
    }
    assert ("frozen-path", "disk_hop/p_alias/t.itf.json") in mixed_findings
    # Replacing an intermediate on-disk symlink in the same patch must also be caught.
    (repo / "sub" / "mid_link").symlink_to(repo / "real", target_is_directory=True)
    replace_mid = link_diff("sub/mid_link", "../specs/traces") + _plain_diff(
        "a/disk_hop/mid_link/t.itf.json", "b/disk_hop/mid_link/t.itf.json"
    )
    replace_findings = {
        (f.rule, f.path)
        for f in run_patch_guard(repo, file_only_cfg, diff_text=replace_mid).findings
    }
    assert ("frozen-path", "disk_hop/mid_link/t.itf.json") in replace_findings


def test_patch_guard_git_working_tree_and_base(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    _init_git_repo(repo)

    clean = run_patch_guard(repo, _GUARD_CFG)
    assert clean.verdict == "PASSED" and clean.files_checked == 0

    (repo / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "src" / "new.py").write_text("y = 1\n", encoding="utf-8")
    ok = run_patch_guard(repo, _GUARD_CFG)
    assert ok.verdict == "PASSED"
    assert ok.source == "git:working-tree"
    assert ok.files_checked == 2

    # Tracked frozen edit (unstaged), then staged, then an untracked frozen file.
    trace = repo / "specs" / "traces" / "t.itf.json"
    trace.write_text('{"states": [{"tampered": true}]}\n', encoding="utf-8")
    assert {(f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings} == {
        ("frozen-path", "specs/traces/t.itf.json")
    }
    _git(repo, "add", "-A")
    assert {f.rule for f in run_patch_guard(repo, _GUARD_CFG).findings} == {"frozen-path"}
    allowed = run_patch_guard(repo, _GUARD_CFG, allow_frozen=("specs/traces/t.itf.json",))
    assert allowed.verdict == "PASSED"
    _git(repo, "commit", "-q", "-m", "wip")
    assert run_patch_guard(repo, _GUARD_CFG).verdict == "PASSED"

    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("on: push\n", encoding="utf-8")
    untracked = run_patch_guard(repo, _GUARD_CFG)
    assert {(f.rule, f.path) for f in untracked.findings} == {
        ("frozen-path", ".github/workflows/ci.yml")
    }
    # include_untracked=false narrows the scan to tracked changes only.
    tracked_only = PatchGuardConfig(frozen_paths=_GUARD_CFG.frozen_paths, include_untracked=False)
    assert run_patch_guard(repo, tracked_only).verdict == "PASSED"
    (repo / ".github" / "workflows" / "ci.yml").unlink()

    # --base compares against the supplied commit, so the committed frozen edit is seen again.
    _git(repo, "checkout", "-q", "-b", "feature")
    first = _git(repo, "rev-list", "--max-parents=0", "HEAD").strip()
    based = run_patch_guard(repo, _GUARD_CFG, base=first)
    assert based.source == f"git:{first}"
    assert {f.rule for f in based.findings} == {"frozen-path"}
    # Deleting a frozen file is caught.
    trace.unlink()
    assert {f.rule for f in run_patch_guard(repo, _GUARD_CFG).findings} == {"frozen-path"}
    _git(repo, "checkout", "-q", "--", "specs/traces/t.itf.json")

    # Binary files: untracked and tracked, with allowlist.
    (repo / "blob.bin").write_bytes(b"\x00\x01\x02binary")
    assert {(f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings} == {
        ("binary-diff", "blob.bin")
    }
    _git(repo, "add", "blob.bin")
    assert {f.rule for f in run_patch_guard(repo, _GUARD_CFG).findings} == {"binary-diff"}
    allow_bin = PatchGuardConfig(allow_binary_globs=("*.bin",))
    assert run_patch_guard(repo, allow_bin).verdict == "PASSED"
    # A .gitattributes override cannot relabel NUL-bearing content as text (even when staged and reverted on disk).
    (repo / ".gitattributes").write_text("*.bin text diff\n", encoding="utf-8")
    (repo / "blob.bin").write_text("plain text on disk\n", encoding="utf-8")
    assert "binary-diff" in {f.rule for f in run_patch_guard(repo, _GUARD_CFG).findings}

    # SHADOW_STACK_PATCH_GUARD_BASE inspects committed edits on a clean checkout.
    _git(repo, "reset", "--hard", "-q", "HEAD")
    (repo / ".gitattributes").unlink(missing_ok=True)
    old_env = os.environ.get("SHADOW_STACK_PATCH_GUARD_BASE")
    os.environ["SHADOW_STACK_PATCH_GUARD_BASE"] = first
    try:
        env_based = run_patch_guard(repo, _GUARD_CFG)
    finally:
        if old_env is None:
            os.environ.pop("SHADOW_STACK_PATCH_GUARD_BASE", None)
        else:
            os.environ["SHADOW_STACK_PATCH_GUARD_BASE"] = old_env
    assert env_based.source == f"git:{first}"
    assert {f.rule for f in env_based.findings} == {"frozen-path"}

    # Mixed-format diff beside a valid section must fail closed as malformed-diff.
    mixed = (
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
        "Index: specs/traces/t.itf.json\n"
    )
    assert "malformed-diff" in _rules(repo, mixed, _GUARD_CFG)
    unreconciled = (
        "diff --git a/has space.py b/other space.py\n"
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
    )
    assert "malformed-diff" in _rules(repo, unreconciled, _GUARD_CFG)
    truncated_hdr = (
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
        "--- a/specs/traces/t.itf.json\n"
    )
    assert "malformed-diff" in _rules(repo, truncated_hdr, _GUARD_CFG)
    # A NUL byte beyond the first 8 KiB is still found.
    (repo / "late.dat").write_bytes(b"a" * 70000 + b"\x00")
    assert ("binary-diff", "late.dat") in {
        (f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings
    }
    (repo / "late.dat").unlink()
    (repo / ".gitattributes").unlink(missing_ok=True)
    _git(repo, "rm", "-q", "-f", "--ignore-unmatch", "--cached", "blob.bin")
    (repo / "blob.bin").unlink(missing_ok=True)
    # Staged deletion replaced by an untracked binary at the same path must be caught.
    _git(repo, "rm", "-q", "--cached", "src/app.py")
    (repo / "src" / "app.py").write_bytes(b"\x00replaced-binary")
    assert ("binary-diff", "src/app.py") in {
        (f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings
    }
    _git(repo, "reset", "--hard", "-q", "HEAD")

    # Symlinks: escaping (relative and absolute, untracked and staged) vs in-repo.
    (repo / "escape").symlink_to("../outside")
    assert {(f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings} == {
        ("symlink-escape", "escape")
    }
    _git(repo, "add", "escape")
    assert {f.rule for f in run_patch_guard(repo, _GUARD_CFG).findings} == {"symlink-escape"}
    _git(repo, "rm", "-q", "-f", "--cached", "escape")
    (repo / "escape").unlink()
    (repo / "abs").symlink_to(outside)
    assert {f.rule for f in run_patch_guard(repo, _GUARD_CFG).findings} == {"symlink-escape"}
    (repo / "abs").unlink()
    (repo / "inside").symlink_to("src/app.py")
    assert run_patch_guard(repo, _GUARD_CFG).verdict == "PASSED"
    (repo / "inside").unlink()
    # A file replaced by an escaping symlink (typechange) is caught.
    (repo / "src" / "app.py").unlink()
    (repo / "src" / "app.py").symlink_to(outside / "x.py")
    assert ("symlink-escape", "src/app.py") in {
        (f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings
    }
    (repo / "src" / "app.py").unlink()
    _git(repo, "checkout", "-q", "--", "src/app.py")

    # Staged-then-reverted changes are invisible in the working tree but would still be
    # committed, so the index is inspected too.
    original = trace.read_text(encoding="utf-8")
    trace.write_text('{"states": [{"staged": true}]}\n', encoding="utf-8")
    _git(repo, "add", "specs/traces/t.itf.json")
    trace.write_text(original, encoding="utf-8")
    assert {(f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings} == {
        ("frozen-path", "specs/traces/t.itf.json")
    }
    _git(repo, "reset", "-q", "--", "specs/traces/t.itf.json")
    assert run_patch_guard(repo, _GUARD_CFG).verdict == "PASSED"
    # Same for a staged escaping symlink and a staged binary that no longer exist on disk.
    (repo / "ghost").symlink_to("../outside")
    (repo / "ghost.bin").write_bytes(b"\x00\x01")
    _git(repo, "add", "ghost", "ghost.bin")
    (repo / "ghost").unlink()
    (repo / "ghost.bin").unlink()
    assert {(f.rule, f.path) for f in run_patch_guard(repo, _GUARD_CFG).findings} == {
        ("symlink-escape", "ghost"),
        ("binary-diff", "ghost.bin"),
    }
    _git(repo, "rm", "-q", "-f", "--cached", "ghost", "ghost.bin")
    assert run_patch_guard(repo, _GUARD_CFG).verdict == "PASSED"

    # Typed entries are usable directly.
    entries = collect_git_entries(repo, None)
    assert all(isinstance(e, PatchEntry) for e in entries)
    crafted = [PatchEntry(path="../x", candidates=("../x",))]
    assert [f.rule for f in check_entries(repo, _GUARD_CFG, crafted)] == ["path-traversal"]


def test_patch_guard_git_errors_are_infra_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    # Not a git work tree: fail closed. The ceiling keeps git from discovering an
    # enclosing repository when the temp directory happens to live inside one.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    no_repo = run_patch_guard(plain, _GUARD_CFG)
    assert no_repo.verdict == "INFRA_FAIL"
    assert no_repo.ok is False
    assert "git work tree" in no_repo.error

    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    bad_ref = run_patch_guard(repo, _GUARD_CFG, base="no-such-ref")
    assert bad_ref.verdict == "INFRA_FAIL"
    # A base that looks like an option is never passed to git as one.
    option = run_patch_guard(repo, _GUARD_CFG, base="--output=pwned")
    assert option.verdict == "INFRA_FAIL"
    assert not (repo / "pwned").exists()

    # Before the first commit every file is compared against the empty tree.
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    _git(fresh, "init", "-q", "-b", "main")
    (fresh / "specs" / "traces").mkdir(parents=True)
    (fresh / "specs" / "traces" / "t.json").write_text("{}\n", encoding="utf-8")
    _git(fresh, "add", "-A")
    assert {f.rule for f in run_patch_guard(fresh, _GUARD_CFG).findings} == {"frozen-path"}


def test_patch_guard_config_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    _write_toml(
        tmp_path,
        """
[project]
name = "guarded"

[patch_guard]
frozen_paths = ["specs/traces/**"]
allow_binary_globs = ["assets/*.png"]
""",
    )
    cfg = load_config(tmp_path)
    assert cfg.patch_guard.frozen_paths == ("specs/traces/**",)
    assert cfg.patch_guard.allow_binary_globs == ("assets/*.png",)
    assert cfg.patch_guard.forbid_binary is True
    assert cfg.patch_guard.include_untracked is True

    # Fail-closed config: typos, wrong types, and empty patterns are rejected.
    for body in (
        '[patch_guard]\nfrozen_path = ["x"]\n',
        '[patch_guard]\nfrozen_paths = "specs/**"\n',
        '[patch_guard]\nfrozen_paths = [""]\n',
        '[patch_guard]\nforbid_binary = "no"\n',
        "[patch_guard]\ninclude_untracked = 0\n",
    ):
        _write_toml(tmp_path, body)
        with pytest.raises(ConfigError):
            load_config(tmp_path)

    _write_toml(tmp_path, '[patch_guard]\nfrozen_paths = ["specs/traces/**"]\n')
    good = tmp_path / "good.diff"
    good.write_text(_plain_diff("a/src/x.py", "b/src/x.py"), encoding="utf-8")
    bad = tmp_path / "bad.diff"
    bad.write_text(_plain_diff("a/specs/traces/t.json", "b/specs/traces/t.json"), encoding="utf-8")
    root = ["--root", str(tmp_path)]

    assert cli_main([*root, "patch-guard", "--diff-file", str(good)]) == 0
    assert "patch-guard: PASSED" in capsys.readouterr().out
    assert cli_main([*root, "patch-guard", "--diff-file", str(bad)]) == 1
    out = capsys.readouterr().out
    assert "patch-guard: FAILED" in out and "[frozen-path]" in out
    assert (
        cli_main(
            [*root, "patch-guard", "--diff-file", str(bad), "--allow-frozen", "specs/traces/**"]
        )
        == 0
    )
    capsys.readouterr()

    assert cli_main([*root, "patch-guard", "--diff-file", str(bad), "--json"]) == 1
    payload: Any = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "FAILED"
    assert payload["ok"] is False
    assert payload["findings"][0]["rule"] == "frozen-path"

    # Fail-closed exits: unreadable diff file, conflicting sources, non-git working tree.
    assert cli_main([*root, "patch-guard", "--diff-file", str(tmp_path / "missing.diff")]) == 1
    assert "INFRA_FAIL" in capsys.readouterr().out
    assert cli_main([*root, "patch-guard", "--diff-file", str(good), "--base", "main"]) == 1
    assert "INFRA_FAIL" in capsys.readouterr().out
    assert cli_main([*root, "patch-guard"]) == 1
    assert "INFRA_FAIL" in capsys.readouterr().out
    # Non-UTF-8 bytes in a diff are handled without crashing.
    weird = tmp_path / "weird.diff"
    weird.write_bytes(b"--- a/caf\xe9.txt\n+++ b/caf\xe9.txt\n@@ -1 +1 @@\n-a\n+b\n")
    assert cli_main([*root, "patch-guard", "--diff-file", str(weird)]) == 0
    capsys.readouterr()


def test_patch_guard_parser_reports_entry_shapes() -> None:
    entries, findings = parse_unified_diff(
        "diff --git a/old name.txt b/new name.txt\n"
        "similarity index 90%\n"
        "rename from old name.txt\n"
        "rename to new name.txt\n"
        "--- a/old name.txt\n"
        "+++ b/new name.txt\n"
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    assert findings == []
    assert len(entries) == 1
    assert entries[0].path == "new name.txt"
    assert {"old name.txt", "new name.txt"} <= set(entries[0].candidates)

    # Timestamps after a tab in plain `diff -u` headers are not part of the path.
    plain, plain_findings = parse_unified_diff(
        "--- src/a.py\t2026-01-01 00:00:00\n+++ src/a.py\t2026-01-02 00:00:00\n@@ -1 +1 @@\n-a\n+b\n"
    )
    assert plain_findings == []
    assert plain[0].path == "src/a.py"

    # CRLF diffs parse identically.
    crlf, crlf_findings = parse_unified_diff(
        "--- a/x.txt\r\n+++ b/x.txt\r\n@@ -1 +1 @@\r\n-a\r\n+b\r\n"
    )
    assert crlf_findings == []
    assert crlf[0].path == "b/x.txt"
    assert "x.txt" in crlf[0].candidates

    deleted, _ = parse_unified_diff(
        "diff --git a/gone.txt b/gone.txt\ndeleted file mode 100644\n"
        "--- a/gone.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n"
    )
    assert deleted[0].deleted is True
    assert deleted[0].path == "gone.txt"


_GOOD_SECTION = (
    "diff --git a/x.txt b/x.txt\nindex 1111111..2222222 100644\n"
    "--- a/x.txt\n+++ b/x.txt\n@@ -1 +1 @@\n-a\n+b\n"
)


@pytest.mark.parametrize(
    "trailing",
    [
        # ed-style script touching a frozen trace after a clean unified section.
        "diff -e specs/traces/t.itf.json\n1c\n{}\n.\n",
        # Normal-format diff body with no file header at all.
        "1c1\n< old\n---\n> new\n",
        # Unknown patch envelope.
        "*** Begin Patch\n*** Update File: specs/traces/t.itf.json\n",
        "garbage that is not a diff record\n",
    ],
)
def test_parse_rejects_unsupported_section_after_recognized_section(trailing: str) -> None:
    entries, findings = parse_unified_diff(_GOOD_SECTION + trailing)
    assert [e.path for e in entries] == ["x.txt"]
    assert any(f.rule == "malformed-diff" for f in findings)

    # The same content ahead of the recognized section is rejected as well.
    _, leading_findings = parse_unified_diff(trailing + _GOOD_SECTION)
    assert any(f.rule == "malformed-diff" for f in leading_findings)


def test_run_patch_guard_fails_closed_on_partially_inspected_diff(tmp_path: Path) -> None:
    clean = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=_GOOD_SECTION)
    assert clean.verdict == "PASSED"

    mixed = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text=_GOOD_SECTION + "diff -e specs/traces/t.itf.json\n1c\n{}\n.\n",
    )
    assert mixed.verdict == "FAILED"
    assert mixed.files_checked == 1
    assert any(f.rule == "malformed-diff" for f in mixed.findings)


def test_parse_still_accepts_normal_git_and_plain_diff_structure() -> None:
    text = (
        "diff --git a/old.txt b/new.txt\nold mode 100644\nnew mode 100755\n"
        "similarity index 90%\nrename from old.txt\nrename to new.txt\n"
        "index 1111111..2222222\n--- a/old.txt\n+++ b/new.txt\n"
        "@@ -1,2 +1,2 @@ def ctx():\n ctx\n-a\n+b\n\\ No newline at end of file\n"
        "\n"
        "diff -u -r left/y.txt right/y.txt\n"
        "--- left/y.txt\t2026-01-01 00:00:00\n+++ right/y.txt\t2026-01-01 00:00:01\n"
        "@@ -1 +1 @@\n-a\n+b\n"
        "diff --git a/img.bin b/img.bin\nindex 1111111..2222222 100644\n"
        "GIT binary patch\nliteral 5\nMcmZQzU|?imU}9uq00961\n\nliteral 0\nHcmV?d00001\n\n"
    )
    entries, findings = parse_unified_diff(text)
    assert findings == []
    assert [e.path for e in entries] == ["new.txt", "right/y.txt", "img.bin"]
    assert entries[2].is_binary is True


def test_disk_link_dotdot_resolves_in_filesystem_order_and_hits_frozen(tmp_path: Path) -> None:
    (tmp_path / "specs" / "traces").mkdir(parents=True)
    (tmp_path / "specs" / "traces" / "t.itf.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "a").mkdir()
    # a/deep is a directory link; alias goes through it and then back up.
    os.symlink("../specs/traces", tmp_path / "a" / "deep")
    os.symlink("a/deep/../traces", tmp_path / "alias")
    # Sanity: the operating system lands on the frozen trace directory, while a
    # lexical collapse of the target would have produced a/traces instead.
    assert (tmp_path / "alias").resolve() == (tmp_path / "specs" / "traces").resolve()

    entry = PatchEntry(path="alias/t.itf.json", candidates=("alias/t.itf.json",))
    findings = check_entries(tmp_path, _GUARD_CFG, [entry])
    assert [(f.path, f.rule) for f in findings] == [("alias/t.itf.json", "frozen-path")]


def test_disk_link_dotdot_resolves_in_filesystem_order_and_catches_escape(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "a").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    # a/esc points back at the repository root, so a/esc/.. is the directory
    # above the root even though the lexical collapse stays inside it.
    os.symlink("..", repo / "a" / "esc")
    os.symlink("a/esc/../outside", repo / "alias")
    assert (repo / "alias").resolve() == (tmp_path / "outside").resolve()

    entry = PatchEntry(path="alias/new.txt", candidates=("alias/new.txt",))
    findings = check_entries(repo, _GUARD_CFG, [entry])
    assert [(f.path, f.rule) for f in findings] == [("alias/new.txt", "symlink-escape")]


def test_disk_link_dotdot_loop_and_plain_in_repo_link_behaviour(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "docs").mkdir()
    os.symlink("real", tmp_path / "plain")
    os.symlink("docs/../real", tmp_path / "updown")
    os.symlink("loop_b", tmp_path / "loop_a")
    os.symlink("loop_a", tmp_path / "loop_b")
    os.symlink("loop_a/../real", tmp_path / "via_loop")

    ok = check_entries(
        tmp_path,
        _GUARD_CFG,
        [
            PatchEntry(path="plain/x.txt", candidates=("plain/x.txt",)),
            PatchEntry(path="updown/x.txt", candidates=("updown/x.txt",)),
        ],
    )
    assert ok == []

    looped = check_entries(
        tmp_path, _GUARD_CFG, [PatchEntry(path="via_loop/x.txt", candidates=("via_loop/x.txt",))]
    )
    assert [f.rule for f in looped] == ["symlink-escape"]


def _content_only_link_diff(path: str, old: str, new: str) -> str:
    # No index line, no mode line: nothing in the text says this is a symlink.
    return (
        f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        f"@@ -1 +1 @@\n-{old}\n\\ No newline at end of file\n"
        f"+{new}\n\\ No newline at end of file\n"
    )


def test_diff_file_content_only_patch_to_existing_symlink_checks_new_target(
    tmp_path: Path,
) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "real.txt").write_text("x\n", encoding="utf-8")
    (tmp_path / "docs" / "other.txt").write_text("y\n", encoding="utf-8")
    os.symlink("real.txt", tmp_path / "docs" / "link")

    escaping = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text=_content_only_link_diff("docs/link", "real.txt", "../../outside/secret"),
    )
    assert escaping.verdict == "FAILED"
    assert [(f.path, f.rule) for f in escaping.findings] == [("docs/link", "symlink-escape")]

    absolute = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text=_content_only_link_diff("docs/link", "real.txt", "/etc/passwd"),
    )
    assert [f.rule for f in absolute.findings] == ["symlink-escape"]

    # Plain (non-git) unified diffs never carry a mode and get the same check.
    plain = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text="--- docs/link\n+++ docs/link\n@@ -1 +1 @@\n-real.txt\n+../../outside\n",
    )
    assert plain.verdict == "FAILED"
    assert {f.rule for f in plain.findings} == {"symlink-escape"}

    # Retargeting inside the repository stays allowed.
    benign = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text=_content_only_link_diff("docs/link", "real.txt", "other.txt"),
    )
    assert benign.verdict == "PASSED", benign.findings

    # The same text against a regular file is an ordinary content edit.
    (tmp_path / "docs" / "link").unlink()
    (tmp_path / "docs" / "link").write_text("real.txt", encoding="utf-8")
    regular = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text=_content_only_link_diff("docs/link", "real.txt", "../../outside/secret"),
    )
    assert regular.verdict == "PASSED", regular.findings


def test_diff_file_existing_symlink_retargeted_into_frozen_path_blocks_later_write(
    tmp_path: Path,
) -> None:
    (tmp_path / "specs" / "traces").mkdir(parents=True)
    (tmp_path / "scratch").mkdir()
    os.symlink("scratch", tmp_path / "out")
    diff = (
        _content_only_link_diff("out", "scratch", "specs/traces")
        + "diff --git a/out/t.itf.json b/out/t.itf.json\nnew file mode 100644\n"
        "--- /dev/null\n+++ b/out/t.itf.json\n@@ -0,0 +1 @@\n+{}\n"
    )
    report = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=diff)
    assert report.verdict == "FAILED"
    assert ("out/t.itf.json", "frozen-path") in [(f.path, f.rule) for f in report.findings]


def test_diff_file_existing_symlink_with_undeterminable_target_fails_closed(
    tmp_path: Path,
) -> None:
    (tmp_path / "real.txt").write_text("x\n", encoding="utf-8")
    os.symlink("real.txt", tmp_path / "link")

    partial = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text="diff --git a/link b/link\n--- a/link\n+++ b/link\n"
        "@@ -1,2 +1,2 @@\n ctx\n-a\n+b\n",
    )
    assert partial.verdict == "FAILED"
    assert [(f.path, f.rule) for f in partial.findings] == [("link", "symlink-escape")]
    assert "cannot be determined" in partial.findings[0].message

    binary = run_patch_guard(
        tmp_path,
        PatchGuardConfig(forbid_binary=False),
        diff_text="diff --git a/link b/link\nGIT binary patch\nliteral 0\nHcmV?d00001\n\n",
    )
    assert [f.rule for f in binary.findings] == ["symlink-escape"]

    # A pure rename carries no hunks, so the link body is unchanged and the
    # existing in-repo target stays valid.
    same_depth = run_patch_guard(
        tmp_path,
        _GUARD_CFG,
        diff_text="diff --git a/link b/link2\nsimilarity index 100%\n"
        "rename from link\nrename to link2\n",
    )
    assert same_depth.verdict == "PASSED", same_depth.findings


def _committed_frozen_edit_repo(tmp_path: Path) -> tuple[Path, str]:
    """A clean checkout whose HEAD commit edited a frozen trace and a workflow."""
    repo = tmp_path / "repo"
    (repo / "specs" / "traces").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "specs" / "traces" / "t.itf.json").write_text("{}\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    (repo / "shadow-stack.toml").write_text(
        '[project]\nname = "demo"\n\n[patch_guard]\n'
        'frozen_paths = ["specs/traces/**", ".github/workflows/**"]\n',
        encoding="utf-8",
    )
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "specs" / "traces" / "t.itf.json").write_text('{"tampered": true}\n', encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: weakened\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "change")
    return repo, base


@pytest.mark.parametrize("marker", ["CI", "GITHUB_ACTIONS"])
def test_patch_guard_fails_closed_in_ci_without_a_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, marker: str
) -> None:
    repo, base = _committed_frozen_edit_repo(tmp_path)

    # Outside CI a clean tree compared with HEAD is a legitimate local run.
    local = run_patch_guard(repo, _GUARD_CFG)
    assert local.verdict == "PASSED"
    assert local.files_checked == 0

    monkeypatch.setenv(marker, "true")
    blind = run_patch_guard(repo, _GUARD_CFG)
    assert blind.verdict == "INFRA_FAIL"
    assert blind.ok is False
    assert "No base commit supplied in CI" in blind.error

    # With the trusted base the committed frozen edits are inspected.
    monkeypatch.setenv("SHADOW_STACK_PATCH_GUARD_BASE", base)
    seen = run_patch_guard(repo, _GUARD_CFG)
    assert seen.verdict == "FAILED"
    assert {(f.path, f.rule) for f in seen.findings} == {
        ("specs/traces/t.itf.json", "frozen-path"),
        (".github/workflows/ci.yml", "frozen-path"),
    }

    # An explicit --base works the same way, and a file-scoped allowance only
    # clears the path it names.
    monkeypatch.delenv("SHADOW_STACK_PATCH_GUARD_BASE")
    flagged = run_patch_guard(
        repo, _GUARD_CFG, base=base, allow_frozen=("specs/traces/t.itf.json",)
    )
    assert [(f.path, f.rule) for f in flagged.findings] == [
        (".github/workflows/ci.yml", "frozen-path")
    ]

    # A base that does not exist in the checkout is an error, not a pass.
    monkeypatch.setenv("SHADOW_STACK_PATCH_GUARD_BASE", "0" * 40)
    assert run_patch_guard(repo, _GUARD_CFG).verdict == "INFRA_FAIL"

    # Falsy CI markers do not count as CI.
    monkeypatch.delenv("SHADOW_STACK_PATCH_GUARD_BASE")
    monkeypatch.setenv(marker, "false")
    assert run_patch_guard(repo, _GUARD_CFG).verdict == "PASSED"


def test_patch_guard_cli_exits_nonzero_in_ci_without_a_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, base = _committed_frozen_edit_repo(tmp_path)
    monkeypatch.setenv("CI", "true")

    assert cli_main(["--root", str(repo), "patch-guard"]) == 1
    assert "INFRA_FAIL" in capsys.readouterr().out

    monkeypatch.setenv("SHADOW_STACK_PATCH_GUARD_BASE", base)
    assert cli_main(["--root", str(repo), "patch-guard"]) == 1
    out = capsys.readouterr().out
    assert "FAILED" in out
    assert "frozen-path" in out


def test_ci_workflow_supplies_a_trusted_patch_guard_base() -> None:
    workflow = (
        Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"
    ).read_text(encoding="utf-8")
    assert "fetch-depth: 0" in workflow
    assert "github.event.pull_request.base.sha" in workflow
    assert "github.event.before" in workflow
    assert 'echo "SHADOW_STACK_PATCH_GUARD_BASE=$DIFF_BASE" >> "$GITHUB_ENV"' in workflow
    # The base step must come before the gates run and must be able to fail.
    assert workflow.index("SHADOW_STACK_PATCH_GUARD_BASE=$DIFF_BASE") < workflow.index(
        "shadow-stack gate all"
    )
    assert "exit 1" in workflow


@pytest.mark.parametrize("operation", ["rename", "copy"])
@pytest.mark.parametrize(
    ("destination", "rule"), [("link", "symlink-escape"), ("work/link", "frozen-path")]
)
def test_relocated_link_checked_at_destination(
    tmp_path: Path, operation: str, destination: str, rule: str
) -> None:
    source = tmp_path / "deep" / "nested" / "link"
    source.parent.mkdir(parents=True)
    source.symlink_to("../specs/traces/t")
    diff = (
        f"diff --git a/deep/nested/link b/{destination}\nsimilarity index 100%\n"
        f"{operation} from deep/nested/link\n{operation} to {destination}\n"
    )
    report = run_patch_guard(tmp_path, _GUARD_CFG, diff_text=diff)
    assert (destination, rule) in [(f.path, f.rule) for f in report.findings]


def test_proposed_component_before_parent_step(tmp_path: Path) -> None:
    entries = [
        PatchEntry(path=path, candidates=(path,), is_symlink=True, symlink_target=target)
        for path, target in [("component", "specs/child"), ("link", "component/../traces/t")]
    ]
    assert [(f.path, f.rule) for f in check_entries(tmp_path, _GUARD_CFG, entries)] == [
        ("link", "frozen-path")
    ]


@pytest.mark.parametrize("existing", ["prefix\nold", "old\nsuffix", "different"])
def test_content_edit_requires_complete_preimage(tmp_path: Path, existing: str) -> None:
    (tmp_path / "link").symlink_to(existing)
    report = run_patch_guard(
        tmp_path, _GUARD_CFG, diff_text=_content_only_link_diff("link", "old", "new")
    )
    assert report.verdict == "FAILED"
    assert any("cannot be determined" in f.message for f in report.findings)


def test_non_fast_forward_checks_removed_frozen_edit(tmp_path: Path) -> None:
    repo, ancestor = _committed_frozen_edit_repo(tmp_path)
    before = _git(repo, "rev-parse", "HEAD").strip()
    _git(repo, "checkout", "-q", "-b", "replacement", ancestor)
    _git(repo, "commit", "--allow-empty", "-qm", "replacement")
    assert {f.rule for f in run_patch_guard(repo, _GUARD_CFG, base=before).findings} == {
        "frozen-path"
    }


@pytest.mark.parametrize(
    "weakening", ["frozen_paths = []", 'frozen_paths = ["**"]\nallow_frozen = ["**"]']
)
def test_trusted_policy_and_head_bound_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, weakening: str
) -> None:
    repo, base = _committed_frozen_edit_repo(tmp_path)
    trusted = tmp_path / "trusted"
    _git(repo, "worktree", "add", "--detach", str(trusted), base)
    _write_toml(repo, "[patch_guard]\n" + weakening)
    _git(repo, "commit", "-qam", "change candidate policy")
    args = [
        "--root",
        str(repo),
        "patch-guard",
        "--base",
        base,
        "--policy-config",
        str(trusted / "shadow-stack.toml"),
    ]
    assert cli_main(args) == 1
    head = _git(repo, "rev-parse", "HEAD").strip()
    paths = ".github/workflows/ci.yml,specs/traces/t.itf.json"
    for subset in (paths.split(",")[0], paths.upper(), "*", "../specs"):
        monkeypatch.setenv("SHADOW_STACK_FROZEN_APPROVAL", head + ":" + subset)
        assert cli_main(args) == 1
    monkeypatch.setenv("SHADOW_STACK_FROZEN_APPROVAL", head + ":" + paths)
    assert cli_main(args) == 0
    _git(repo, "commit", "--allow-empty", "-qm", "advance head")
    assert cli_main(args) == 1


def test_explicit_link_requires_whole_preimage(tmp_path: Path) -> None:
    link = tmp_path / "link"
    diff = (
        "diff --git a/link b/link\nindex 1111111..2222222 120000\n"
        "--- a/link\n+++ b/link\n@@ -1 +1 @@\n-old\n\\ No newline at end of file\n"
        "+new\n\\ No newline at end of file\n"
    )
    link.symlink_to("old")
    assert not _rules(tmp_path, diff)
    link.unlink()
    link.symlink_to("old\nmore")
    assert "symlink-escape" in _rules(tmp_path, diff)


def _mode_link_creation(mode_line: str) -> str:
    return (
        f"diff --git a/link b/link\n{mode_line}\nindex 0000000..1111111\n"
        "--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+../outside/secret.txt\n"
        "\\ No newline at end of file\n"
    )


def _mode_link_rewrite(index_line: str) -> str:
    return (
        f"diff --git a/link b/link\n{index_line}\n"
        "--- a/link\n+++ b/link\n@@ -1 +1 @@\n-inside\n\\ No newline at end of file\n"
        "+../outside/secret.txt\n\\ No newline at end of file\n"
    )


# Every spelling here is applied by `git apply` as a symlink (it parses modes
# in base 8 and classifies them by file-type bits) or is otherwise unreadable.
_NON_CANONICAL_LINK_MODES = (
    "0120000",
    "00000120000",
    " 120000",
    "+120000",
    "120000 junk",
    "120000x",
    "120777",
    "12000",
    "",
)


@pytest.mark.parametrize("mode", _NON_CANONICAL_LINK_MODES)
def test_non_canonical_mode_cannot_create_escaping_symlink(tmp_path: Path, mode: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg = PatchGuardConfig()
    assert _rules(repo, _mode_link_creation("new file mode 120000"), cfg) == {"symlink-escape"}
    report = run_patch_guard(
        repo, cfg, diff_text=_mode_link_creation(f"new file mode {mode}".rstrip("\n"))
    )
    assert report.verdict == "FAILED"
    assert "malformed-diff" in {f.rule for f in report.findings}


@pytest.mark.parametrize("mode", _NON_CANONICAL_LINK_MODES)
def test_non_canonical_mode_cannot_rewrite_symlink_to_escape(tmp_path: Path, mode: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "inside").write_text("x\n", encoding="utf-8")
    cfg = PatchGuardConfig()
    canonical = _mode_link_rewrite("index 1111111..2222222 120000")
    # The link exists on disk in one case and is absent in the other: the mode
    # token alone must be enough to reject, with no help from the disk check.
    for on_disk in (True, False):
        if on_disk:
            (repo / "link").symlink_to("inside")
            assert _rules(repo, canonical, cfg) == {"symlink-escape"}
        else:
            (repo / "link").unlink()
        report = run_patch_guard(
            repo, cfg, diff_text=_mode_link_rewrite(f"index 1111111..2222222 {mode}")
        )
        assert report.verdict == "FAILED"
        assert "malformed-diff" in {f.rule for f in report.findings}


def test_every_mode_line_kind_is_validated(tmp_path: Path) -> None:
    body = "--- a/x.txt\n+++ b/x.txt\n@@ -1 +1 @@\n-a\n+b\n"
    head = "diff --git a/x.txt b/x.txt\n"
    for good in ("100644", "100755"):
        assert _rules(tmp_path, f"{head}old mode 100644\nnew mode {good}\n{body}") == set()
        assert _rules(tmp_path, f"{head}index 1111111..2222222 {good}\n{body}") == set()
    assert _rules(tmp_path, f"{head}index 1111111..2222222\n{body}") == set()
    for bad_line in (
        "old mode 0100644\nnew mode 100755",
        "old mode 100644\nnew mode 0120000",
        "new mode 100644 ",
        "index 1111111..2222222 0100644",
        "index 1111111..2222222 100644 extra",
        "index 1111111..2222222  100644",
        "index 1111111 2222222 100644",
        "index nothex..2222222 100644",
    ):
        assert "malformed-diff" in _rules(tmp_path, f"{head}{bad_line}\n{body}"), bad_line
    gone = "--- a/x.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n"
    assert _rules(tmp_path, f"{head}deleted file mode 100644\n{gone}") == set()
    assert "malformed-diff" in _rules(tmp_path, f"{head}deleted file mode 0100644\n{gone}")


def test_literal_backslash_links_fail_closed(tmp_path: Path) -> None:
    name = r"one\two"
    (tmp_path / name).symlink_to("specs/traces")
    (tmp_path / "alias").symlink_to(name)
    assert "invalid-path" in _rules(tmp_path, _plain_diff(f"a/{name}/x", f"b/{name}/x"))
    assert "symlink-escape" in _rules(tmp_path, _plain_diff("a/alias/x", "b/alias/x"))


def test_diverged_pr_ignores_base_only_frozen_edit(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    _git(tmp_path, "branch", "feature")
    (tmp_path / "specs/traces/t.itf.json").write_text("{}\n")
    _git(tmp_path, "commit", "-am", "Update trace")
    _git(tmp_path, "checkout", "feature")
    (tmp_path / "src/app.py").write_text("x = 2\n")
    _git(tmp_path, "commit", "-am", "Update app")
    base = _git(tmp_path, "merge-base", "main", "HEAD").strip()
    report = run_patch_guard(tmp_path, _GUARD_CFG, base=base)
    assert report.verdict == "PASSED" and report.files_checked == 1


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("No tests found, exiting with code 0", ["jest-zero-tests"]),
        ("Tests:     12 skipped, 12 total", ["jest-all-skipped"]),
        ("Tests: 1 skipped, 2 total", []),
        ("Tests: 1 skipped, 1 passed, 2 total", []),
        ("  0 passing (1ms)", ["mocha-zero-tests"]),
        ("  10 passing (1ms)", []),
    ],
)
def test_jest_mocha_summaries(output: str, expected: list[str]) -> None:
    assert [f.rule for f in check_test_output_vacuity("test", output)] == expected


@pytest.mark.parametrize(
    "call",
    [
        "it.sequential.only",
        "describe.shuffle.only",
        "test.serial.parallel.only",
        "check.concurrent.sequential.shuffle.only.each",
        "spec.shuffle.only",
    ],
)
def test_vitest_modifier_chains(call: str) -> None:
    from shadow_stack.vacuity import check_test_file_vacuity

    text = f"import {{test as check, it as spec}} from 'vitest';\n{call}('case');"
    assert [(f.rule, f.line) for f in check_test_file_vacuity("a.test.ts", text)] == [
        ("js-test-only", 2)
    ]
