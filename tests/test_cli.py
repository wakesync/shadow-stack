"""CLI surface: every command, its exit codes, and its error paths."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from shadow_stack import __version__
from shadow_stack.cli import build_parser
from shadow_stack.cli import main as cli_main

Capture = pytest.CaptureFixture[str]


def _repo(tmp_path: Path, extra: str = "") -> Path:
    """Minimal adopted repository with one passing and one failing gate."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.txt").write_text("v1\n", encoding="utf-8")
    (tmp_path / "shadow-stack.toml").write_text(
        f"""
[project]
name = "cli-demo"
watched_paths = ["src", "shadow-stack.toml"]

[gates.good]
commands = [["{sys.executable}", "-c", "print('fine')"]]
inputs = ["src/**/*"]

[gates.bad]
commands = [["{sys.executable}", "-c", "import sys; print('out-text'); print('err-text', file=sys.stderr); sys.exit(3)"]]
inputs = ["src/**/*"]
required = false
{extra}
""",
        encoding="utf-8",
    )
    return tmp_path


def _run(root: Path, *argv: str) -> int:
    return cli_main(["--root", str(root), *argv])


def test_version_help_and_missing_command(capsys: Capture) -> None:
    with pytest.raises(SystemExit) as version_exit:
        cli_main(["--version"])
    assert version_exit.value.code == 0
    assert capsys.readouterr().out.strip() == f"shadow-stack {__version__}"

    with pytest.raises(SystemExit) as no_command:
        cli_main([])
    assert no_command.value.code == 2
    with pytest.raises(SystemExit) as unknown:
        cli_main(["frobnicate"])
    assert unknown.value.code == 2
    with pytest.raises(SystemExit) as loop_without_sub:
        cli_main(["loop"])
    assert loop_without_sub.value.code == 2
    capsys.readouterr()

    # Every documented command is registered.
    help_text = build_parser().format_help()
    for command in (
        "init",
        "doctor",
        "gate",
        "hygiene",
        "vacuity",
        "drift",
        "replay",
        "loop",
        "patch-guard",
    ):
        assert command in help_text


@pytest.mark.parametrize(
    "argv",
    [
        ["gate", "all"],
        ["hygiene"],
        ["vacuity"],
        ["drift"],
        ["drift", "--print-digests"],
        ["replay"],
        ["loop", "status"],
        ["loop", "reset"],
        ["loop", "next-reviewer"],
        ["loop", "record"],
    ],
)
def test_commands_fail_cleanly_without_config(
    tmp_path: Path, capsys: Capture, argv: list[str]
) -> None:
    assert _run(tmp_path, *argv) == 1
    captured = capsys.readouterr()
    assert "config error: Config file not found" in captured.err
    assert "Traceback" not in captured.err


def test_invalid_config_is_reported_not_raised(tmp_path: Path, capsys: Capture) -> None:
    (tmp_path / "shadow-stack.toml").write_text("[gates.all]\ncommands = [['x']]\n", "utf-8")
    assert _run(tmp_path, "gate") == 1
    assert "config error: Gate name 'all' is reserved" in capsys.readouterr().err

    assert _run(tmp_path, "doctor") == 1
    out = capsys.readouterr().out
    assert "shadow-stack doctor: FAIL" in out
    assert "config: FAIL (Gate name 'all' is reserved)" in out

    assert _run(tmp_path, "doctor", "--json") == 1
    report: Any = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and report["config_ok"] is False
    assert report["gate_count"] == 0


def test_explicit_config_flag(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    alt = root / "alt.toml"
    alt.write_text(
        f'[gates.only]\ncommands = [["{sys.executable}", "-c", "pass"]]\n', encoding="utf-8"
    )
    assert cli_main(["--root", str(root), "--config", str(alt), "gate"]) == 0
    out = capsys.readouterr().out
    assert "[gate:only] PASSED" in out and "[gate:good]" not in out
    assert cli_main(["--root", str(root), "--config", str(root / "nope.toml"), "gate"]) == 1
    assert "config error: Config file not found" in capsys.readouterr().err


def test_init_writes_once_and_respects_force(tmp_path: Path, capsys: Capture) -> None:
    target = tmp_path / "fresh"
    (target).mkdir()
    (target / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
    assert cli_main(["init", "--dir", str(target)]) == 0
    first = capsys.readouterr().out
    assert "language=rust" in first and "+ shadow-stack.toml" in first
    assert "+ playbooks/PRINCIPLES.md" in first
    assert '["cargo", "test"]' in (target / "shadow-stack.toml").read_text(encoding="utf-8")

    # Re-running never clobbers local edits.
    (target / "shadow-stack.toml").write_text("# edited\n", encoding="utf-8")
    assert cli_main(["init", "--dir", str(target), "--lang", "go"]) == 0
    assert "files_written=1\n  + AGENTS.shadow-stack.md" in capsys.readouterr().out
    assert cli_main(["init", "--dir", str(target), "--lang", "go"]) == 0
    assert "files_written=0" in capsys.readouterr().out
    assert (target / "shadow-stack.toml").read_text(encoding="utf-8") == "# edited\n"

    assert cli_main(["init", "--dir", str(target), "--lang", "go", "--force"]) == 0
    assert "language=go" in capsys.readouterr().out
    assert '["go", "test", "./..."]' in (target / "shadow-stack.toml").read_text(encoding="utf-8")

    with pytest.raises(SystemExit) as bad_lang:
        cli_main(["init", "--dir", str(target), "--lang", "cobol"])
    assert bad_lang.value.code == 2
    capsys.readouterr()


def test_doctor_text_and_json_report_dirty_tree(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    assert _run(root, "doctor") == 0
    clean = capsys.readouterr().out
    assert "shadow-stack doctor: OK" in clean
    assert "watched_tree: CLEAN" in clean
    assert "tools present:" in clean and "tools absent:" in clean

    (root / "src" / "__pycache__").mkdir()
    (root / "src" / "__pycache__" / "x.pyc").write_bytes(b"\0")
    assert _run(root, "doctor") == 1
    dirty = capsys.readouterr().out
    assert "shadow-stack doctor: FAIL" in dirty
    assert "watched_tree: DIRTY" in dirty
    assert "src/__pycache__" in dirty

    assert _run(root, "doctor", "--json") == 1
    report: Any = json.loads(capsys.readouterr().out)
    assert report["config_ok"] is True and report["tree_clean"] is False
    assert report["artifact_violations"] == ["src/__pycache__"]
    assert report["gate_count"] == 2
    assert isinstance(report["tools"], dict)


def test_doctor_fails_when_no_gates_are_configured(tmp_path: Path, capsys: Capture) -> None:
    (tmp_path / "shadow-stack.toml").write_text('[project]\nname = "x"\n', encoding="utf-8")
    assert _run(tmp_path, "doctor") == 1
    assert "Loaded 0 gate(s)" in capsys.readouterr().out


def test_gate_pass_cache_fail_and_unknown_target(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    assert _run(root, "gate") == 0
    first = capsys.readouterr().out
    assert "[gate:good] PASSED" in first
    assert "[gate:bad]" not in first  # required = false keeps it out of `all`
    assert "verdict: PASSED | receipt: .runs/gates/receipt-" in first

    assert _run(root, "gate", "all") == 0
    assert "[gate:good] CACHED" in capsys.readouterr().out
    assert _run(root, "gate", "all", "--no-cache") == 0
    assert "[gate:good] PASSED" in capsys.readouterr().out

    assert _run(root, "gate", "bad") == 1
    failed = capsys.readouterr().out
    assert "[gate:bad] FAILED" in failed
    assert "cmd failed (3):" in failed
    assert "out-text" in failed and "err-text" in failed
    assert "verdict: FAILED" in failed

    assert _run(root, "gate", "missing-target") == 1
    assert "config error: Unknown gate target: 'missing-target'" in capsys.readouterr().err
    assert _run(root, "gate", "good", "good") == 1
    assert "Duplicate gate target requested" in capsys.readouterr().err


def test_gate_with_no_targets_fails_closed(tmp_path: Path, capsys: Capture) -> None:
    (tmp_path / "shadow-stack.toml").write_text('[project]\nname = "x"\n', encoding="utf-8")
    assert _run(tmp_path, "gate", "all") == 1
    out = capsys.readouterr().out
    assert "verdict: INFRA_FAIL" in out
    receipts = sorted((tmp_path / ".runs" / "gates").glob("receipt-*-empty.json"))
    assert len(receipts) == 1
    payload: Any = json.loads(receipts[0].read_text(encoding="utf-8"))
    assert payload["ok"] is False and payload["gates"] == []
    assert "fail-closed" in payload["error"]


def test_gate_reports_blocked_dependents_and_infra_errors(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(
        tmp_path,
        """
[gates.after_bad]
commands = [["true"]]
depends_on = ["bad"]
required = false

[gates.ghost]
commands = [["definitely-not-a-real-binary-xyz"]]
required = false
""",
    )
    assert _run(root, "gate", "after_bad") == 1
    out = capsys.readouterr().out
    assert "[gate:bad] FAILED" in out
    assert "[gate:after_bad] INFRA_FAIL" in out
    assert "error: Blocked by upstream dependency failure: ['bad']" in out
    # INFRA_FAIL outranks FAILED in the run verdict.
    assert "verdict: INFRA_FAIL" in out

    assert _run(root, "gate", "ghost") == 1
    ghost = capsys.readouterr().out
    assert "[gate:ghost] INFRA_FAIL" in ghost
    assert "Failed to execute command 'definitely-not-a-real-binary-xyz'" in ghost
    assert "cmd failed (127)" in ghost


def test_verify_receipt_command_paths(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    assert _run(root, "gate", "all") == 0
    capsys.readouterr()
    latest = root / ".runs" / "gates" / "latest.json"

    assert _run(root, "gate", "--verify-receipt", str(latest)) == 1
    capsys.readouterr()

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)

    (root / ".gitignore").write_text(".runs/\n.flows/\n", encoding="utf-8")
    git("init")
    git("config", "user.name", "test")
    git("config", "user.email", "test@example.com")
    git("add", "-A")
    git("commit", "-m", "init")
    assert _run(root, "gate", "all") == 0
    capsys.readouterr()
    assert _run(root, "gate", "--verify-receipt", str(latest)) == 0
    assert "receipt verification PASSED" in capsys.readouterr().out
    assert _run(root, "gate", "good", "--verify-receipt", str(latest)) == 0
    capsys.readouterr()
    # Verification works without any config in --root.
    assert cli_main(["--root", str(tmp_path / "src"), "gate", "--verify-receipt", str(latest)]) == 0
    capsys.readouterr()

    assert _run(root, "gate", "bad", "--verify-receipt", str(latest)) == 1
    missing_target = capsys.readouterr().out
    assert "receipt verification FAILED" in missing_target
    assert "Receipt missing required targets: ['bad']" in missing_target

    assert _run(root, "gate", "--verify-receipt", str(root / "nope.json")) == 1
    assert "file not found" in capsys.readouterr().out

    not_object = root / "list.json"
    not_object.write_text("[1, 2]", encoding="utf-8")
    assert _run(root, "gate", "--verify-receipt", str(not_object)) == 1
    assert "root is not a JSON object" in capsys.readouterr().out

    broken = root / "broken.json"
    broken.write_text("{ not json", encoding="utf-8")
    assert _run(root, "gate", "--verify-receipt", str(broken)) == 1
    assert "receipt verification FAILED: unreadable receipt" in capsys.readouterr().out
    broken.write_bytes(b"\xff\xfe\x00bad")
    assert _run(root, "gate", "--verify-receipt", str(broken)) == 1
    assert "unreadable receipt" in capsys.readouterr().out

    # A forged pass is rejected with each reason listed.
    forged: Any = json.loads(latest.read_text(encoding="utf-8"))
    forged["gates"][0]["verdict"] = "FAILED"
    tampered = root / "tampered.json"
    tampered.write_text(json.dumps(forged), encoding="utf-8")
    assert _run(root, "gate", "--verify-receipt", str(tampered)) == 1
    forged_out = capsys.readouterr().out
    assert "  - receipt digest mismatch" in forged_out
    assert "  - nonpassing gate: good" in forged_out


def test_hygiene_and_vacuity_commands(tmp_path: Path, capsys: Capture) -> None:
    # Bare command names: an absolute interpreter path in the config would
    # itself be a (correct) home-path finding on most machines.
    root = tmp_path
    (root / "src").mkdir()
    (root / "shadow-stack.toml").write_text('[gates.t]\ncommands = [["true"]]\n', "utf-8")
    assert _run(root, "hygiene") == 0
    assert "hygiene: PASSED (0 violations)" in capsys.readouterr().out
    assert _run(root, "vacuity") == 0
    assert "vacuity: PASSED (0 violations)" in capsys.readouterr().out

    secret = "gh" + "p_" + "A" * 24
    (root / "src" / "leak.txt").write_text(f"one\ntoken {secret}\n", encoding="utf-8")
    assert _run(root, "hygiene") == 1
    out = capsys.readouterr().out
    assert "hygiene: FAILED (1 violation(s))" in out
    assert "src/leak.txt:2 [secret]" in out
    assert secret not in out

    (root / "specs").mkdir()
    (root / "specs" / "m.qnt").write_text("module m {\n  val inv = true\n}\n", encoding="utf-8")
    assert _run(root, "vacuity") == 1
    vac = capsys.readouterr().out
    assert "vacuity: FAILED" in vac
    assert "specs/m.qnt:2 [quint-trivial-invariant]" in vac


def test_invalid_denylist_regex_is_a_config_error(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path, '\n[hygiene]\ndenylist = ["(unclosed"]\n')
    (root / "src" / "note.txt").write_text("plain text\n", encoding="utf-8")
    assert _run(root, "hygiene") == 1
    err = capsys.readouterr().err
    assert "config error: hygiene.denylist entry '(unclosed' is not a valid regular" in err


def test_drift_command_and_print_digests(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    assert _run(root, "drift") == 0
    assert "spec-drift: PASSED (0 drifted specs)" in capsys.readouterr().out

    specs = root / "specs"
    specs.mkdir()
    (specs / "a.qnt").write_text(
        "// covered_files: src/app.txt\n// last_checked_digest: " + "0" * 64 + "\n", "utf-8"
    )
    (specs / "b.qnt").write_text("module b {}\n", encoding="utf-8")
    (specs / "c.qnt").write_text("// covered_files: src/none-*.txt\n", encoding="utf-8")

    assert _run(root, "drift") == 1
    out = capsys.readouterr().out
    assert "spec-drift: FAILED (3 finding(s))" in out
    assert "specs/a.qnt [spec-digest-drift]" in out
    assert "specs/b.qnt [missing-drift-header]" in out
    assert "specs/c.qnt [empty-covered-files]" in out

    assert _run(root, "drift", "--print-digests") == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[1] == "specs/b.qnt: missing covered_files"
    assert lines[2] == "specs/c.qnt: covered_files matched 0 files"
    digest = lines[0].removeprefix("specs/a.qnt: ")
    assert len(digest) == 64

    # Pasting the printed digest into the header clears that spec's drift.
    (specs / "a.qnt").write_text(
        f"// covered_files: src/app.txt\n// last_checked_digest: {digest}\n", encoding="utf-8"
    )
    (specs / "b.qnt").unlink()
    (specs / "c.qnt").unlink()
    assert _run(root, "drift") == 0
    capsys.readouterr()


def test_replay_command(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    assert _run(root, "replay") == 0
    assert "no adapters or log checkers configured" in capsys.readouterr().out

    (root / "adapter.py").write_text(
        "import os, sys\nsys.exit(1 if os.environ.get('REPLAY_MUTANT') == '1' else 0)\n",
        encoding="utf-8",
    )
    (root / "vacuous.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    (root / "traces").mkdir()
    (root / "traces" / "t.itf.json").write_text('{"states": [{}]}', encoding="utf-8")
    with (root / "shadow-stack.toml").open("a", encoding="utf-8") as handle:
        handle.write(
            f"""
[[replay.adapters]]
name = "honest"
trace_glob = "traces/*.itf.json"
command = ["{sys.executable}", "-B", "adapter.py"]

[[replay.adapters]]
name = "vacuous"
trace_glob = "traces/*.itf.json"
command = ["{sys.executable}", "-B", "vacuous.py"]
"""
        )
    assert _run(root, "replay") == 1
    out = capsys.readouterr().out
    assert "[replay:itf-replay:honest] PASSED - Baseline passed and mutant killed" in out
    assert "[replay:itf-replay:vacuous] FAILED - Mutant survived" in out

    # --skip-mutant only checks the baseline, so the vacuous adapter is not caught.
    assert _run(root, "replay", "--skip-mutant") == 0
    assert "[replay:itf-replay:vacuous] PASSED - Baseline replay passed" in capsys.readouterr().out


def _receipt(path: Path, *, passed: bool) -> Path:
    gate: dict[str, Any] = {
        "gate": "test",
        "verdict": "PASSED" if passed else "FAILED",
        "ok": passed,
        "tree_clean": True,
        "commands": [],
    }
    if not passed:
        gate["error"] = "assertion failed"
    path.write_text(
        json.dumps(
            {
                "verdict": gate["verdict"],
                "ok": passed,
                "expected_targets": ["test"],
                "gates": [gate],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_loop_record_status_reviewer_and_reset(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    failing = _receipt(root / "fail.json", passed=False)
    passing = _receipt(root / "pass.json", passed=True)
    diff_a = root / "a.diff"
    diff_a.write_text("+value = 1\n", encoding="utf-8")
    diff_b = root / "b.diff"
    diff_b.write_text("+value = 2\n", encoding="utf-8")

    def record(*extra: str) -> tuple[int, Any]:
        rc = _run(root, "loop", "record", "--task", "t", *extra)
        return rc, json.loads(capsys.readouterr().out)

    rc, first = record(
        "--receipt",
        str(failing),
        "--diff-file",
        str(diff_a),
        "--author-family",
        "anthropic",
        "--reviewer-family",
        "openai",
    )
    assert rc == 0
    assert first["decision"] == "CONTINUE" and first["should_escalate"] is False
    assert first["attempt_number"] == 1
    assert first["recommended_reviewer_family"] == "google"
    assert len(first["failure_signatures"]) == 1 and len(first["diff_hash"]) == 64

    # Escalations exit 2 so shell loops can branch on them.
    rc, second = record("--receipt", str(failing), "--diff-file", str(diff_a))
    assert rc == 2
    assert second["decision"] == "ESCALATE_IDENTICAL_DIFF" and second["should_escalate"] is True

    rc, third = record("--receipt", str(failing), "--diff-file", str(diff_b))
    assert rc == 2 and third["decision"] == "ESCALATE_RETRY_BUDGET"

    assert _run(root, "loop", "status", "--task", "t") == 0
    state: Any = json.loads(capsys.readouterr().out)
    assert len(state["attempts"]) == 3
    assert state["recent_reviewers"] == ["openai"]

    assert _run(root, "loop", "next-reviewer", "--task", "t", "--author-family", "google") == 0
    assert capsys.readouterr().out.strip() == "anthropic"

    rc, done = record("--receipt", str(passing), "--diff-file", str(diff_b))
    assert rc == 2 and done["decision"] == "ESCALATE_MISSING_RECEIPT"
    assert "unbound" in done["reason"]

    assert _run(root, "loop", "reset", "--task", "t") == 0
    assert "doom-loop state reset for task 't'" in capsys.readouterr().out
    assert _run(root, "loop", "status", "--task", "t") == 0
    assert json.loads(capsys.readouterr().out)["attempts"] == []
    # Resetting a task with no state is not an error.
    assert _run(root, "loop", "reset", "--task", "never-seen") == 0
    capsys.readouterr()


def test_loop_record_fails_closed_on_missing_inputs(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    diff = root / "a.diff"
    diff.write_text("+x\n", encoding="utf-8")

    # No --receipt and no .runs/gates/latest.json yet.
    assert _run(root, "loop", "record", "--diff-file", str(diff)) == 2
    missing: Any = json.loads(capsys.readouterr().out)
    assert missing["decision"] == "ESCALATE_MISSING_RECEIPT"

    assert _run(root, "loop", "record", "--receipt", str(root / "nope.json")) == 2
    assert json.loads(capsys.readouterr().out)["decision"] == "ESCALATE_MISSING_RECEIPT"

    failing = _receipt(root / "fail.json", passed=False)
    rc = _run(root, "loop", "record", "--receipt", str(failing), "--diff-file", str(root / "nope"))
    assert rc == 1
    captured = capsys.readouterr()
    assert "loop record: cannot read diff file" in captured.err
    assert captured.out == ""

    # Reviewer rotation with no reviewer families configured prints an empty line.
    empty_root = tmp_path / "nofam"
    empty_root.mkdir()
    (empty_root / "shadow-stack.toml").write_text(
        "[doom_loop]\nreviewer_families = []\n", encoding="utf-8"
    )
    assert _run(empty_root, "loop", "next-reviewer") == 0
    assert capsys.readouterr().out == "\n"


def test_loop_record_defaults_to_latest_receipt_and_git_diff(
    tmp_path: Path, capsys: Capture
) -> None:
    root = _repo(tmp_path)

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "test-author")
    git("config", "user.name", "T")
    (root / ".gitignore").write_text(".runs/\n.flows/\n.build/\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "init")

    assert _run(root, "gate", "bad") == 1
    capsys.readouterr()

    # Clean tree: no diff, so only the failure signature is tracked.
    assert _run(root, "loop", "record") == 0
    clean: Any = json.loads(capsys.readouterr().out)
    assert clean["decision"] == "CONTINUE" and clean["diff_hash"] == "EMPTY_DIFF"
    assert clean["failure_signatures"][0].startswith("bad:")

    # Dirty tree: the working diff is picked up from git automatically.
    (root / "src" / "app.txt").write_text("v2\n", encoding="utf-8")
    assert _run(root, "loop", "record") == 0
    dirty: Any = json.loads(capsys.readouterr().out)
    assert len(dirty["diff_hash"]) == 64

    assert _run(root, "loop", "record") == 2
    assert json.loads(capsys.readouterr().out)["decision"] == "ESCALATE_IDENTICAL_DIFF"


def test_loop_record_outside_git_uses_empty_diff(tmp_path: Path, capsys: Capture) -> None:
    root = _repo(tmp_path)
    failing = _receipt(root / "fail.json", passed=False)
    # tmp_path is not inside a git work tree, so `git diff` fails and the
    # attempt is recorded with an empty diff instead of crashing.
    rc = _run(root, "loop", "record", "--receipt", str(failing))
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["diff_hash"] == "EMPTY_DIFF"


def test_module_entrypoint_runs_as_script(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "shadow_stack.cli", "--version"],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"shadow-stack {__version__}"


@pytest.mark.parametrize("passed", [True, False])
def test_anonymous_gate(tmp_path: Path, capsys: Capture, passed: bool):
    root = _repo(tmp_path)
    path = _receipt(root / "anonymous.json", passed=passed)
    path.write_text(path.read_text().replace('"test"', '"good"'))
    assert _run(root, "gate", "good", "--verify-receipt", str(path)) == 1
    captured = capsys.readouterr()
    assert "unbound" in captured.out + captured.err
