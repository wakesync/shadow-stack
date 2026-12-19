import json
import sys
from pathlib import Path

import pytest

from shadow_stack.cli import main
from shadow_stack.config import load_config
from shadow_stack.receipts import publish, verify_receipt
from shadow_stack.runner import run_gates


def test_receipts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        f'[project]\nname="test"\n[gates.x]\ncommands=[["{sys.executable}","-c","pass"]]\ninputs=["*.txt"]\n'
    )
    cfg = load_config(tmp_path)
    assert verify_receipt({"schema_version": 1}) == (False, ["unbound"])
    path = run_gates(cfg, ["x"]).receipt_path
    assert not verify_receipt(path, require_clean=False)[0]
    assert not verify_receipt(path, False, require_clean=False)[0]
    with pytest.raises(FileExistsError):
        publish(path, {}, immutable=True)
    data = json.loads(path.read_text())
    data["project"] = "changed"
    assert "receipt digest mismatch" in verify_receipt(data, False, require_clean=False)[1]
    for year in ("2099", "2001"):
        assert main(
            [
                "--root",
                str(tmp_path),
                "waive",
                "x",
                "--reason",
                "maintenance",
                "--expires",
                year + "-01-01T00:00:00Z",
            ]
        ) == (0 if year == "2099" else 1)
        if year == "2001":
            waiver = tmp_path / ".runs/waivers/x.json"
            waiver.write_text(waiver.read_text().replace("2099", "2001"))
        run = run_gates(cfg)
        assert "maintenance" in capsys.readouterr().out
        assert not run.gates[0]["cache_hit"]
        assert json.loads(run.receipt_path.read_text())["waivers"][0]["gate"] == "x"
        if year == "2001":
            assert not run.ok
            assert "expired waiver" in verify_receipt(run.receipt_path)[1]
        else:
            assert run.gates[0]["status"] == "WAIVED"


def test_waiver_dependency(tmp_path: Path):
    from shadow_stack.receipts import verify_integrity, waiver_path

    (tmp_path / "shadow-stack.toml").write_text("""[gates."unit:test/a"]
commands=[["false"]]
[gates.b]
depends_on=["unit:test/a"]
commands=[["true"]]
""")
    cfg = load_config(tmp_path)
    path = waiver_path(tmp_path, "unit:test/a")
    path.parent.mkdir(parents=True)
    for value in ("[", "[]", "{}"):
        path.write_text(value)
        run = run_gates(cfg)
        assert run.gates[0]["error"] == "invalid waiver" and not run.gates[1]["commands"]
        assert verify_integrity(run.receipt_path)[0]
    for year in ("2001", "2099"):
        publish(path, dict(gate="unit:test/a", reason="test", expires=year + "-01-01T00:00:00Z"))
        run = run_gates(cfg)
        assert not run.ok and verify_integrity(run.receipt_path)[0]
        if year == "2001":
            assert run.gates[0]["error"] == "expired waiver" and not run.gates[1]["commands"]
        else:
            assert run.gates[0]["status"] == "WAIVED" and run.gates[1]["ok"]


def test_binding(tmp_path: Path):
    import subprocess

    from shadow_stack.config import DoomLoopConfig
    from shadow_stack.doom_loop import DoomLoopGuard
    from shadow_stack.receipts import verify_pass

    (tmp_path / "shadow-stack.toml").write_text('[gates.x]\ncommands=[["true"]]\n')
    cfg = load_config(tmp_path)
    assert not verify_pass(run_gates(cfg).receipt_path)[0]
    (tmp_path / ".gitignore").write_text(".runs/\n.flows/\n.build/\n")
    for args in (
        ["init"],
        ["add", "."],
        ["-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "-m", "init"],
    ):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)
    assert verify_pass(run_gates(cfg).receipt_path)[0]
    guard = DoomLoopGuard(tmp_path / ".runs/loop", DoomLoopConfig())
    for dirty in (False, True):
        if dirty:
            (tmp_path / "untracked").touch()
        path = run_gates(cfg, None if dirty else ["x"]).receipt_path
        assert main(["--root", str(tmp_path), "gate", "x", "--verify-receipt", str(path)]) == int(
            dirty
        )
        assert (
            guard.record_attempt(task_id="test", receipt_path=path, diff_text="").decision
            != "COMPLETE"
        )


def test_sealed_consistency(tmp_path: Path):
    from shadow_stack.cache import digest
    from shadow_stack.receipts import verify_integrity, verify_pass, write_receipt

    config = tmp_path / "shadow-stack.toml"
    config.write_text('[gates.x]\ncommands=[["true"]]\n')
    path = run_gates(load_config(tmp_path)).receipt_path
    data = json.loads(path.read_text())
    data["subject"].update(head_sha="a" * 40, tree_sha="b" * 64, dirty=False)
    write_receipt(tmp_path / "sealed.json", data)
    assert verify_pass(data)[0]
    for hit in (True, False):
        cached = json.loads(json.dumps(data))
        cached["gates"][0].update(status="CACHED", cache_hit=hit)
        del cached["receipt_digest"]
        cached["receipt_digest"] = digest(cached)
        assert verify_integrity(cached)[0] is hit
        assert verify_pass(cached)[0] is hit
    for case in ("gate", "ok", "error", "sha"):
        bad = json.loads(json.dumps(data))
        if case == "gate":
            bad["gates"][0].update(verdict="FAILED", ok=False, status="FAILED", exit=1)
        elif case == "ok":
            bad["verdict"] = "FAILED"
        elif case == "error":
            bad["error"] = "contradiction"
        else:
            bad["subject"]["head_sha"] = "zz"
        del bad["receipt_digest"]
        bad["receipt_digest"] = digest(bad)
        assert not verify_integrity(bad)[0] and not verify_pass(bad)[0]
    config.write_text('[project]\nname="empty"\n')
    empty = run_gates(load_config(tmp_path)).receipt_path
    assert verify_integrity(empty)[0] and not verify_pass(empty)[0]
