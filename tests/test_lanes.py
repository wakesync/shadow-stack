import json
import subprocess
import sys
from pathlib import Path

import pytest

from shadow_stack.lanes import lease
from shadow_stack.wave import git
from test_wave import repo


def test_takeover(tmp_path: Path) -> None:
    repo(tmp_path)
    h = git(tmp_path, "rev-parse", "HEAD").strip()
    lease(tmp_path, "acquire", "a", h)
    lock = tmp_path / ".runs/lane.lock"
    data = json.loads(lock.read_text())
    data["heartbeat"] = 0
    lock.write_text(json.dumps(data))
    for steal in (False, True):
        with pytest.raises(ValueError):
            lease(tmp_path, "acquire", "b", h, steal)
    p = subprocess.Popen(["true"])
    p.wait()
    data["pid"] = p.pid
    lock.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        lease(tmp_path, "acquire", "b", "0" * 40, True)
    assert lease(tmp_path, "acquire", "b", h, True)["generation"] == 2


def test_replay() -> None:
    import os

    for value in ("0", "1"):
        result = subprocess.run(
            [
                sys.executable,
                "tests/replay_lane_lease_adapter.py",
                "specs/traces/lane_lease.itf.json",
            ],
            env={**os.environ, "REPLAY_MUTANT": value},
            capture_output=True,
        )
        assert result.returncode == int(value)
        if value == "1":
            assert b"all 3 mutants killed" in result.stderr


def test_cli(tmp_path: Path) -> None:
    import os

    repo(tmp_path)

    def cli(*args: str, fail: bool = False) -> str:
        result = subprocess.run(
            [
                "sh",
                "-c",
                '"$@"',
                "sh",
                sys.executable,
                "-m",
                "shadow_stack.cli",
                "--root",
                str(tmp_path),
                "lane",
                *args,
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == int(fail), result.stderr
        return result.stderr if fail else result.stdout

    owner = str(os.getpid())
    with subprocess.Popen(["sleep", "60"]) as child:
        pid = str(child.pid)
        cli("acquire", "a", "--pid", pid, "--expected-head", "HEAD")
        assert json.loads(cli("status", "--json"))["alive"]
        git(tmp_path, "commit", "--allow-empty", "-m", "advance")
        cli("heartbeat", "a", "--pid", pid, "--head", "HEAD")
        old = git(tmp_path, "rev-parse", "HEAD").strip()
        takeover = ("acquire", "b", "--pid", owner, "--expected-head", "HEAD", "--steal")
        cli(*takeover, fail=True)
        cli("release", "a", "--pid", pid)
        cli("acquire", "a", "--pid", pid, "--expected-head", "HEAD")
        git(tmp_path, "commit", "--allow-empty", "-m", "advance again")
        child.terminate()
    assert "head mismatch" in cli(*takeover, fail=True)
    cli(*takeover, "--accept-head", "HEAD", fail=True)
    assert json.loads(cli(*takeover, "--accept-head", old))["generation"] == 3
    cli("release", "b", "--pid", owner)
    cli("acquire", "a", "--pid", pid, "--expected-head", "HEAD", fail=True)


def test_schema(tmp_path: Path) -> None:
    repo(tmp_path)
    record = lease(tmp_path, "acquire", "a", "HEAD")
    for key, value in [
        ("pid", True),
        ("generation", False),
        ("host", ""),
        ("holder", ""),
        ("state", "bad"),
        ("expected_head", None),
    ]:
        (tmp_path / ".runs/lane.lock").write_text(json.dumps({**record, key: value}))
        with pytest.raises(ValueError):
            lease(tmp_path, "status")
