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
            assert b"all 2 mutants killed" in result.stderr
