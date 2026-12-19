import shutil
from pathlib import Path

import pytest

from shadow_stack import conform as c
from shadow_stack.config import ConfigError

RULE = {
    "name": "counter",
    "logs": "*.jsonl",
    "spec": "Counter.qnt",
    "projection": "projection.toml",
}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    shutil.copy(Path(__file__).parent / "fixtures/quint_pack/Counter.qnt", tmp_path)
    (tmp_path / "projection.toml").write_text('action="op"\n[state]\nx="value"\n')
    return tmp_path


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_replay(repo: Path):
    log = repo / "x.jsonl"
    good = '{"op":"init","value":0}\n{"op":"tick","value":1}\n'
    log.write_text(good + '{"op":"tick","value":7}\n')
    result = c.check(repo, RULE)
    assert result["step"] == 2 and result["line"] == 3 and "tick" in result["error"]
    log.write_text(good)
    assert c.check(repo, RULE)["ok"]


@pytest.mark.parametrize("text", ["", "bad", "{}"])
def test_invalid(repo: Path, text: str):
    assert not c.check(repo, RULE)["ok"]
    (repo / "x.jsonl").write_text(text)
    assert not c.check(repo, RULE)["ok"]
    (repo / "projection.toml").write_text("unknown=true")
    assert "projection" in c.check(repo, RULE)["error"]
    with pytest.raises(ConfigError):
        c.rules([RULE | {"logs": "../*"}], repo)


def test_custom_itf(repo: Path):
    import hashlib
    import sys

    projection = repo / "projection.toml"
    projection.write_text('action="op"\n[state]\nx={field="value",type="int"}\n')
    (repo / "x.jsonl").write_text('{"op":"init","value":"0"}\n')
    script = """import json,sys
trace=json.load(open(sys.argv[-1]))
assert trace['#meta']['format']=='ITF'
assert trace['vars']==['x','mbt::actionTaken']
assert trace['states']==[{'#meta':{'index':0},'mbt::actionTaken':'init','x':{'#bigint':'0'}}]
"""
    result = c.check(repo, dict(**RULE, command=[sys.executable, "-c", script]))
    assert (
        result["ok"]
        and result["projection_sha256"] == hashlib.sha256(projection.read_bytes()).hexdigest()
    )


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_invariant(repo: Path):
    spec = repo / "Counter.qnt"
    spec.write_text(spec.read_text().replace("val inv =", "val invBound = x < 1\n val inv ="))
    (repo / "x.jsonl").write_text('{"op":"init","value":0}\n{"op":"tick","value":1}\n')
    result = c.check(repo, RULE)
    assert result["error"] == "invariant invBound failed" and result["step"] == 1
