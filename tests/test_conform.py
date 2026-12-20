import shutil
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from functools import partial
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
    return prepare(tmp_path)


def prepare(tmp_path: Path) -> Path:
    shutil.copy(Path(__file__).parent / "fixtures/quint_pack/Counter.qnt", tmp_path)
    (tmp_path / "projection.toml").write_text('action="op"\n[state]\nx="value"\n')
    return tmp_path


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_replay(repo: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("NODE_OPTIONS", "--invalid-node-option")
    monkeypatch.setenv("JAVA_TOOL_OPTIONS", "-invalid")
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


def check_invariant(repo: Path):
    spec = repo / "Counter.qnt"
    spec.write_text(spec.read_text().replace("val inv =", "val invBound = x < 1\n val inv ="))
    (repo / "x.jsonl").write_text('{"op":"init","value":0}\n{"op":"tick","value":1}\n')
    result = c.check(repo, RULE)
    assert result["error"] == "invariant invBound failed" and result["step"] == 1


def check_strings(repo: Path):
    import json

    (repo / "Counter.qnt").write_text(
        'module Counter { var x: str action init = x\' = "café" val boundInv = x != "" } // end module }'
    )
    for text in [
        "café",
        '*/ // x" or true) run ssReplay1Test = init /*',
        ') run ssReplay1Test = init //" or s != ',
        "a\\b",
        "a\nb",
        "\x7f",
        "\x00",
    ]:
        (repo / "a.jsonl").write_text(json.dumps(dict(op="init", value=text)))
        result = c.check(repo, RULE)
        if text == "café":
            assert result["ok"], result
        else:
            assert "unsafe Quint string" in result["error"]


def check_dispatch(repo: Path):
    (repo / "Counter.qnt").write_text("""module Counter {
    var x: int
    action init = x' = 0
    action inc = val invLocal = x + 1
        x' = invLocal
    action dec = nondet k = oneOf(Set(1))
        x' = x - k
    action step = any { inc, dec }
    val involvedUsers = false
    val boundInv = x >= 0
    } // end module }""")
    log = repo / "a.jsonl"
    text = '{"op":"init","value":0}\n{"op":"inc","value":1}\n{"op":"dec","value":0}'
    log.write_text(text)
    result = c.check(repo, RULE)
    assert result["ok"], result
    for bad in ("step", "inc"):
        log.write_text(text.replace("dec", bad))
        assert not c.check(repo, RULE)["ok"]


def test_validation(repo: Path):
    import sys

    for v in ("01", "-01", " 1 ", "1_000", "\u0661"):
        with pytest.raises(ValueError):
            c.scalar({"x": v}, {"field": "x", "type": "int"})
    with pytest.raises(ConfigError):
        c.rules([1])  # pyright: ignore[reportArgumentType]
    (repo / "a.jsonl").write_text('{"op":"init","value":0}')
    (repo / "b.jsonl").touch()
    result = c.check(repo, dict(**RULE, command=[sys.executable, "-c", "pass"]))
    assert result["error"] == "empty log" and "step" not in result and "line" not in result


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_cli(repo: Path, capsys: pytest.CaptureFixture[str]):
    from shadow_stack.cli import main

    (repo / "shadow-stack.toml").write_text("""schema_version=2
[quint]
max_samples=30
max_steps=2
seeds=[1]
[[conform]]
name="counter"
logs="*.jsonl"
spec="Counter.qnt"
projection="projection.toml"
""")
    (repo / "x.jsonl").write_text('{"op":"init","value":0}')
    spec = repo / "Counter.qnt"
    spec.write_text(
        spec.read_text().replace("action unused = x' = 9", "").replace("x >= 0 or true", "x <= 10")
    )
    for cmd, flag, value in [
        ("quint-pack", "--spec", "Counter.qnt"),
        ("conform", "--name", "counter"),
    ]:
        args = ["--root", str(repo), cmd, "check", flag]
        assert main([*args, value]) == 0, capsys.readouterr()
        assert "sha256" in capsys.readouterr().out
        assert main([*args, ""]) != 0


def test_pin(repo: Path):
    import hashlib
    import json
    import sys

    lock = repo / "verify/contracts.lock"
    lock.parent.mkdir()
    lock.write_text("{}")
    (repo / "x.jsonl").write_text('{"op":"init","value":0}')
    rule = dict(**RULE, command=[sys.executable, "-c", "pass"])
    assert not c.check(repo, rule)["ok"]
    projection = repo / "projection.toml"
    pins = {
        "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
        "projections": {"projection.toml": hashlib.sha256(projection.read_bytes()).hexdigest()},
    }
    (lock.parent / "contracts.lock.projections.json").write_text(json.dumps(pins))
    assert c.check(repo, rule)["ok"]
    projection.write_text(projection.read_text() + "\n")
    assert "lock mismatch" in c.check(repo, rule)["error"]


BINDINGS = [
    "val helper = val y = 1\n not(x == y)",
    "val helper = val y = 1\n (x > y)",
    "val helper = val y = 1;\n -y < x",
    "action tick = nondet k = oneOf(Set(1))\n (all { x < 2, x' = x + k })",
]


def check_local_boundary(repo: Path, binding: str):
    from shadow_stack.packs import quint as q

    path = repo / "Counter.qnt"
    src = path.read_text()
    if binding.startswith("action"):
        src = src.replace(
            "action tick = all { x < 2, x' = x + 1 }", binding + "\n val invViolated = false"
        )
        name = "invViolated"
    else:
        src = src.replace("val inv =", binding + "\n val invStrict = x < 1\n val inv =")
        name = "invStrict"
    path.write_text(src)
    assert name in q.declarations(src, path)["val"]
    with pytest.raises(ValueError, match="quint run failed"):
        q.audit(path, q.defaults() | dict(seeds=[1], max_steps=2, max_samples=3))
    (repo / "x.jsonl").write_text('{"op":"init","value":0}\n{"op":"tick","value":1}\n')
    assert c.check(repo, RULE)["error"] == f"invariant {name} failed"


@pytest.mark.parametrize(
    "pins",
    [
        "[]",
        "{}",
        '{"lock_sha256":"a","projections":{},"bad":1}',
        '{"lock_sha256":"z","projections":{}}',
        '{"lock_sha256":"a","projections":[]}',
    ],
)
def test_pin_schema(repo: Path, pins: str):
    (repo / "lock").write_text("{}")
    (repo / "lock.projections.json").write_text(pins)
    assert (
        c.check(repo, dict(**RULE, command=["unused"]), "lock")["error"]
        == "invalid projection lock schema"
    )


def check_def_invariants(repo: Path):
    spec = repo / "Counter.qnt"
    source = spec.read_text().split("val inv =")[0]
    (repo / "x.jsonl").write_text('{"op":"init","value":0}\n{"op":"tick","value":1}\n')
    spec.write_text(source + "def inv = x >= 0 }")
    assert c.check(repo, RULE)["ok"]
    spec.write_text(source + "val inv = x >= 0 def invBad = x == 0 }")
    assert c.check(repo, RULE)["error"] == "invariant invBad failed"


# Independent replay models share no files, logs or process-global fixtures.
MODELS: dict[str, Callable[[Path], None]] = {
    "dispatch": check_dispatch,
    "strings": check_strings,
    "invariant": check_invariant,
    "def_invariants": check_def_invariants,
    **{
        "local_boundary:" + binding: partial(check_local_boundary, binding=binding)
        for binding in BINDINGS
    },
}


@pytest.fixture(scope="module")
def replays(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Future[None]]]:
    with ThreadPoolExecutor(max_workers=8) as pool:
        yield {
            name: pool.submit(fn, prepare(tmp_path_factory.mktemp("replay")))
            for name, fn in MODELS.items()
        }


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
@pytest.mark.parametrize("name", MODELS)
def test_replay_models(name: str, replays: dict[str, Future[None]]):
    replays[name].result()
