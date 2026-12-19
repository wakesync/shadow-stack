import shutil
from pathlib import Path

import pytest

from shadow_stack.config import ConfigError
from shadow_stack.packs import quint as q

FIX = Path(__file__).parent / "fixtures/quint_pack/Counter.qnt"


@pytest.mark.parametrize(
    "bad",
    [
        {"seeds": []},
        {"seeds": [True]},
        {"max_steps": 0},
        {"max_samples": float("nan")},
        {"dual_check": 1},
        {"other": 1},
        {"spec_globs": ["../*"]},
    ],
)
def test_invalid(bad: dict[str, object], tmp_path: Path):
    with pytest.raises(ConfigError):
        q.settings(bad, tmp_path)


@pytest.mark.parametrize("expr", ["true", "not(/* no */ false)", "1 == 1", "x == x"])
def test_static(expr: str):
    source = FIX.read_text().replace("x == 1", expr)
    assert "trivial" in str(q.witnesses(q.declarations(source)))
    assert "ReachableTest" in str(
        q.witnesses(q.declarations(source.split("run tick")[0] + "/* run okReachableTest */ }"))
    )


def test_temporal_and_dual(monkeypatch: pytest.MonkeyPatch):
    assert q.verify(FIX, "inv", ["live"], q.defaults())

    def fake(argv: list[str]) -> str:
        if "--backend=tlc" in argv:
            raise ValueError("violation")
        return "ok"

    monkeypatch.setattr(q, "execute", fake)
    assert q.verify(FIX, "inv", [], q.defaults() | {"dual_check": True})


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_live():
    errors = q.audit(FIX, q.defaults() | {"max_steps": 2, "max_samples": 3, "seeds": [1]})
    assert errors == ["never-fired: unused", "dead-conjunct inv[1]: x >= 0 or true"]


def test_balanced_and_temporal(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    path.write_text(
        FIX.read_text().replace("val inv =", "temporal live = eventually(x > 0)\n val inv =")
    )
    assert q.audit(path, q.defaults()) == ["temporal requires TLC"]
    for expr in [
        "all { f(x, y), (a and b) }",
        "and { f(x, y), (a and b) }",
        "f(x,y) and (a and b)",
    ]:
        body = q.declarations("module M { val inv = " + expr + " /* temporal fake */ }")["val"][
            "inv"
        ]
        assert len(q.conjuncts(body)) == 2


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_live_passing(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    path.write_text(
        FIX.read_text().replace("action unused = x' = 9", "").replace("x >= 0 or true", "x < 10")
    )
    assert q.audit(path, q.defaults() | {"seeds": [1], "max_steps": 2, "max_samples": 3}) == []


TRIVIAL = [
    "all { true }",
    "any { true }",
    "true implies true",
    "false implies x == 999",
    "if (true) true else x == 1",
    "x == 1 or 1 == 1",
    "x == 1 or x == x",
    "x == 1 or not((false))",
    "x == x and true",
    "not(x != x)",
    "x == 1 implies true",
    "x >= 0 or x < 0",
    "x.in(Set(x))",
    "x == 0 or x != 0",
    "x == 1 or not(((x == 1)))",
]


@pytest.mark.parametrize("expr", TRIVIAL)
def test_boolean(expr: str):
    assert q.trivial(q.declarations("module M { val inv = " + expr + " }")["val"]["inv"])


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_live_expect(tmp_path: Path):
    model = tmp_path / "Counter.qnt"
    runs = "\n".join(f"run r{i}Test = init.expect({expr})" for i, expr in enumerate(TRIVIAL))
    model.write_text(FIX.read_text().rstrip()[:-1] + runs + "\n}")
    q.execute(["quint", "test", str(model), "--backend=typescript"])
    assert len(q.witnesses(q.declarations(model.read_text()))) == len(TRIVIAL)


@pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
def test_live_probe(tmp_path: Path):
    model = tmp_path / "Counter.qnt"
    dead = [
        "x + 0 == x",
        "x + 1 > x",
        "x >= -1000",
        "x >= 0 or x < 0",
        "x == 0 or x != 0",
        "true implies true",
        "all { true }",
        "x < 0 implies x == 999",
    ]
    model.write_text(FIX.read_text().replace("x >= 0 or true", ", ".join(dead)))
    errors = q.audit(
        model,
        q.defaults() | dict(seeds=[1], max_steps=2, max_samples=100, witness_per_action=False),
    )
    for i in range(1, len(dead) + 1):
        assert any(f"dead-conjunct inv[{i}]" in e for e in errors)
    source = "module Counter { type R = { a: int, b: (bool,str) } var x: int var r: R var m: int -> str var l: List[int] var z: Set[int] }"
    assert q.independent(
        model,
        source,
        q.sampler(source, q.declarations(source)),
        [["x", ">=", "0"]],
        0,
        q.defaults(),
    )
    with pytest.raises(ValueError, match="unsupported"):
        q.sampler(source, q.declarations("module M { var x: Foo }"))


def test_parser():
    ds = q.declarations("""module M { action helper(x:int) = true action tick = val invLocal = 1
    x' = invLocal action reset = nondet k = oneOf(Set(0))
    x' = k val boundInv = a or b and c run rRejectTest = tick.fail() }""")
    assert set(ds["action"]) == {"tick", "reset"} and set(ds["val"]) == {"boundInv"}
    assert len(q.conjuncts(ds["val"]["boundInv"])) == 1
    assert q.invariant("boundInv") and not q.invariant("involvedUsers")
    assert q.witnesses(ds) == ["missing ReachableTest"]
    mixed = q.declarations("module M { val inv = or { a,b } and c }")["val"]["inv"]
    assert not q.trivial(mixed) and len(q.conjuncts(mixed)) == 2


def test_paths(tmp_path: Path):
    for name in [".", " x", "x ", "x\nq", ".git/x", "bad**glob"]:
        with pytest.raises(ConfigError):
            q.expand(tmp_path, name)
    for directory in (".git", ".venv", "logs"):
        (tmp_path / directory).mkdir()
        (tmp_path / directory / "x").touch()
    assert q.expand(tmp_path, "**") == [tmp_path / "logs/x"]
    assert not q.expand(tmp_path, "*")
    for name, target in [("escape", tmp_path.parent), ("loop", tmp_path / "loop")]:
        (tmp_path / name).symlink_to(target)
        with pytest.raises(ConfigError):
            q.safe(tmp_path, name)
