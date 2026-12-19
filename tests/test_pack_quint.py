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
