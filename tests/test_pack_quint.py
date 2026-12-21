import shutil
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, cast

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


# Quint starts a Node VM per CLI invocation. Run independent models in
# separate directories with bounded concurrency and one pytest result per case.
Case = Callable[..., None]
CASES: list[tuple[Case, tuple[Any, ...]]] = []


def cases(variants: list[Any] | None = None) -> Callable[[Case], Case]:
    def register(fn: Case) -> Case:
        for args in variants or [()]:
            CASES.append((fn, cast(tuple[Any, ...], args) if isinstance(args, tuple) else (args,)))
        return fn

    return register


@cases()
def case_balanced_and_temporal(tmp_path: Path):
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
        assert len(q.conjuncts(body)) == 3


@cases()
def case_live_passing(tmp_path: Path):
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


@cases()
def case_live_expect(tmp_path: Path):
    model = tmp_path / "Counter.qnt"
    runs = "\n".join(f"run r{i}Test = init.expect({expr})" for i, expr in enumerate(TRIVIAL))
    model.write_text(FIX.read_text().rstrip()[:-1] + runs + "\n}")
    q.execute(["quint", "test", str(model), "--backend=typescript"])
    assert len(q.witnesses(q.declarations(model.read_text()))) == len(TRIVIAL)


@cases()
def case_live_probe(tmp_path: Path):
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


LIVE = pytest.mark.skipif(not shutil.which("quint"), reason="needs Quint")
BOUNDS = q.defaults() | dict(seeds=[1], max_steps=2, max_samples=100, witness_per_action=False)


@cases(["(false).fail()", "(1 == 2).fail()", "init.then(all { x - x == 1, x' = x }).fail()"])
def case_fail_receiver(tmp_path: Path, expr: str):
    path = tmp_path / "Counter.qnt"
    path.write_text(FIX.read_text().replace("init.then(tick).then(tick).then(tick).fail()", expr))
    q.execute(["quint", "test", str(path), "--backend=typescript"])
    assert "invalid fail" in str(q.audit(path, BOUNDS))


@cases()
def case_expect_semantics(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    exprs = [
        "if (x > 0) true else true",
        "x - x == 0",
        "x + 0 == x",
        "x * 0 == 0",
        "Set(x).contains(x)",
        "x == 1 or x < 1 or x > 1",
        "true.or(x == 1)",
        "(false).implies(x == 1)",
        "(x == 1).implies(x == 1)",
        "(x == 1).iff(x == 1)",
    ]
    runs = [f"run bad{i}ReachableTest = init.expect({e})" for i, e in enumerate(exprs)]
    src = FIX.read_text().rsplit("}", 1)[0]
    path.write_text(src + "\n".join(runs) + "\n}")
    q.execute(["quint", "test", str(path), "--backend=typescript"])
    assert len(q.witnesses(q.declarations(path.read_text(), path))) == len(exprs)
    path.write_text(src + "\n".join(runs[1:6]) + "\n}")
    errors = q.audit(path, BOUNDS | {"conjunct_mutation": False})
    assert len(errors) == 5 and all("trivial expect" in e for e in errors)


@cases(
    [
        ("var x: int", "not(x < 0 or not(x >= 0))", True),
        ("var x: int", "not(x == 1 and x != 1)", False),
        ("var x: int", "(x >= 0).and(x <= 5)", True),
        ("var s: Set[int]", "s.size() <= 3", True),
        ("var l: List[int]", "l.length() <= 3", True),
        ("var m: int -> int", "m.keys().size() <= 2", True),
        ("var m: int -> str -> int", "m.keys().size() <= 2", True),
        ("var m: str -> int", 'm.get("a") >= 0', True),
        ("var l: List[int]", "l[0] >= 0", True),
        ("var x: int", "x > 3 and x > 5", False),
        ("var x: int pure val K = 3", "K == 3", False),
        ("var x: int", "x * 0 == 0", False),
        ("var x: int", "100 / x == 100 / x", False),
        ("var s: Set[int]", "s.size() >= 1 and s.size() >= 2", False),
    ]
)
def case_probe_bounds(tmp_path: Path, decl: str, expr: str, independent: bool):
    path = tmp_path / "M.qnt"
    src = f"module M {{ {decl} val inv = {expr} }}"
    path.write_text(src)
    ds = q.declarations(src, path)
    parts = q.conjuncts(ds["val"]["inv"])
    assert q.independent(path, src, q.sampler(src, ds), parts, 0, BOUNDS) == independent
    if independent:
        assert not q.trivial(parts[0])


@cases()
def case_import_and_debug(tmp_path: Path):
    path = tmp_path / "M.qnt"
    (tmp_path / "Lib.qnt").write_text("module Lib { pure val K = 3 }\n")
    src = 'module M { import Lib.* from "./Lib" var x: int val inv = x < K }'
    path.write_text(src)
    ds = q.declarations(src, path)
    assert q.independent(path, src, q.sampler(src, ds), [ds["val"]["inv"]], 0, BOUNDS)
    src = """module M { var v: int pure val M = Map("other" -> 1)
    val boom = q::debug("[violation]", v) == M.get("Invariant violated")
    val inv = boom }"""
    path.write_text(src)
    ds = q.declarations(src, path)
    with pytest.raises(ValueError, match="QNT507"):
        q.independent(path, src, q.sampler(src, ds), [["boom"]], 0, BOUNDS)


@cases()
def case_pure_and_action_fail(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    src = (
        FIX.read_text()
        .replace(
            "val inv =",
            "pure val invAlways = true\n action blocked(n:int): bool = all { x > n, x' = n }\n val inv =",
        )
        .replace("init.then(tick).then(tick).then(tick).fail()", "init.then(blocked(1)).fail()")
    )
    path.write_text(src)
    errors = q.audit(path, BOUNDS)
    assert "dead-conjunct invAlways[0]: true" in errors


CLEAN = (
    FIX.read_text()
    .replace("action unused = x' = 9", "")
    .replace("and { x >= 0, x >= 0 or true }", "x >= 0")
)
TRACK = BOUNDS | {"witness_per_action": True, "max_samples": 30}


@cases()
def case_round3_chains(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    runs = """run aReachableTest = if (false) init.expect(x == 999) else init
    run bRejectTest = if (true) init else init.then(tick).fail()
    run cReachableTest = init.then(tick).then(if (x > 100) tick.expect(x == 1) else tick)
    run dReachableTest = any { init, init.expect(x == 999) }
    run eReachableTest = (x' = 999).expect(x == 999)"""
    path.write_text(CLEAN.rstrip()[:-1] + runs + "\n}")
    q.execute(["quint", "test", str(path), "--backend=typescript", "--seed=1"])
    assert len(q.audit(path, TRACK)) == 5


@cases(["false", "n > 1000", "n > 0"])
def case_round3_actions(tmp_path: Path, guard: str):
    path = tmp_path / "Counter.qnt"
    src = CLEAN.replace(
        "action step", f"action bump(n:int):bool = all {{ {guard}, x' = x+n }}\n action step"
    )
    if guard == "false":
        src = src.replace(
            "init.then(tick).then(tick).then(tick).fail()", "init.then(bump(0)).fail()"
        )
    else:
        src = src.replace("tick, tick", "tick, nondet n = oneOf(Set(1,2)) bump(n)")
    path.write_text(src)
    assert q.audit(path, TRACK) == ([] if guard == "n > 0" else ["never-fired: bump"])


@cases()
def case_round3_nested(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    expressions = [
        "(x >= 0) and (x <= 10 and true)",
        "x >= 0 and (x < 1000000 and x >= -5)",
        "and { x >= 0, and { x <= 10, true } }",
        "{ x >= 0 and true }",
        "(x >= 0).and(x <= 10 and true)",
        "all { x >= 0, all { x <= 5, x >= -1000 } }",
        "helper",
        "and(x >= 0,true)",
    ]
    src = CLEAN.replace(
        "val inv = x >= 0",
        "val helper = x >= 0 and (x >= 0 or true)\n def invAlt = x >= 0 or true\n pure def invBad = true\n"
        + "\n".join(f"val inv{i} = {e}" for i, e in enumerate(expressions)),
    )
    path.write_text(src)
    errors = q.audit(path, BOUNDS)
    for suffix in ["Alt", "Bad", *map(str, range(len(expressions)))]:
        assert any(e.startswith(f"dead-conjunct inv{suffix}[") for e in errors), errors


@cases(
    [
        ("temporal hiddenLive = eventually(true)", "temporal requires TLC"),
        ("val invImported = true", "dead-conjunct invImported[0]: true"),
        ("var y:int action deadLibAction = y' = 1", "never-fired: deadLibAction"),
    ]
)
def case_round3_import(tmp_path: Path, decl: str, expected: str):
    path = tmp_path / "Counter.qnt"
    (tmp_path / "Lib.qnt").write_text("module Lib { " + decl + " }")
    src = CLEAN.replace("var x", 'import Lib.* from "./Lib"\n var x')
    if "var y" in decl:
        src = src.replace("x' = 0", "all { x' = 0, y' = 0 }").replace(
            "x' = x + 1", "all { x' = x + 1, y' = y }"
        )
    path.write_text(src)
    assert expected in q.audit(path, TRACK)


@cases(
    [
        "Set(1, 2).forall(d => x / d >= 0)",
        'ms.forall(m => m.get("a") >= 0)',
        "ls.forall(l => l[0] >= 0)",
        "(x >= 0) and (x != 0 implies (y / x >= 0))",
        "and(x >= 0, x <= 5)",
        "val limit = 5\n x >= 0 and x <= limit",
    ]
)
def case_round3_valid(tmp_path: Path, expr: str):
    path = tmp_path / "Counter.qnt"
    src = CLEAN.replace(
        "val inv = x >= 0",
        'val ms = Set(Map("a" -> x))\n val ls = Set(List(x))\n val y = 1\n val inv = ' + expr,
    )
    if "implies" in expr:
        src = (
            src.replace("val y = 1", "var y: int")
            .replace("x' = 0", "all { x' = 0, y' = 1 }")
            .replace("x' = x + 1", "x' = x + 1, y' = y")
        )
    path.write_text(src)
    assert q.audit(path, BOUNDS) == []


@LIVE
def test_round3_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.chdir(tmp_path)
    path = Path("-Counter.qnt")
    path.write_text(CLEAN.replace("module Counter", "module Test"))
    monkeypatch.setenv("NODE_OPTIONS", "--invalid-node-option")
    monkeypatch.setenv("JAVA_TOOL_OPTIONS", "-invalid")
    assert q.audit(path, TRACK) == []


@cases()
def case_round4_wrappers(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    cases = [
        "h(x)",
        "g(x)",
        "(x >= 0 and x >= -100) iff not(F)",
        "(x >= 0 and x >= -100) iff neg(F)",
        "(x >= 0 and x >= -100) iff not(idb(F))",
        "(x >= 0 and x >= -100) iff not(neg(T))",
        "not(F) implies (x >= 0 and x >= -100)",
        "(x >= 0 and x >= -100) or (F and T)",
        "not(if (x >= 0) not(x >= -100) else true)",
        "(x >= 0 and x >= -100) != false",
        "(x < 0 or x < -100) implies false",
        "T implies (x >= 0 and true)",
        "if (T) (x >= 0 and true) else false",
        "(x >= 0 and true) or F",
        "not(false) implies (x >= 0 and true)",
        "(x >= 0 and true) iff true",
        "(x >= 0 and true) == true",
        "not(x >= 0 implies not(x >= -100))",
        "if (x >= 0) (x >= -100) else false",
        "not(true and (x < 0 or false))",
        "{ def a = x >= 0 and true; a }",
        "{ val a = x >= 0 and true; a }",
        "not(not(x >= 0 and true))",
        "true implies (x >= 0 and true)",
        "if (true) (x >= 0 and true) else false",
        "not(x < 0 or false)",
        "false or (x >= 0 and true)",
        "if (false) false else (x >= 0 and true)",
        "(x == 0) and (x != 0 implies (10 / x >= 5 and y < 1))",
        "(x == 0) and (x != 0 implies (y / x == 1))",
    ]
    src = CLEAN.replace(
        "val inv = x >= 0",
        "pure val T = true pure val F = false\n pure def neg(b) = not(b) pure def idb(b) = b\n"
        "def h(v) = v >= 0 and true\n def g(v) = v >= 0 and v >= -100\n val y = 1\n"
        + "\n".join(f"val inv{i} = {e}" for i, e in enumerate(cases)),
    )
    path.write_text(src)
    errors = q.audit(path, BOUNDS | {"max_steps": 0})
    assert [
        i
        for i in range(len(cases))
        if not any(e.startswith(f"dead-conjunct inv{i}[1]") for e in errors)
    ] == []


@cases(
    [
        ("val helper = true val invImported = helper", "invImported", "val helper = x == 0"),
        ('import Lib2.* from "./Lib2" val invImported = secret', "*", "val secret = x == 0"),
        (
            "pure val LIMIT = 5 pure def ok(n) = n <= LIMIT val helper = LIMIT > 0 val invImported = ok(3) and helper",
            "invImported",
            "",
        ),
    ]
)
def case_private(tmp_path: Path, lib: str, kind: str, extra: str):
    (tmp_path / "Lib2.qnt").write_text("module Lib2 { val secret = true }")
    (tmp_path / "Lib.qnt").write_text("module Lib { " + lib + " }")
    path = tmp_path / "Counter.qnt"
    path.write_text(
        CLEAN.replace("var x: int", f'import Lib.{kind} from "./Lib" var x: int {extra}')
    )
    assert any(e.startswith("dead-conjunct invImported") for e in q.audit(path, BOUNDS))


@cases(
    [
        ("int", "1", "z != 0 and x / z >= 0"),
        ("int", "1", "(0 != z) and (x / z >= 0)"),
        ("List[int]", "List(1)", "z.length() >= 1 and z[0] >= 0"),
        ("str -> int", 'Map("a" -> 1)', '"a".in(z.keys()) and z.get("a") >= 0'),
        ("str -> int", 'Map("a" -> 1)', 'z.keys().contains("a") and z.get("a") >= 0'),
        ("List[int]", "List(1)", "z.length() > 0 and z[0] >= 0"),
        ("str -> int", 'Map("a" -> 1)', 'z.get("a") >= 0 and z.get("a") <= 100000'),
    ]
)
def case_domains(tmp_path: Path, decl: str, init: str, expr: str):
    path = tmp_path / "Counter.qnt"
    (tmp_path / "Lib.qnt").write_text("module Lib { var z: " + decl + " }")
    path.write_text(
        CLEAN.replace("var x", 'import Lib.* from "./Lib" var x')
        .replace("x' = 0", f"all {{ x' = 0, z' = {init} }}")
        .replace("x' = x + 1", "x' = x + 1, z' = z")
        .replace("val inv = x >= 0", "val inv = " + expr)
    )
    assert q.audit(path, BOUNDS | {"max_samples": 500}) == []


@cases()
def case_direct(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    path.write_text(
        CLEAN.replace(
            "action step = any { tick, tick }",
            "action bump(n:int):bool = all { n > 0, tick } action step = bump(1)",
        )
    )
    assert q.audit(path, TRACK) == []


@cases(["any { tick, nondet n = oneOf(Set(1,2)) bump(n) }", "if (x >= 0) tick else bump(1)"])
def case_dead_branch(tmp_path: Path, step: str):
    path = tmp_path / "Counter.qnt"
    path.write_text(
        CLEAN.replace(
            "action step = any { tick, tick }",
            "action bump(n:int):bool = all { false, x' = x + n } action step = " + step,
        )
    )
    assert q.audit(path, TRACK) == ["never-fired: bump"]


@cases()
def case_internal_call_not_choice(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    path.write_text(
        CLEAN.replace(
            "action tick = all { x < 2, x' = x + 1 }",
            "action bump(n:int):bool = all { n > 0, x < 2, x' = x+n } action tick = bump(1)",
        ).replace("tick, tick", "tick, bump(0)")
    )
    assert q.audit(path, TRACK) == ["never-fired: bump"]


@cases()
def case_suffix(tmp_path: Path):
    (tmp_path / "Lib.qnt").write_text("module Lib { pure val K = 5 }")
    path = tmp_path / "Counter.qnt"
    path.write_text(CLEAN.replace("var x", 'import Lib.* from "./Lib.qnt" var x'))
    assert q.audit(path, TRACK) == []


@cases(["", " or w > 5"])
def case_capture(tmp_path: Path, extra: str):
    path = tmp_path / "Counter.qnt"
    path.write_text(
        CLEAN.replace("var x", "var w:int var x")
        .replace("x' = 0", "all { x' = 0, w' = 0 }")
        .replace("x' = x + 1", "x' = x + 1, w' = w")
        .replace(
            "val inv = x >= 0",
            f"def h(v) = Set(-1).forall(x => v > x{extra}) val inv = x >= 0 and h(x)",
        )
    )
    errors = q.audit(path, BOUNDS)
    # Without the disjunction both integer bounds imply each other.
    assert [e.split(":")[0] for e in errors] == (
        ["dead-conjunct inv[1]"] if extra else ["dead-conjunct inv[0]", "dead-conjunct inv[1]"]
    )


@cases([False, True])
def case_all(tmp_path: Path, conditional: bool):
    path = tmp_path / "Counter.qnt"
    bump = "action bump(n:int):bool = all { x < 2, x' = x+n } " if conditional else ""
    branch = "if (x == 0) tick else bump(1)" if conditional else "tick"
    path.write_text(
        CLEAN.replace(
            "action step = any { tick, tick }", bump + f"action step = all {{ x >= 0, {branch} }}"
        )
    )
    assert q.audit(path, TRACK) == []


@cases([True, False])
def case_local_capture(tmp_path: Path, dead: bool):
    path = tmp_path / "Counter.qnt"
    src = (
        CLEAN.replace("var x", "var w:int var x")
        .replace("x' = 0", "all { x' = 0, w' = 0 }")
        .replace("x' = x + 1", "x' = x + 1, w' = w")
    )
    if dead:
        model = """
        def h(v) = { val a = x; Set(-1).forall(x => a > x or v > 5) }
        val inv = x >= 0 and { val a = x; Set(-1).forall(x => a > x or w > 5) }
        val invB = x >= 0 and h(w)
        val invC = x >= 0 and { def f(k) = x > k or w > 5; Set(-1).forall(x => f(x)) }
        """
    else:
        src = src.replace("x' = 0", "x' = 1").replace("expect(x == 1)", "expect(x == 2)")
        src = src.replace("x < 2", "x < 3")
        model = """
        def h(v) = { val a = x; Set(1).forall(x => a == x and v >= 0) }
        def pair(v) = Set((5,5)).forall(((a, b)) => v < a and v < b)
        val inv = w >= 0 and { val a = x; Set(1).forall(x => a == x) }
        val invB = w >= 0 and h(w)
        val invC = w >= 0 and Set(x).forall(y => { val a = y; Set(1).forall(y => a == y) })
        val invPair = x >= 0 and pair(x)
        def localPair(v) = Set((5, 6)).forall(((a, b)) => { val c = a; v < c and v < b })
        val invHelper = x >= 0 and localPair(x)
        val invVal = x >= 0 and Set((5, 6)).forall(((a, b)) => { val c = a; x < c and x < b })
        val invDef = x >= 0 and Set((5, 6)).forall(((a, b)) => { def f(k) = a; x < f(0) and x < b })
        val invShadow = w >= 0 and {
          val a = x; Set((1, 2)).forall(((x, y)) => { val z = y; a == x and z == 2 })
        }
        """
    path.write_text(src.replace("val inv = x >= 0", model))
    errors = q.audit(path, BOUNDS | {"max_steps": 0, "max_samples": 1000})
    # h(w) itself requires w >= 0, so only its left peer is redundant.
    expected = ["dead-conjunct invB[0]"]
    if dead:
        expected = [f"dead-conjunct {n}[1]" for n in ("inv", "invB", "invC")]
    assert sorted(e.split(":")[0] for e in errors) == sorted(expected)


@cases(["tock", "keepW", "let", "dead"])
def case_all_dispatch(tmp_path: Path, mode: str):
    path = tmp_path / "Counter.qnt"
    src = CLEAN
    branch = "if (x == 0) tick else bump(1)"
    helper = "action bump(n:int):bool = all { x < 2, x' = x+n } "
    if mode in ("tock", "keepW"):
        src = src.replace("var x", "var w:int var x").replace("x' = 0", "all { x' = 0, w' = 0 }")
        src = src.replace("then(tick)", "then(step)")
        helper += f"action {mode} = w' = w "
        body = f"tock, {branch}" if mode == "tock" else f"{branch}, keepW"
    else:
        body = "x >= 0, { val b = (x == 0); if (b) tick else bump(1) }"
        if mode == "dead":
            helper = helper.replace("bump", "deadHelper")
            body = "x >= 0, { val b = false; if (b) deadHelper(1) else tick }"
    path.write_text(
        src.replace("action step = any { tick, tick }", helper + f"action step = all {{ {body} }}")
    )
    assert q.audit(path, TRACK) == (["never-fired: deadHelper"] if mode == "dead" else [])


@cases()
def case_redundant_guard(tmp_path: Path):
    path = tmp_path / "Counter.qnt"
    path.write_text(
        CLEAN.replace("var x", "var z:int var x")
        .replace("x' = 0", "all { x' = 0, z' = 1 }")
        .replace("x' = x + 1", "x' = x + 1, z' = z")
        .replace("val inv = x >= 0", "val inv = (z > 0) and (z != 0) and (x / z >= 0)")
    )
    assert any(e.startswith("dead-conjunct inv[1]") for e in q.audit(path, BOUNDS))


# Start the multi-invariant models first so they do not serialize the tail.
HEAVY = (case_round3_nested, case_round4_wrappers, case_live_probe, case_local_capture)
CASES.sort(key=lambda case: case[0] not in HEAVY)


@pytest.fixture(scope="module")
def live_results(tmp_path_factory: pytest.TempPathFactory) -> Iterator[list[Future[None]]]:
    with ThreadPoolExecutor(max_workers=10) as pool:
        yield [pool.submit(fn, tmp_path_factory.mktemp(fn.__name__), *args) for fn, args in CASES]


@LIVE
@pytest.mark.parametrize(
    "index", range(len(CASES)), ids=[fn.__name__ + str(args) for fn, args in CASES]
)
def test_models(index: int, live_results: list[Future[None]]):
    live_results[index].result()
