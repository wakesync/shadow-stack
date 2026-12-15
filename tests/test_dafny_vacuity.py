"""Dafny policy corpus with exact, source-located diagnostics."""

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from shadow_stack.config import ConfigError, VacuityConfig, load_config
from shadow_stack.vacuity import check_dafny_spec, run_vacuity_check


def findings(text: str) -> list[tuple[str, int]]:
    return [(f.rule, f.line) for f in check_dafny_spec("example.dfy", text, False)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('var s := "//"; assume false;', [("dafny-assume-false", 1)]),
        ('var s := @"foo""bar\n//"; assume x > 0;', [("dafny-assume", 2)]),
        ('var s := "\\" //"; @Axiom', [("dafny-axiom", 1)]),
        ("/* outer /* inner */\n @Axiom */ assume x > 0;", [("dafny-assume", 2)]),
        ("// assume false;\nassume {:safety_only} x;", [("dafny-assume", 2)]),
        ("assume {:axiom} x;", [("dafny-axiom", 1), ("dafny-assume", 1)]),
        ("assume\n {:axiom} false;", [("dafny-assume-false", 1), ("dafny-axiom", 2)]),
        ("\n@Axiom lemma L() {}", [("dafny-axiom", 2)]),
        ("{:custom (assume false; true)}", [("dafny-assume-false", 1)]),
        ("@Custom((assume x; true))", [("dafny-assume", 1)]),
        ("@AssumeCrossModule", [("dafny-assume", 1)]),
        ("\n{:verify\n false}", [("dafny-verify-false", 2)]),
        ("{: /*comment*/ verify /* nested /* x */ */ false }", [("dafny-verify-false", 1)]),
        ("@Verify(false)", [("dafny-verify-false", 1)]),
        ("\n@Verify ( // note\n false )", [("dafny-verify-false", 2)]),
        ("{:only}\n@Only", [("dafny-only", 1), ("dafny-only", 2)]),
        ('{:extern "name"}\n{:extern}', [("dafny-extern", 1), ("dafny-extern", 2)]),
        ('@Extern("name")\n@Extern', [("dafny-extern", 1), ("dafny-extern", 2)]),
        ("replaceable /* note */ module M {}", [("dafny-replaceable-module", 1)]),
        (
            "replaceable module M {\n lemma L()\n}",
            [("dafny-replaceable-module", 1), ("dafny-bodyless-proof", 2)],
        ),
        ("abstract module M {\n lemma L()\n}", [("dafny-bodyless-proof", 2)]),
        (
            "method M()\n ensures true\n decreases * {}",
            [("dafny-ensures-true", 2), ("dafny-decreases-star", 3)],
        ),
        ('\n"unclosed; assume false;', [("dafny-malformed", 2)]),
        ('\n@"unclosed\n""', [("dafny-malformed", 2)]),
        ("\n'X; assume false;", [("dafny-malformed", 2)]),
        ("\n/* outer\n /* inner */", [("dafny-malformed", 2)]),
        ('assume false;\n"oops', [("dafny-assume-false", 1), ("dafny-malformed", 2)]),
    ],
)
def test_policy(text: str, expected: list[tuple[str, int]]) -> None:
    assert findings(text) == expected


@pytest.mark.parametrize(
    "literal", ["'\"'", r"'\''", r"'\\'", r"'\u0041'", r"'\U{1F600}'", r"'\"'"]
)
def test_char_does_not_mask_code(literal: str) -> None:
    assert findings(f"var c := {literal}; assume {{:axiom}} false;") == [
        ("dafny-axiom", 1),
        ("dafny-assume-false", 1),
    ]
    assert findings(f"var c := {literal}; @Axiom") == [("dafny-axiom", 1)]


BODYLESS = [
    "lemma L() ensures 1 == 2",
    "twostate lemma L()",
    "greatest lemma L()",
    "least lemma L()",
    "ghost method M()",
    "method M() ensures false",
    "function F(): int ensures F() == 0",
    "predicate P() ensures P()",
    "lemma {:induction false} L() requires x in {1,2}",
    "lemma L() ensures ({1} + {2}) == {1,2}",
    "lemma L() ensures |{1}| == 0",
    "lemma L() ensures match b { case true => false case false => true }",
    "lemma L() ensures map[0 := {1}] == map[0 := {1}]",
    "lemma L() ensures forall x {:trigger f(x)} :: f(x) in {x}",
    "lemma L() requires (set i | 0 <= i < 3 :: i) == {0,1,2}",
]


@pytest.mark.parametrize("declaration", BODYLESS)
@pytest.mark.parametrize("end", ["", ";", "\nlemma Good() {}", "\nclass C {}"])
def test_bodyless(declaration: str, end: str) -> None:
    assert findings("\n" + declaration + end) == [("dafny-bodyless-proof", 2)]


def test_clean_proofs() -> None:
    assert (
        findings(r"""
        /* outer /* assume false */ @Axiom */
        // assume false; {:verify false}
        method M() {
            var s := "assume false; @Axiom //";
            var v := @"foo""bar";
            var c := '"'; assert c == '"';
        }
        @Verify(true) lemma {:induction false} L<T'>(x': T')
            requires x' in {x'}
            ensures x' == x' { assert x' == x'; }
        lemma Sets(s: set<int>)
            requires (set x | x in s :: x) == s
            ensures |s| == |s| {}
        lemma Map() ensures map[0 := {1}] == map[0 := {1}] {}
        function {:opaque} F(): int ensures F() == 1 { 1 }
        abstract module Proofs { ghost method G() {} }
    """)
        == []
    )


def test_abstract_exception_is_scoped(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[vacuity]\nrequire_spec_headers=false\ndafny_allowed_abstract_modules=["API"]\n'
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/api.dfy").write_text("""abstract module API {
        lemma L()
        @Axiom lemma A()
        module Inner { lemma B() }
    }
    abstract module Other { lemma C() }
    module API { lemma D() }
    lemma E()
    abstract module API.Other { lemma F() }""")
    result = run_vacuity_check(tmp_path, load_config(tmp_path).vacuity)
    assert [(f.rule, f.line) for f in result] == [
        ("dafny-axiom", 3),
        ("dafny-bodyless-proof", 4),
        ("dafny-bodyless-proof", 6),
        ("dafny-bodyless-proof", 7),
        ("dafny-bodyless-proof", 8),
        ("dafny-bodyless-proof", 9),
    ]


def test_optional_audit(tmp_path: Path) -> None:
    config = tmp_path / "shadow-stack.toml"
    config.write_text('[vacuity]\ndafny_audit="false"')
    with pytest.raises(ConfigError, match="dafny_audit"):
        load_config(tmp_path)
    config.write_text("[vacuity]\ndafny_audit=true\nrequire_spec_headers=false")
    cfg = load_config(tmp_path).vacuity
    (tmp_path / "specs").mkdir()
    spec = tmp_path / "specs/bad.dfy"
    spec.write_text("\nassume false;")
    with (
        patch("shadow_stack.vacuity.shutil.which", return_value=None) as which,
        patch("shadow_stack.vacuity.subprocess.run") as run,
    ):
        result = run_vacuity_check(tmp_path, VacuityConfig(require_spec_headers=False))
        which.assert_not_called()
        assert [(f.rule, f.line) for f in run_vacuity_check(tmp_path, cfg)] == [
            ("dafny-assume-false", 2),
            ("dafny-audit-unavailable", 1),
        ]
        run.assert_not_called()
        which.return_value = "dafny"
        assert result == run_vacuity_check(tmp_path, cfg)
        assert run.call_args.args[0] == ["dafny", "audit", str(spec)]
        assert run.call_args.kwargs["timeout"] == 30
        assert run.call_args.kwargs["check"] is True
        run.side_effect = subprocess.TimeoutExpired("dafny", 30)
        assert [(f.rule, f.line) for f in run_vacuity_check(tmp_path, cfg)] == [
            ("dafny-assume-false", 2),
            ("dafny-audit-failed", 1),
        ]


BODYLESS_DISPLAYS = [
    "lemma Bad()\n  ensures false\n  ensures iset{} == iset{}\n",
    "lemma Bad(x: int)\n  requires x in iset{x}\n  ensures false\n",
    "twostate lemma T() ensures false ensures iset{} == iset{}\n",
    "lemma L() ensures false ensures multiset{1} == multiset{1}",
    "lemma L() ensures false ensures set{1} == set{1}",
    "lemma L() ensures false ensures map[1 := {}] == map[1 := {}]",
    "lemma L() ensures false ensures imap[1 := {}] == imap[1 := {}]",
    "lemma L() ensures false ensures seq(2, i => {i}) == [{0}, {1}]",
    "lemma L() ensures false ensures (x => {x})(1) == {1}",
    "lemma L() ensures var y := iset{}; y != iset{}",
]


@pytest.mark.parametrize(
    "source",
    [*BODYLESS_DISPLAYS, "lemma L() ensures false ensures iset{} == iset{}\nlemma Next() {}"],
)
def test_bodyless_clause_displays(source: str) -> None:
    assert findings(source) == [("dafny-bodyless-proof", 1)]


@pytest.mark.parametrize(
    ("source", "rule", "line"),
    [
        (
            "method M() {\n  forall x: int | x > 0 ensures x < 0;\n  assert false;\n}",
            "dafny-bodyless-forall",
            2,
        ),
        ("lemma L() ensures false {\n  while true invariant true\n}", "dafny-bodyless-loop", 2),
        ("method M() {\n for i := 0 to 10 invariant i >= 0\n}", "dafny-bodyless-loop", 2),
        (
            "class C { var x: int\n  constructor() ensures x == 1 && false\n}",
            "dafny-bodyless-proof",
            2,
        ),
        ("iterator I() yields (x: int) yield ensures false", "dafny-bodyless-proof", 1),
        (
            "trait T { method M() ensures false }\nclass C { method M() ensures false }",
            "dafny-bodyless-proof",
            2,
        ),
        ("trait T { method M() {\n while true invariant true } }", "dafny-bodyless-loop", 2),
        ("@AssumeCrossModuleTermination\nclass C {}", "dafny-termination-false", 1),
        ("trait {:termination false} T { }", "dafny-termination-false", 1),
    ],
)
def test_assume_equivalent_bypasses(source: str, rule: str, line: int) -> None:
    assert findings(source) == [(rule, line)]


@pytest.mark.parametrize(
    "source",
    [
        "function F(x: int): int ensures var y := x; y == x { x }",
        "lemma L(x: object) ensures x is C<int> { }",
        "lemma L(x: object) ensures x is C<D<int>> { }",
        "trait T { method M() returns (r: int) ensures r > 0 }",
        "trait T { function F(): int ensures F() > 0 }",
        "lemma L() ensures iset{} == iset{} { }",
        "method M() { forall x: int | x > 0 ensures x >= 0 {} }",
        "method M() { while * {} }",
        "method M() { while { case false => break; } }",
        "method M() { while false invariant true {} for i := 0 to 10 {} }",
        "lemma L() requires forall i: int :: i == i ensures 1 == 1 {}",
        "trait {:termination true} T {}",
    ],
)
def test_clean_clause_and_statement_bodies(source: str) -> None:
    assert findings(source) == []


COMPARISON_ARRAY = """lemma Bad(a: array<int>, s: set<int>)
  ensures false
  ensures a.Length < 1 || s > {}

lemma Use() ensures false { Bad(new int[0], {}); }
"""
COMPARISON_CONVERSION = """lemma Bad(x: int, s: set<int>)
  ensures false
  ensures x as real < 1.0 || s > {}
"""
FORALL_STATEMENT = """lemma Bad() ensures false {
  forall x: int | RANGE
    ensures false;
  assert false;
}
"""
LOOP_STATEMENT = """method M() {
  HEADER invariant false
  assert false;
}
"""


@pytest.mark.parametrize(
    ("source", "rule", "line"),
    [
        (COMPARISON_ARRAY, "dafny-bodyless-proof", 1),
        (COMPARISON_CONVERSION, "dafny-bodyless-proof", 1),
        ("lemma L(x: T, s: set<int>) ensures x as T < y || s > {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures x is C<int> && s > {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures F<int>(1) < 2 || s > {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures |s| < 1 || s > {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures a ==> {} == {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures a <==> s >= {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures s !in {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures if a then {} else {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures 0x1F < 1 || s > {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures s == t {} == {}", "dafny-bodyless-proof", 1),
        ("lemma L() ensures false decreases x as T<A, B> {}", "dafny-bodyless-proof", 1),
        ("function F(): int ensures false reads f.reads", "dafny-bodyless-proof", 1),
        (
            FORALL_STATEMENT.replace("RANGE", "exists y: int :: y == x"),
            "dafny-bodyless-forall",
            2,
        ),
        (
            FORALL_STATEMENT.replace("RANGE", "forall y: int :: y == y"),
            "dafny-bodyless-forall",
            2,
        ),
        (
            FORALL_STATEMENT.replace("RANGE", "x !in set y: int | y < 0 :: y"),
            "dafny-bodyless-forall",
            2,
        ),
        (
            FORALL_STATEMENT.replace("RANGE", "|set y: int | y > x| > 0"),
            "dafny-bodyless-forall",
            2,
        ),
        (
            "method M() {\n  label L: forall x | P(x) :: Q(x)\n    ensures false;\n}",
            "dafny-bodyless-forall",
            2,
        ),
        (
            "function F(): int { 1 } by method {\n"
            "  forall x: int | exists y: int :: y == x ensures false;\n  return 1;\n}",
            "dafny-bodyless-forall",
            2,
        ),
        (
            "function F(): int { 1 } by method {\n  forall x | P(x) :: Q(x)\n    ensures false;\n}",
            "dafny-bodyless-forall",
            2,
        ),
        ("trait T { static lemma Bad() ensures false }", "dafny-bodyless-proof", 1),
        ("trait T { ghost static method Bad() ensures false }", "dafny-bodyless-proof", 1),
        ("trait T { static ghost method Bad() }", "dafny-bodyless-proof", 1),
        ("trait T { static function F(): int ensures false }", "dafny-bodyless-proof", 1),
        (LOOP_STATEMENT.replace("HEADER", "while |{1}| == 1"), "dafny-bodyless-loop", 2),
        (LOOP_STATEMENT.replace("HEADER", "for i := 0 to |{1}|"), "dafny-bodyless-loop", 2),
        (LOOP_STATEMENT.replace("HEADER", "for i := 9 downto |{1}|"), "dafny-bodyless-loop", 2),
        (
            LOOP_STATEMENT.replace("HEADER", "while a.Length < 1 || s > {}"),
            "dafny-bodyless-loop",
            2,
        ),
        (LOOP_STATEMENT.replace("HEADER", "while x in {}"), "dafny-bodyless-loop", 2),
        (LOOP_STATEMENT.replace("HEADER", "while x < |s|"), "dafny-bodyless-loop", 2),
    ],
)
def test_context_tracking_bypasses(source: str, rule: str, line: int) -> None:
    assert findings(source) == [(rule, line)]


@pytest.mark.parametrize(
    "source",
    [
        "lemma L(a: array<int>) ensures a.Length < 1 || a.Length > 0 { }",
        "lemma L(x: int) ensures x as real < 1.0 || x > 0 { }",
        "lemma L() ensures forall x: int :: exists y: int :: y == x { }",
        "lemma L() ensures forall x <- s :: x in s { }",
        "lemma L() ensures x is int -> bool { }",
        "lemma L() ensures assert P() by { reveal P(); } P() { }",
        "lemma L(x: object) decreases x as T<A> { }",
        "lemma L(x: object) ensures (x is T<A, B>) { }",
        "lemma L() ensures var y: set<int> := {}; y == {} { }",
        "lemma L<T(==), U>(x: T, y: seq<map<T, U>>) returns (r: set<T>) decreases x, y { }",
        "lemma L() { calc { forall x :: P(x); == true; } }",
        "lemma L() { assert match e { case A => forall x :: P(x) }; }",
        "lemma L() { forall x: int | exists y: int :: y == x ensures P(x) { } }",
        "lemma L() { forall x | x in s ensures P(x) { K(x); }\n forall y | y in s { K(y); } }",
        "method M() { var q := forall z :: z == z; var f := x => forall y :: y == x; }",
        "method M() { while |{1}| == 1 invariant 1 == 1 { } }",
        "method M() { for i := 0 to |{1}| invariant 1 == 1 { } }",
        "method M() { while s != {} decreases s { s := s - {x}; } }",
        "method M() { while i < |s| invariant 0 <= i <= |s| decreases |s| - i { i := i + 1; } }",
        "function F(f: int ~> int): int reads f.reads(0) requires f.requires(0) { f(0) }",
        "function F(): int ensures F() == 1 { 1 } by method { return 1; }",
        "function method F(): int { 1 }\npredicate method P() { 1 == 1 }",
        "ghost predicate P(s: set<int>) reads * { s == {} }\nfunction G(): int\npredicate Q()",
        "iterator I() yields (x: int) yield ensures x > 0 { yield 1; }",
        "trait T { lemma L() ensures false\n ghost method G() ensures false\n"
        " static lemma S() ensures 1 == 1 { } }",
        "class C { constructor() ensures x == 1 { x := 1; }\n var x: int\n"
        " twostate lemma L() ensures old(x) <= x { }\n static least predicate P() { 1 == 1 } }",
    ],
)
def test_context_tracking_clean(source: str) -> None:
    assert findings(source) == []


# Clause tails whose braces, bars and angle brackets must never read as a body.
TAILS = [
    "ensures a.Length < 1 || s > {}",
    "ensures x as real < 1.0 || s > {}",
    "ensures s == iset{}",
    "ensures |{1}| == 1",
    "ensures forall y :: y == y",
    "ensures x is C<int>",
    "ensures map[1 := 2] == map[]",
    "ensures x is C<D<int>> && s >= {}",
    "ensures a <==> s != {}",
    "ensures b ==> s <= {}",
    "ensures s !in {{}}",
    "ensures |set y | y in s| > |{}|",
    "ensures if b then {} else {1}",
    "ensures match b { case true => {} case false => {} } == {}",
    "ensures var t := {}; t == {}",
    "ensures s * {} == {} - {}",
    "requires exists y | y in {1} :: y > 0",
    "decreases {}, |{}|",
    "reads {}",
    "modifies {}",
]
ENSURES_TAILS = [tail for tail in TAILS if tail.startswith("ensures")]
LOOP_TAILS = [tail.replace("ensures", "invariant") for tail in ENSURES_TAILS]
CLEAN_HEADERS = [
    "lemma L<T'>(x': T')\n requires x' in {x'}\n ensures x' == x'",
    "lemma Sets(s: set<int>)\n requires (set x | x in s :: x) == s\n ensures |s| == |s|",
    "lemma Map() ensures map[0 := {1}] == map[0 := {1}]",
    "function {:opaque} F(): int ensures F() == 1",
    "ghost method G()",
    "twostate lemma T(a: array<int>, s: set<int>)",
    "least lemma P[nat](x: int, s: set<int>)",
    "function F(x: int): int",
    "method M() returns (r: map<int, set<int>>)",
    "class C { static lemma L()",
    "trait T { static lemma L()",
    "trait T { lemma L()",
]


def _close(source: str) -> str:
    return source + " }" * (source.count("{") - source.count("}"))


@pytest.mark.parametrize("tail", TAILS)
@pytest.mark.parametrize("declaration", [*BODYLESS, *BODYLESS_DISPLAYS])
def test_tails_never_hide_a_missing_body(declaration: str, tail: str) -> None:
    source = declaration.rstrip() + "\n  " + tail
    for end in ["", ";", "\nlemma Good() { }", "\n\nlemma Use() ensures false { L(); }"]:
        assert findings(source + end) == [("dafny-bodyless-proof", 1)]
    assert findings(source + " { }") == []


@pytest.mark.parametrize("tail", TAILS)
@pytest.mark.parametrize("header", CLEAN_HEADERS)
def test_tails_keep_real_bodies_clean(header: str, tail: str) -> None:
    source = header + "\n  " + tail
    assert findings(_close(source + " { }")) == []
    assert findings(_close(source + "\n{\n}")) == []
    # Without the body, the same declaration is reported whenever a body is required.
    required = "lemma" in header or "ghost" in header or "ensures" in source
    abstract = header.startswith("trait") and "static" not in header
    expected = [("dafny-bodyless-proof", 1)] if required and not abstract else []
    assert findings(_close(source + "\n")) == expected


@pytest.mark.parametrize("tail", LOOP_TAILS)
@pytest.mark.parametrize(
    "header",
    [
        "while x < |s|",
        "while |{1}| == 1",
        "while s > {}",
        "while a.Length < 1 || s > {}",
        "while x as real < 1.0",
        "while",
        "for i := 0 to |{1}|",
        "for i: int := |{}| downto 0",
        "for i := 0 to *",
    ],
)
def test_tails_never_hide_a_missing_loop_body(header: str, tail: str) -> None:
    source = f"method M() {{\n  {header}\n    {tail}"
    for following in ["\n  assert 1 == 2;\n}", "\n  x := {};\n}", "\n  var t := {};\n}", "\n}"]:
        assert findings(source + following) == [("dafny-bodyless-loop", 2)]
    assert findings(source + " { }\n  assert 1 == 2;\n}") == []
    if header == "while":
        assert findings(source + " { case 1 == 2 => break; }\n}") == []


@pytest.mark.parametrize("tail", ENSURES_TAILS)
@pytest.mark.parametrize(
    "bound",
    [
        "x: int | exists y: int :: y == x",
        "x: int | forall y: int :: y == y",
        "x: int | x !in set y: int | y < 0 :: y",
        "x | x in {1}",
        "x <- {1}",
        "x: C<int>, z: set<int> | z > {}",
    ],
)
def test_tails_never_hide_a_missing_forall_body(bound: str, tail: str) -> None:
    source = f"lemma L() {{\n  forall {bound}\n    {tail}"
    assert findings(source + ";\n  assert 1 == 2;\n}") == [("dafny-bodyless-forall", 2)]
    assert findings(source + "\n}") == [("dafny-bodyless-forall", 2)]
    assert findings(source + " { }\n}") == []
