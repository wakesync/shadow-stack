"""Dafny policy corpus with exact, source-located diagnostics."""

import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from shadow_stack import dafny_vacuity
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
    "requires calc == { 1; 1; } true",
    "requires ghost var x := 1; x == 1",
    "requires var a, b := 1, 2; a < b",
    "requires c.field",
    "requires field > 0",
    "ensures calc ==> { true; { assert 1 == 1; } true; } s == {}",
    "ensures ghost var t := {}; t == {}",
    "ensures var a, b := {}, {1}; a < b",
    "ensures c.field == {}",
    "ensures field > 0 || s > {}",
    "requires if 1 == 1 then K(); true else false",
    "requires (assert true; true)",
    "requires (K(); true)",
    "requires K(); true",
    "requires K(); s == {}",
    "requires K(); var t := {}; K(); t == {}",
    "requires reveal F(); F() == {}",
    "decreases K(); |{}|, (K(); 1)",
    "reads (K(); {})",
    "ensures if b then K(); s == {} else s > {}",
    "ensures if b then assert s == {}; true else if c then K(); false else s > {}",
    "ensures (assert s == {}; s <= {})",
    "ensures (K(); calc { 1; } s == {})",
    "ensures assert s == {}; s <= {}",
    "ensures expect s == {}; reveal F(); true",
    "ensures K(); true",
    "ensures K(); !(s > {})",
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


CALC_AND_LET_CLAUSES = [
    "calc == { 1; 1; } true",
    "calc < { 1; 2; } true",
    "calc <= { 1; 1; } true",
    "calc ==> { true; true; } true",
    "calc <==> { true; true; } true",
    "calc != { 1; 2; } true",
    "calc {:split false} == { 1; 1; } true",
    "calc ==#[k] { 1; 1; } true",
    "calc { 1; { assert 1 == 1; } 1; } true",
    "calc == { 1; == { L(); } 1; <= { assert {} == {}; } 2; } true",
    "ghost var x := 1; x == 1",
    "var x :| x > 0; x > 0",
    "ghost var x :| x in {1}; x == 1",
    "var a, b := 1, 2; a < b",
    "ghost var a, b := {}, {1}; a < b",
    "var x: set<int> := {}; ghost var y := x; y == {}",
    "var x :- F(); x > 0",
]


@pytest.mark.parametrize(
    ("source", "rule", "line"),
    [
        (
            "method Bad()\n  requires calc == { 1; 1; } true\n  ensures false\n",
            "dafny-bodyless-proof",
            1,
        ),
        (
            "lemma Bad() {\n  forall i: int | calc == { 1; 1; } true\n    ensures false;\n}\n",
            "dafny-bodyless-forall",
            2,
        ),
        (
            "method Bad()\n  requires ghost var x := 1; x == 1\n  ensures false\n",
            "dafny-bodyless-proof",
            1,
        ),
        (
            "function F(field: int): int requires field > 0 ensures false\n",
            "dafny-bodyless-proof",
            1,
        ),
        (
            "predicate P(c: C) reads c requires c.field ensures false\n",
            "dafny-bodyless-proof",
            1,
        ),
        (
            "method M(field: int) {\n  forall x: int | x < field ensures false;\n}\n",
            "dafny-bodyless-forall",
            2,
        ),
        ("function F(): int requires true; ensures false\n", "dafny-bodyless-proof", 1),
        ("predicate P(c: C) reads c; ensures false\n", "dafny-bodyless-proof", 1),
        ("function F(): int requires true; ensures false;\n", "dafny-bodyless-proof", 1),
        (
            "function F(): int\n  requires true;\n  ensures false;\n\nlemma Good() { }\n",
            "dafny-bodyless-proof",
            1,
        ),
        (
            "class C { var x: int\n  function F(): int reads this; ensures false\n"
            "  var y: int\n}\n",
            "dafny-bodyless-proof",
            2,
        ),
        ("lemma L() requires true; ensures false;\n", "dafny-bodyless-proof", 1),
        ("ghost method M() requires true;\n", "dafny-bodyless-proof", 1),
        (
            "method M(c: C) {\n  forall x: int | x < c.method ensures false;\n}\n",
            "dafny-bodyless-forall",
            2,
        ),
        (
            "method M(field: int) {\n  while field > 0 invariant false\n  assert false;\n}\n",
            "dafny-bodyless-loop",
            2,
        ),
        # A scan that cannot follow a clause must not hide the clauses after it.
        ("method Bad()\n  requires a b\n  ensures false\n", "dafny-bodyless-proof", 1),
        ("method Bad()\n  requires a b\n  ensures false\n{ }\n", "dafny-bodyless-proof", 1),
    ],
)
def test_keyword_position_bypasses(source: str, rule: str, line: int) -> None:
    assert findings(source) == [(rule, line)]


@pytest.mark.parametrize(
    "source",
    [
        "lemma GoodCalc()\n  requires calc == { 1; 1; } true\n{}\n",
        "lemma GoodLet()\n  requires ghost var x := 1; x == 1\n{}\n",
        "lemma L(field: int) requires field > 0 ensures field > 0 { }\n",
        "method M() { var field := 1; while field > 0 invariant field >= 0"
        " { field := field - 1; } }\n",
        "function F(): int requires true; ensures F() == 1; { 1 }\n",
        "predicate P(c: C) reads c; { 1 == 1 }\nfunction G(): int requires true;\n",
        "lemma L() requires true; ensures 1 == 1; { }\nlemma N() { }\n",
        "class C { var field: int\n ghost var least: int\n"
        " lemma L() requires field > least ensures this.field > this.least { } }\n",
        "method M(to: int, downto: int) { var greatest := to;\n"
        " for i := downto to greatest invariant i <= to { }\n"
        " for i := to downto downto { } }\n",
        "method M() { calc <= { 1; { assert 1 == 1; } 2; } calc ==> { true; true; } }\n",
        "function F(): Option<int> { var x :- G(); Some(x) }\n",
    ],
)
def test_keyword_position_clean(source: str) -> None:
    assert findings(source) == []


@pytest.mark.parametrize("clause", CALC_AND_LET_CLAUSES)
def test_calc_and_let_clauses(clause: str) -> None:
    for header in ["method Bad()", "lemma Bad()", "function F(): int"]:
        source = f"{header}\n  requires {clause}\n  ensures false\n"
        assert findings(source) == [("dafny-bodyless-proof", 1)]
        assert findings(source + "\nlemma Good() { }\n") == [("dafny-bodyless-proof", 1)]
        assert findings(f"{header}\n  requires {clause}\n  ensures 1 == 1\n{{ }}\n") == []
    forall = f"lemma Bad() {{\n  forall i: int | {clause}\n    ensures false"
    assert findings(forall + ";\n}\n") == [("dafny-bodyless-forall", 2)]
    assert findings(forall + "\n}\n") == [("dafny-bodyless-forall", 2)]
    assert findings(forall + " { }\n}\n") == []
    loop = f"method M() {{\n  while {clause}\n    invariant false"
    assert findings(loop + "\n  assert false;\n}\n") == [("dafny-bodyless-loop", 2)]
    assert findings(loop + " { }\n}\n") == []


@pytest.mark.parametrize("tail", ["requires true;", "reads c;", "requires true; reads c;"])
@pytest.mark.parametrize(
    "header", ["function F(c: C): int", "predicate P(c: C)", "ghost function G(c: C): int"]
)
def test_terminated_clauses_never_hide_a_missing_body(header: str, tail: str) -> None:
    source = f"{header}\n  {tail}"
    assert findings(source + "\n") == []
    for ensures in [" ensures false", "\n  ensures false;", " decreases 0; ensures false"]:
        for end in ["\n", "\nlemma Good() { }\n", "\nconst K := 1\n"]:
            assert findings(source + ensures + end) == [("dafny-bodyless-proof", 1)]
        assert findings(source + ensures + " { F(c) }\n") == []


# Reserved words of Dafny 4.x. `arrayN` and `bvN` type names are reserved as well.
RESERVED = {
    "abstract",
    "allocated",
    "as",
    "assert",
    "assume",
    "bool",
    "break",
    "by",
    "calc",
    "case",
    "char",
    "class",
    "codatatype",
    "const",
    "constructor",
    "continue",
    "datatype",
    "decreases",
    "else",
    "ensures",
    "exists",
    "expect",
    "export",
    "extends",
    "false",
    "for",
    "forall",
    "fresh",
    "function",
    "ghost",
    "if",
    "imap",
    "import",
    "in",
    "include",
    "int",
    "invariant",
    "is",
    "iset",
    "iterator",
    "label",
    "lemma",
    "map",
    "match",
    "method",
    "modifies",
    "modify",
    "module",
    "multiset",
    "nameonly",
    "nat",
    "new",
    "newtype",
    "null",
    "object",
    "old",
    "opaque",
    "opened",
    "ORDINAL",
    "predicate",
    "print",
    "provides",
    "reads",
    "real",
    "refines",
    "requires",
    "return",
    "returns",
    "reveal",
    "reveals",
    "seq",
    "set",
    "static",
    "string",
    "then",
    "this",
    "trait",
    "true",
    "twostate",
    "type",
    "unchanged",
    "var",
    "while",
    "witness",
    "yield",
    "yields",
}
# Words with a meaning only in one syntactic position, and other plausible names.
IDENTIFIERS = sorted(
    dafny_vacuity.CONTEXTUAL_KEYWORDS
    | {"field", "older", "extern", "axiom", "least", "greatest", "to", "downto", "hide"}
)


def test_only_reserved_words_end_a_header() -> None:
    assert not dafny_vacuity.TERMINATING_KEYWORDS - RESERVED
    assert not dafny_vacuity.CONTEXTUAL_KEYWORDS & RESERVED
    assert not RESERVED & set(IDENTIFIERS)


@pytest.mark.parametrize(
    "name", sorted(set(IDENTIFIERS) | (dafny_vacuity.TERMINATING_KEYWORDS - RESERVED))
)
def test_identifiers_never_hide_a_missing_body(name: str) -> None:
    proof = ("dafny-bodyless-proof", 1)
    for source in [
        f"function F({name}: int): int requires {name} > 0 ensures false\n",
        f"lemma L({name}: int) requires {name} > 0 ensures false\n\nlemma Good() {{ }}\n",
        f"method M({name}: int)\n  requires {name} > 0\n  ensures false\nmethod N() {{ }}\n",
        f"predicate P(c: C) reads c requires c.{name} ensures false\n",
        f"lemma L(c: C) ensures false requires c.{name}\n",
        f"lemma L(c: C) ensures false requires c.{name} > {name}\nconst K := 1\n",
        f"twostate lemma {name}({name}: int) ensures {name} == 0 decreases {name}\n",
    ]:
        assert findings(source) == [proof]
    for source in [
        f"method M({name}: int) {{\n  forall x: int | x < {name} ensures false;\n}}\n",
        f"method M(c: C) {{\n  forall x: int | x < c.{name} ensures false;\n}}\n",
        f"method M(c: C) {{\n  forall {name}: int | {name} < c.{name}\n    ensures false\n}}\n",
    ]:
        assert findings(source) == [("dafny-bodyless-forall", 2)]
    loop = f"method M({name}: int) {{\n  while {name} > 0 invariant c.{name} > 0\n}}\n"
    assert findings(loop) == [("dafny-bodyless-loop", 2)]
    for source in [
        f"lemma L({name}: int) requires {name} > 0 ensures {name} > 0 {{ }}\n",
        f"lemma L(c: C) requires c.{name} > 0 ensures c.{name} > 0 {{ }}\nlemma N() {{ }}\n",
        f"function {name}({name}: int): int requires {name} > 0 {{ {name} }}\n",
        f"method M() {{ var {name} := 1; while {name} > 0 invariant {name} >= 0"
        f" {{ {name} := {name} - 1; }} }}\n",
        f"lemma L({name}: int) {{ forall x: int | x < {name} ensures x < {name} {{ }} }}\n",
    ]:
        assert findings(source) == []


@pytest.mark.parametrize("word", sorted(RESERVED & {"method", "function", "lemma", "predicate"}))
def test_declaration_keywords_as_member_names_never_hide_a_missing_body(word: str) -> None:
    # Reserved words cannot be identifiers, but a scan must not trust that.
    for name in [word, "module", "class", "trait", "type", "const", "var", "import"]:
        source = f"predicate P(c: C) reads c requires c.{name} ensures false\n"
        assert findings(source) == [("dafny-bodyless-proof", 1)]
        source = f"function F(x: int): int requires (c.{name}) > 0 ensures false\n"
        assert findings(source) == [("dafny-bodyless-proof", 1)]
        source = f"method M(c: C) {{\n  while c.{name} > 0 invariant false\n}}\n"
        assert findings(source) == [("dafny-bodyless-loop", 2)]


# Statement expressions `S; e`, whose `;` continues the enclosing expression.
STATEMENT_EXPRESSIONS = [
    "K(); true",
    "K(); K(); true",
    "assert 1 == 1; true",
    "assert 1 == 1 by { K(); } true",
    "expect 1 == 1; true",
    "reveal F(); true",
    "reveal F(), G(); K(); true",
    "calc { 1; } true",
    "calc == { 1; 1; } K(); true",
    "var x := 1; K(); true",
    "K(); var x := 1; assert x == 1; true",
]
WRAPPERS = [
    "@",
    "(@)",
    "((@))",
    "if 1 == 1 then @ else false",
    "if 1 == 1 then true else @",
    "(if 1 == 1 then @ else false)",
    "if 1 == 1 then (if 2 == 2 then @ else false) else false",
    "if 1 == 1 then if 2 == 2 then @ else false else @",
    "if 1 == 1 then true else if 2 == 2 then @ else @",
    "match 1 { case _ => @ }",
    "var y := (@); y",
    "1 == 1 && (@)",
    "forall j: int :: (@)",
]
# Wrappers with nothing open where the expression ends, so that the next
# statement cannot be mistaken for a continuation without a parenthesis.
CLOSED_WRAPPERS = [w for w in WRAPPERS if not w.endswith("@")]
EXPRESSIONS = [
    *(wrapper.replace("@", e) for e in STATEMENT_EXPRESSIONS for wrapper in WRAPPERS),
    *(wrapper.replace("@", "assume 1 == 1; true") for wrapper in WRAPPERS),
]
CLOSED_EXPRESSIONS = [
    *(wrapper.replace("@", e) for e in STATEMENT_EXPRESSIONS for wrapper in CLOSED_WRAPPERS),
    *(wrapper.replace("@", "assume 1 == 1; true") for wrapper in CLOSED_WRAPPERS),
]
HELPERS = "lemma K() {}\n"


def _assumes(expression: str, line: int) -> list[tuple[str, int]]:
    return [("dafny-assume", line)] * expression.count("assume")


def test_statement_expression_regressions() -> None:
    source = HELPERS + (
        "lemma L() {\n  forall i: int | if i == 0 then K(); true else false\n    ensures false\n}\n"
    )
    assert findings(source) == [("dafny-bodyless-forall", 3)]
    source = HELPERS + "lemma L() requires if 1 == 1 then K(); true else false ensures 1 == 1 {}"
    assert findings(source) == []


@pytest.mark.parametrize("expression", EXPRESSIONS)
@pytest.mark.parametrize("clause", ["requires", "ensures", "decreases"])
@pytest.mark.parametrize("header", ["lemma L()", "method M()", "function F(): int"])
def test_statement_expressions_in_declaration_clauses(
    header: str, clause: str, expression: str
) -> None:
    assumes = _assumes(expression, 3)
    source = f"{HELPERS}{header}\n  {clause} {expression}\n"
    assert findings(source + "{ }\n") == assumes
    assert findings(source + "  ensures 1 == 1\n{ }\nlemma N() { }\n") == assumes
    for end in ["", ";\n", "\nlemma N() { }\n", "\nconst C := 1\n"]:
        expected = sorted([("dafny-bodyless-proof", 2), *assumes], key=lambda hit: hit[1])
        assert findings(source + "  ensures false" + end) == expected
    # The same clause after the obligation never hides it either.
    source = f"{HELPERS}{header}\n  ensures false\n  {clause} {expression}\n"
    assert findings(source) == [("dafny-bodyless-proof", 2), *_assumes(expression, 4)]
    assert findings(source + "{ }\n") == _assumes(expression, 4)


@pytest.mark.parametrize("expression", EXPRESSIONS)
def test_statement_expressions_in_forall_ranges(expression: str) -> None:
    assumes = _assumes(expression, 3)
    source = f"{HELPERS}lemma L() {{\n  forall i: int | {expression}\n    ensures false"
    for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-forall", 3), *assumes]
    assert findings(source + " { }\n}\n") == assumes
    assert findings(source + "\n  {\n    K();\n  }\n  K();\n}\n") == assumes


@pytest.mark.parametrize("expression", CLOSED_EXPRESSIONS)
def test_statement_expressions_in_forall_clauses(expression: str) -> None:
    assumes = _assumes(expression, 4)
    source = f"{HELPERS}lemma L() {{\n  forall i: int | i > 0\n    ensures {expression}"
    for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-forall", 3), *assumes]
    assert findings(source + " { }\n}\n") == assumes
    assert findings(source + "\n  {\n    K();\n  }\n  K();\n}\n") == assumes


@pytest.mark.parametrize("expression", EXPRESSIONS)
@pytest.mark.parametrize("header", ["while @", "for i := 0 to @", "for i := @ downto 0"])
def test_statement_expressions_in_loop_guards(header: str, expression: str) -> None:
    if header.startswith("for"):
        expression = f"(if {expression} then 1 else 0)"
    assumes = _assumes(expression, 3)
    source = f"{HELPERS}method M() {{\n  {header.replace('@', expression)}\n    invariant 1 == 1"
    for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-loop", 3), *assumes]
    assert findings(source + " { }\n}\n") == assumes
    assert findings(source + "\n  {\n    K();\n  }\n  K();\n}\n") == assumes


@pytest.mark.parametrize("expression", CLOSED_EXPRESSIONS)
@pytest.mark.parametrize("clause", ["invariant", "decreases"])
def test_statement_expressions_in_loop_clauses(clause: str, expression: str) -> None:
    assumes = _assumes(expression, 4)
    source = f"{HELPERS}method M() {{\n  while 1 == 1\n    {clause} {expression}"
    for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-loop", 3), *assumes]
    assert findings(source + " { }\n}\n") == assumes
    assert findings(source + "\n  {\n    K();\n  }\n  K();\n}\n") == assumes


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # An unparenthesized statement expression that ends a loop or forall
        # clause is not followed: the next statement could supply a false body.
        (
            "method M() {\n  while 1 == 1\n    invariant K(); P()\n  { }\n}\n",
            [("dafny-bodyless-loop", 2)],
        ),
        (
            "method M() {\n  while 1 == 1\n    invariant K();\n  { assert 1 == 2; }\n}\n",
            [("dafny-bodyless-loop", 2)],
        ),
        (
            "lemma L() {\n  forall i: int | i > 0\n    ensures false;\n  { K(); }\n}\n",
            [("dafny-bodyless-forall", 2)],
        ),
        (
            "lemma L() {\n  forall i: int | P(i)\n    ensures false;\n  K();\n}\n",
            [("dafny-bodyless-forall", 2)],
        ),
        # An `if` without its `else` means the scan lost track.
        (
            "lemma L()\n  ensures false\n  requires if 1 == 1 then K(); true\n",
            [("dafny-bodyless-proof", 1)],
        ),
        (
            "lemma L()\n  requires if 1 == 1 then K(); true\n  ensures false\n{ }\n",
            [("dafny-bodyless-proof", 1)],
        ),
        # Strict fail-closed policy: an `if` expression without `else` is not
        # well-formed Dafny, so the header is unreadable and is reported for
        # every declaration kind. This entry was pinned as clean while a plain
        # method was reported only if an `ensures` followed; it is now flagged.
        (
            "method M()\n  requires if 1 == 1 then K(); true\n{ }\n",
            [("dafny-bodyless-proof", 1)],
        ),
    ],
)
def test_statement_expression_limits(source: str, expected: list[tuple[str, int]]) -> None:
    assert findings(source) == expected


REFINED = "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\n"


def refinement(text: str) -> list[tuple[str, int]]:
    return [(str(rule), line) for rule, line in dafny_vacuity.scan(REFINED + text, ("A",))]


@pytest.mark.parametrize(
    "source",
    [
        "module B refines A { lemma L ... {} }",
        "module B refines A { lemma L ... { } method M ... { } function F ... { 1 } }",
        "module B refines A {\n  lemma L ...\n  {\n  }\n  lemma N() { }\n}",
        "module B refines A { lemma L ... ensures 2 == 2 { } }",
        "module B refines A { ghost method G<T> ... { } twostate lemma T ... { } }",
        "module B refines A { method M ... { ...; assert 1 == 1; ...; } }",
        "module B refines A { method M ... { while ... invariant 1 == 1 { ...; } } }",
        "module B refines A { method M ... { while ... { } if ... { } else { } } }",
        "module B refines A { method M ... { var x := 1; ...; forall i | i > x ensures 1 == 1 { } } }",
        "module B refines A { method M ... { assert ...; } }",
        "module B refines A { function F ... }\nmodule C refines A { method M ... }",
    ],
)
def test_refinement_ellipsis_clean(source: str) -> None:
    assert refinement(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("module B refines A { lemma L ... ensures false }", [("dafny-bodyless-proof", 6)]),
        ("module B refines A { lemma L ... }", [("dafny-bodyless-proof", 6)]),
        ("module B refines A { lemma L ...\n}\nlemma N() { }", [("dafny-bodyless-proof", 6)]),
        ("module B refines A { method M ... ensures false }", [("dafny-bodyless-proof", 6)]),
        ("module B refines A { function F ... ensures false }", [("dafny-bodyless-proof", 6)]),
        ("module B refines A { ghost method M ... }", [("dafny-bodyless-proof", 6)]),
        (
            "module B refines A {\n  lemma L ...\n    ensures false\n  lemma N() { }\n}",
            [("dafny-bodyless-proof", 7)],
        ),
        # The placeholder is a signature only directly after the declaration name.
        ("module B refines A { lemma L() ensures false ... { } }", [("dafny-bodyless-proof", 6)]),
        (
            "module B refines A { lemma L() ensures false requires ... { } }",
            [("dafny-bodyless-proof", 6)],
        ),
        ("module B refines A { lemma L ... ensures ... { } }", [("dafny-bodyless-proof", 6)]),
        # Placeholders inside a body hide nothing in it or after it.
        (
            "module B refines A { method M ... {\n  ...;\n  assume false;\n  ...;\n"
            "  while ...\n    invariant false\n  assert ...;\n"
            "  forall i: int | i > 0\n    ensures false;\n  ...;\n} }",
            [("dafny-assume-false", 8), ("dafny-bodyless-loop", 10), ("dafny-bodyless-forall", 13)],
        ),
        (
            "module B refines A { method M ... {\n  while ... invariant 1 == 1\n  ...;\n} }",
            [("dafny-bodyless-loop", 7)],
        ),
        (
            "module B refines A { method M ... { ...; }\n  lemma N()\n    ensures false\n}",
            [("dafny-bodyless-proof", 7)],
        ),
        (
            "module B refines A { method M ... { ...; } }\nlemma N() ensures false",
            [("dafny-bodyless-proof", 7)],
        ),
    ],
)
def test_refinement_ellipsis_never_hides_a_missing_body(
    source: str, expected: list[tuple[str, int]]
) -> None:
    assert refinement(source) == expected


def test_refinement_ellipsis_regression() -> None:
    source = "abstract module A { lemma L() ensures 1 == 1 }\nmodule B refines A { lemma L ... {} }"
    assert dafny_vacuity.scan(source, ("A",)) == []
    source = source.replace("... {}", "... ensures false")
    assert dafny_vacuity.scan(source, ("A",)) == [(dafny_vacuity.Rule.BODYLESS, 2)]


# A `match` in every spelling. Its block is an expression wherever it stands.
MATCHES = [
    "match i { case _ => true }",
    "match i { case 0 => true case _ => false }",
    "match i case _ => true",
    "match i { case _ => match i { case _ => true } }",
    "match i { case _ => if i == 0 then true else false }",
    "match i { case _ => var y := i; y == i }",
    "match i { case _ => K(); true }",
    "(match i { case _ => true })",
    "match (i, i) { case (_, _) => true }",
    "match |{i}| { case _ => true }",
    "match i { }",
]
# Open `if` and `var` expressions around an expression that owns a brace.
OPEN_WRAPPERS = [
    "if i == 0 then @ else false",
    "if i == 0 then true else @",
    "if @ then true else false",
    "if i == 0 then (@) else false",
    "if i == 0 then if i == 1 then @ else false else true",
    "if i == 0 then true else if i == 1 then @ else false",
    "var x := if i == 0 then @ else false; x",
    "var x := @; x",
    "var x := if i == 0 then @ else false; var y := x; y",
    "ghost var x := if i == 0 then @ else false; x",
    "if i == 0 then var x := @; x else false",
    "if i == 0 then K(); @ else false",
    "if i == 0 then assert 1 == 1; @ else false",
    "match i { case _ => if i == 0 then @ else false }",
    "match i case _ => if i == 0 then @ else false",
    "var x := match i { case _ => if i == 0 then @ else false }; x",
    "1 == 1 && if i == 0 then @ else false",
    "if i == 0 then @ == true else false",
    "if i == 0 then {i} == {i} && @ else false",
    "if i == 0 then |{i}| == 1 && @ else false",
    "if i == 0 then (set j | j in {i} :: j) == {i} && @ else false",
    "if i == 0 then multiset{i} == multiset{i} && @ else false",
    "if i == 0 then (j => {j})(i) == {i} && @ else false",
    "if i == 0 then calc { 1; } @ else false",
    "if i == 0 then assert 1 == 1 by { K(); } @ else false",
    "var x := if i == 0 then {i} else {}; x == {} || @",
    "if i == 0 then forall j: int :: @ else false",
    "if i == 0 then map[i := {i}] == map[] || @ else false",
]
BRACED_EXPRESSIONS = sorted({w.replace("@", m) for w in OPEN_WRAPPERS for m in MATCHES})


def test_expression_brace_regressions() -> None:
    source = (
        "lemma L() {\n"
        "  forall i: int | var x := if i == 0 then match i { case _ => true } else false; x\n"
        "    ensures false\n}\n"
    )
    assert findings(source) == [("dafny-bodyless-forall", 2)]
    assert findings(source.replace("ensures false", "ensures false { }")) == []
    source = (
        "lemma L(b: bool)\n"
        "  ensures if b then match b { case true => true case false => false } else true\n"
    )
    assert findings(source + "{}\n") == []
    assert findings(source) == [("dafny-bodyless-proof", 1)]


@pytest.mark.parametrize("expression", BRACED_EXPRESSIONS)
@pytest.mark.parametrize("clause", ["requires", "ensures", "decreases"])
@pytest.mark.parametrize(
    "header", ["lemma L(i: int)", "method M(i: int)", "function F(i: int): int"]
)
def test_braced_expressions_in_declaration_clauses(
    header: str, clause: str, expression: str
) -> None:
    source = f"{HELPERS}{header}\n  {clause} {expression}\n"
    assert findings(source + "{ }\n") == []
    assert findings(source + "  ensures 1 == 1\n{ }\nlemma N() { }\n") == []
    for end in ["", ";\n", "\nlemma N() { }\n", "\nconst C := 1\n"]:
        assert findings(source + "  ensures false" + end) == [("dafny-bodyless-proof", 2)]
    source = f"{HELPERS}{header}\n  ensures false\n  {clause} {expression}\n"
    assert findings(source) == [("dafny-bodyless-proof", 2)]
    assert findings(source + "{ }\n") == []


@pytest.mark.parametrize("expression", BRACED_EXPRESSIONS)
def test_braced_expressions_in_forall_statements(expression: str) -> None:
    source = f"{HELPERS}lemma L() {{\n  forall i: int | {expression}\n    ensures false"
    for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-forall", 3)]
    assert findings(source + " { }\n}\n") == []
    assert findings(source + "\n  {\n    K();\n  }\n  K();\n}\n") == []
    source = f"{HELPERS}lemma L() {{\n  forall i: int | i > 0\n    ensures {expression}"
    for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-forall", 3)]
    assert findings(source + " { }\n}\n") == []


@pytest.mark.parametrize("expression", BRACED_EXPRESSIONS)
@pytest.mark.parametrize("header", ["while @", "for j := 0 to (if @ then 1 else 0)"])
def test_braced_expressions_in_loop_guards(header: str, expression: str) -> None:
    guard = header.replace("@", expression)
    source = f"{HELPERS}method M(i: int) {{\n  {guard}\n    invariant 1 == 1"
    for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-loop", 3)]
    assert findings(source + " { }\n}\n") == []
    assert findings(source + "\n  {\n    K();\n  }\n  K();\n}\n") == []


@pytest.mark.parametrize("expression", BRACED_EXPRESSIONS)
@pytest.mark.parametrize("clause", ["invariant", "decreases"])
def test_braced_expressions_in_loop_clauses(clause: str, expression: str) -> None:
    source = f"{HELPERS}method M(i: int) {{\n  while 1 == 1\n    {clause} {expression}"
    for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
        assert findings(source + end) == [("dafny-bodyless-loop", 3)]
    assert findings(source + " { }\n}\n") == []
    assert findings(source + "\n  {\n    K();\n  }\n  K();\n}\n") == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # The fallback after a lost scan continues the `var` that was open, so
        # the `;` of that `var` does not end the statement.
        (
            "lemma L() {\n  forall i: int | var x := a b; x\n    ensures false\n}\n",
            [("dafny-bodyless-forall", 2)],
        ),
        (
            "lemma L() {\n  forall i: int | var x := if a then b c else d; x\n"
            "    ensures false;\n  assert 1 == 2;\n}\n",
            [("dafny-bodyless-forall", 2)],
        ),
        (
            "lemma L() {\n  forall i: int | var x := a b; var y := x; y\n    ensures false\n}\n",
            [("dafny-bodyless-forall", 2)],
        ),
        # A `match` block met by the fallback is not the body of a declaration.
        (
            "lemma L(i: int)\n  requires a b\n  ensures false\n"
            "  ensures match i { case _ => true }\n",
            [("dafny-bodyless-proof", 1)],
        ),
    ],
)
def test_lost_scans_keep_open_constructs(source: str, expected: list[tuple[str, int]]) -> None:
    assert findings(source) == expected


# A modifier inside a signature is never the start of the next declaration.
GHOST_SIGNATURES = [
    ("method M(ghost g: int, x: int)", 1, ""),
    ("method M(x: int, ghost g: int)", 1, ""),
    ("method M() returns (ghost r: int)", 1, ""),
    ("method M(x: int) returns (s: int, ghost r: int)", 1, ""),
    ("function F(ghost g: int): int", 1, ""),
    ("predicate P(ghost x: int)", 1, ""),
    ("least predicate P(ghost x: int)", 1, ""),
    ("twostate function F(ghost x: int): int", 1, ""),
    ("iterator I(ghost x: int) yields (y: int)", 1, ""),
    ("iterator I(x: int) yields (ghost y: int)", 1, ""),
    ("class C {\n  constructor (ghost g: int)", 2, "\n}"),
    ("class C {\n  static method M(a: array<int>, ghost g: int)", 2, "\n}"),
]
# Clauses that no continuation can complete: not a brace, a clause or a declaration.
UNREADABLE = [
    "requires if 1 == 1 then true",
    "requires var x := 1",
    "requires x .. y",
    "decreases 1 2",
    "requires x as",
]


@pytest.mark.parametrize(("signature", "line", "close"), GHOST_SIGNATURES)
@pytest.mark.parametrize("clause", UNREADABLE)
@pytest.mark.parametrize("body", ["", " { }", " { 1 }"])
@pytest.mark.parametrize("ensures", ["ensures false", ""])
def test_unreadable_header_is_reported_for_every_kind(
    signature: str, line: int, close: str, clause: str, body: str, ensures: str
) -> None:
    expected = [("dafny-bodyless-proof", line)]
    for order in [f"{clause} {ensures}", f"{ensures} {clause}"]:
        source = f"{signature}\n  {order}{body}{close}\n"
        assert findings(source) == expected, source
        assert findings(source + "lemma G() { }\n") == expected, source


@pytest.mark.parametrize(("signature", "line", "close"), GHOST_SIGNATURES)
def test_ghost_in_a_signature_is_not_a_declaration(signature: str, line: int, close: str) -> None:
    expected = [("dafny-bodyless-proof", line)]
    assert findings(f"{signature}\n  requires 1 == 1\n  ensures false{close}\n") == expected
    assert findings(f"{signature}\n  ensures false;{close}\n") == expected
    assert findings(f"{signature}\n  ensures 1 == 1\n{{ }}{close}\n") == []
    assert findings(f"{signature}\n  ensures 1 == 1;\n{{ }}{close}\n") == []
    # A tuple or an argument list after a clause `;` is not a declaration either.
    display = f"{signature}\n  ensures false\n  decreases 1; (ghost 1, 2){close}\n"
    assert findings(display) == expected


@pytest.mark.parametrize(
    "header",
    [
        "lemma L()",
        "method M()",
        "function F(): set<int>",
        "predicate P()",
        "iterator I()",
    ],
)
@pytest.mark.parametrize("lead", ["K();", "K(); K();", "a.K(1);", "K<int>();"])
@pytest.mark.parametrize("display", ["{1}", "{}", "{1} + {2}"])
@pytest.mark.parametrize("clause", ["decreases", "requires", "ensures"])
def test_display_after_a_final_statement_expression_is_not_a_body(
    header: str, lead: str, display: str, clause: str
) -> None:
    source = f"{HELPERS}{header}\n  ensures false\n  {clause} {lead} {display}\n"
    line = HELPERS.count("\n") + 1
    # At the top level of a clause the `;` after a call is the deprecated
    # terminator, as in the reference grammar, and the brace after it must be
    # a block of statements to be a body. An empty `{}` is the empty body of a
    # lemma, method or iterator: these twelve sources per clause were reported
    # while the `;` after a call was read as a separator, and are valid Dafny
    # with a real body. A function or predicate body is an expression, which
    # cannot be told from a display, so there the brace is still not a body.
    body = display == "{}" and not header.startswith(("function", "predicate"))
    expected = [] if body else [("dafny-bodyless-proof", line)]
    assert findings(source) == expected
    assert findings(source + "lemma G() { }\n") == expected
    # With a body after the display the declaration is complete.
    assert findings(source + "{ }\n") == []


@pytest.mark.parametrize("tail", ["K()", "a.K(1)", "K<int>()", "this.K()", "F(1)(2)", "a[0](1)"])
@pytest.mark.parametrize(
    "wrapper",
    [
        "@",
        "z => @",
        "forall z :: @",
        "if b then 1 else @",
        "var v := 1; @",
        "assert b; @",
        "match b case _ => @",
        "K(); @",
    ],
)
def test_semicolon_after_a_call_ends_a_clause_and_the_brace_decides(
    wrapper: str, tail: str
) -> None:
    clause = wrapper.replace("@", tail)
    line = HELPERS.count("\n") + 1
    flagged = [("dafny-bodyless-proof", line)]
    # A brace that holds an expression is never the body of a lemma.
    source = f"{HELPERS}lemma L()\n  ensures false\n  decreases {clause}; {{1}}\n"
    assert findings(source) == flagged, source
    assert findings(source + "lemma G() { }\n") == flagged, source
    assert findings(source + "{ }\n") == [], source
    # An empty block is. These sources were reported while the `;` after a
    # call was read as the separator of a statement expression. The reference
    # grammar reads no statement expression at the top level of a clause, so
    # the `;` is the deprecated terminator and `{}` is a real, empty body.
    source = f"{HELPERS}lemma L()\n  ensures false\n  decreases {clause}; {{}}\n"
    assert findings(source) == [], source
    assert findings(source + "lemma G() { }\n") == [], source
    assert findings(source + "{ }\n") == [], source
    # For the same reason a clause can follow the `;` (reported before).
    source = f"{HELPERS}lemma L()\n  requires {clause};\n  ensures 1 == 1\n{{ }}\n"
    assert findings(source) == [], source
    # Without a body the declaration is reported as ever.
    source = f"{HELPERS}lemma L()\n  requires {clause};\n  ensures 1 == 1\n"
    assert findings(source) == flagged, source
    assert findings(source + "lemma G() { }\n") == flagged, source


@pytest.mark.parametrize(
    "expression",
    [
        "x > F(y)",
        "(K())",
        "!P(x)",
        "F(x) as int",
        "F(x).f",
        "a[F(x)]",
        "x",
        "-F(x)",
        "old(x)",
        "fresh(x)",
    ],
)
def test_deprecated_semicolon_after_other_expressions(expression: str) -> None:
    # After any expression the `;` at the top level of a clause ends the clause.
    source = f"lemma L()\n  requires {expression};\n  ensures 1 == 1;\n{{ }}\n"
    assert findings(source) == []
    source = f"lemma L()\n  requires {expression};\n  ensures false;\n"
    assert findings(source) == [("dafny-bodyless-proof", 1)]
    assert findings(source + "lemma G() { }\n") == [("dafny-bodyless-proof", 1)]


@pytest.mark.parametrize(
    "source",
    [
        "lemma L()\n  ensures var s := set i: int | 0 <= i < 3; s == {0,1,2}\n{}\n",
        "lemma L()\n  ensures var s := iset i | i > 0; var t := set j | j in s; t == {}\n{}\n",
        "lemma L()\n  ensures assert {} == set i | 0 < i < 0; true\n{}\n",
        "lemma L() {\n  forall i, j ensures i + j == j + i {}\n}\n",
        "lemma L() {\n  forall i, j\n    ensures i + j == j + i\n  { }\n}\n",
        "lemma L() {\n  forall i: int, j {}\n}\n",
        "lemma L() {\n  forall (i, j) ensures i + j == j + i {}\n}\n",
        "lemma L()\n  ensures forall i, j :: i + j == j + i\n{}\n",
        "lemma L()\n  ensures exists i, j :: i + j == j + i\n{}\n",
        "lemma L()\n  ensures if y :| y > 0 then true else true\n{ }\n",
        "lemma L()\n  ensures if y: int, z :| y > z then true else true\n{ }\n",
        "function F(x: int): int\n  requires if z :| z > 0 then true else true\n"
        "  ensures F(x) == 1\n{ 1 }\n",
        "lemma L()\n  ensures var f := z requires z > 0 => z; f(1) == 1\n{ }\n",
        "lemma L()\n  ensures var f := z reads {} => z; f(1) == 1\n{ }\n",
        "lemma L()\n  ensures var f := z requires z > 0 reads {} => {z}; f(1) == {1}\n{ }\n",
        "lemma L(a: bv8, b: bv8)\n  ensures if a | b == 0 then a == 0 else true\n{ }\n",
        # Found by the grammar fuzz test: a literal is not a lambda parameter.
        "predicate P(c: C)\n  ensures false\n  reads z => c, c\n{ true }\n",
        "predicate P(c: C)\n  requires this\n  reads (z) => c\n{ true }\n",
        "function F(c: C): int\n  requires true\n  reads z reads c => {c}\n{ 1 }\n",
        "lemma L(a: bv8)\n  ensures forall b: bv8 | if a | b == 0 then true else false :: true\n{ }\n",
    ],
)
def test_round_seven_forms_are_clean(source: str) -> None:
    assert findings(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("lemma L() {\n  forall i, j\n    ensures false\n}\n", [("dafny-bodyless-forall", 2)]),
        ("lemma L() {\n  forall i, j ensures false;\n}\n", [("dafny-bodyless-forall", 2)]),
        (
            "lemma L()\n  ensures false\n  requires var s := set i: int | 0 <= i < 3; s == {}\n",
            [("dafny-bodyless-proof", 1)],
        ),
        (
            "lemma L()\n  ensures false\n  requires if y :| y > 0 then true else true\n",
            [("dafny-bodyless-proof", 1)],
        ),
        (
            "lemma L()\n  ensures false\n  requires var f := z requires z > 0 => z; f(1) == 1\n",
            [("dafny-bodyless-proof", 1)],
        ),
    ],
)
def test_round_seven_forms_without_a_body(source: str, expected: list[tuple[str, int]]) -> None:
    assert findings(source) == expected


STATEMENT_BLOCKS = [
    "{}",
    "{ }",
    "{ ... }",
    "{ K(); }",
    "{ x := 1; }",
    "{ x := 1; y := 2; }",
    "{ a, b := b, a; }",
    "{ x.f := 1; }",
    "{ a[0] := 1; }",
    "{ this.K(); }",
    "{ x :| P(x); }",
    "{ var x := 1; }",
    "{ ghost var x := 1; }",
    "{ var x :| P(x); }",
    "{ var s := {1}; }",
    "{ var a := new int[3]; }",
    "{ r := {}; }",
    "{ r := {1}; return; }",
    "{ return {1}; }",
    "{ x := *; }",
    "{ assert P; }",
    "{ assert {1} == {1}; }",
    "{ assert P by { } }",
    "{ assert P by { K(); } K(); }",
    "{ assume x; }",
    "{ expect x; }",
    "{ reveal P(); }",
    "{ print 1; }",
    "{ return; }",
    "{ break; }",
    "{ yield; }",
    "{ modify x; }",
    "{ label L: x := 1; }",
    "{ L: while true { } }",
    "{ if x { } }",
    "{ if x { } else { } }",
    "{ if c { K(); } else if d { } else { K(); } }",
    "{ if * { } }",
    "{ if x :| P(x) { } }",
    "{ while * { } }",
    "{ while x > 0 invariant true decreases x { x := x - 1; } }",
    "{ for i := 0 to 3 { } }",
    "{ forall i | P(i) { K(); } }",
    "{ forall i | P(i) ensures Q(i) { K(); } }",
    "{ calc { 1; } }",
    "{ calc { 1; == { K(); } 1; } }",
    "{ calc { a; b; } K(); }",
    "{ match x { case A => } }",
    "{ match x { case A => K(); } }",
    "{ match x { case A => K(); case B => } }",
    "{ match x { case A => case B => K(); x := 1; } }",
    "{ match x { case A => { K(); } case B => } }",
    "{ match x { case A => {} case B(y) => {} } }",
    "{ match x case A => {} case B => {} }",
    "{ match x case A => K(); }",
    "{ match x { case A(y) => var z := y; assert z == y; case B => } }",
    "{ { K(); } }",
    "{ assert P; { K(); } }",
    "{ L(x - 1); }",
    "{ x; }",
    "{ ; }",
]
EXPRESSION_BLOCKS = [
    "{1}",
    "{x}",
    "{1, 2}",
    "{x, y}",
    "{a + b}",
    "{K(); 1}",
    "{ (K(); 1) }",
    "{ F(x) }",
    "{ x := 1 }",
    "{ this }",
    "{ old(x) }",
    "{ |s| }",
    '{ "s" }',
    "{ [1] }",
    "{ map[1 := 2] }",
    "{ {1} }",
    "{ {}, {} }",
    "{ x + {} }",
    "{ K(); {1} }",
    "{ set z | P(z) }",
    "{ set z | P(z) :: z }",
    "{ forall z :: P(z) }",
    "{ z => z }",
    "{ if c then 1 else 2 }",
    "{ var v := 1; v }",
    "{ assert P; 1 }",
    "{ match x { case A => 1 } }",
    "{ match x { case A => {1} } }",
    "{ match x { case A => {} case B => 1 } }",
    "{ match x { case A => {} } + 1 }",
    # Deliberately strict: nothing but empty blocks also reads as a display.
    "{ { } }",
    "{ K(); { } }",
    "{ match x { } }",
]
# Header, rule, line and what closes the enclosing block.
BLOCK_HEADERS = [
    ("lemma L()\n  ensures false\n", "dafny-bodyless-proof", 1, ""),
    ("lemma L()\n  ensures false\n  decreases 1;\n", "dafny-bodyless-proof", 1, ""),
    ("lemma L()\n  ensures false\n  requires Valid();\n", "dafny-bodyless-proof", 1, ""),
    ("method M() returns (r: set<int>)\n  modifies Repr;\n", "dafny-bodyless-proof", 1, ""),
    ("ghost method M()\n", "dafny-bodyless-proof", 1, ""),
    ("iterator I()\n  yield ensures Valid();\n", "dafny-bodyless-proof", 1, ""),
    ("class C {\n  constructor ()\n    ensures Valid();\n", "dafny-bodyless-proof", 2, "}\n"),
    ("method M() {\n  while x > 0\n", "dafny-bodyless-loop", 2, "}\n"),
    ("method M() {\n  while x > 0\n    decreases x;\n", "dafny-bodyless-loop", 2, "}\n"),
    ("method M() {\n  for i := 0 to 3\n    invariant x > 0\n", "dafny-bodyless-loop", 2, "}\n"),
    ("lemma L() {\n  forall i: int\n    ensures false\n", "dafny-bodyless-forall", 2, "}\n"),
    ("lemma L() {\n  forall i: int | i > 0\n", "dafny-bodyless-forall", 2, "}\n"),
]


def test_statement_block_classification() -> None:
    for block in STATEMENT_BLOCKS:
        assert dafny_vacuity.statement_block(block), block
    for block in EXPRESSION_BLOCKS:
        assert not dafny_vacuity.statement_block(block), block


@pytest.mark.parametrize(("header", "rule", "line", "close"), BLOCK_HEADERS)
def test_only_a_statement_block_is_a_body(header: str, rule: str, line: int, close: str) -> None:
    for block in STATEMENT_BLOCKS:
        if "yield" in block and not header.startswith("iterator"):
            continue
        source = f"{header}{block}\n{close}"
        assert [hit for hit in findings(source) if hit[0].startswith("dafny-bodyless")] == [], (
            source
        )
    for block in EXPRESSION_BLOCKS:
        source = f"{header}{block}\n{close}"
        assert (rule, line) in findings(source), source


@pytest.mark.parametrize(
    "source",
    [
        "method M() requires Valid(); modifies Repr; ensures Valid(); { }",
        "method M()\n  requires Valid();\n  modifies Repr;\n  ensures Valid();\n{ }\n",
        "lemma L() requires Valid(); ensures Q {}",
        "lemma L(x: int) ensures F<int, bool>(x); {}",
        "method M() modifies Repr; {}",
        "method M() modifies this, Repr; decreases |Repr|, 1; { }",
        "class C {\n  ghost var Repr: set<object>\n"
        "  ghost predicate Valid() reads this, Repr { true }\n"
        "  constructor ()\n    ensures Valid();\n  { Repr := {this}; }\n"
        "  method M()\n    requires Valid();\n    modifies Repr;\n    ensures Valid();\n  { }\n"
        "}\n",
        "iterator I(c: C)\n  requires c.Valid();\n  modifies c.Repr;\n"
        "  yield requires c.Valid();\n  yield ensures c.Valid();\n  ensures c.Valid();\n"
        "{ yield; }\n",
        "class C {\n  constructor (x: int)\n    requires P(x);\n    modifies this;\n"
        "    ensures Valid();\n  { }\n}\n",
        "function F(): int\n  requires Valid();\n  reads Repr;\n{ 1 }\n",
        "function F(): int\n  reads Repr;\n  requires Valid()\n{ 1 }\n",
        "predicate P()\n  requires Valid();\n  ensures P() == true\n{ true }\n",
        "method M(S: set<object>)\n  modifies set o: object | o in S; ensures 1 == 1 { }\n",
        "method M(S: set<object>)\n  modifies set o: object | o in S;\n{ }\n",
        "method M(S: set<object>)\n  modifies (set o: object | o in S); ensures 1 == 1 { }\n",
        "method M() {\n  while i < 10\n    decreases 10 - i;\n  { }\n}\n",
        "method M() {\n  while i < 10\n    invariant i <= 10;\n    decreases 10 - i;\n"
        "  { i := i + 1; }\n  K();\n}\n",
        "method M() {\n  while i < 10\n    invariant Valid();\n    decreases 10 - i;\n"
        "  { i := i + 1; }\n}\n",
        "method M() {\n  for i := 0 to 3\n    invariant x > 0;\n  { x := x + 1; }\n}\n",
        "lemma K() {}\nmethod M() {\n  for i := K(); 3 to 8 {}\n}\n",
        "lemma K() {}\nmethod M() {\n  for i := K(); K(); 3 to 8 { K(); }\n}\n",
        "lemma K() {}\nmethod M() {\n  for i := a.K(1); x downto 0 { }\n}\n",
        "lemma K() {}\nmethod M() {\n  for i: int := K(); 3 to K(); 8 { }\n}\n",
    ],
)
def test_deprecated_semicolons_in_old_style_headers_are_clean(source: str) -> None:
    assert findings(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # Without a body the old-style headers are reported as ever.
        (
            "method M()\n  requires Valid();\n  modifies Repr;\n  ensures Valid();\n",
            [("dafny-bodyless-proof", 1)],
        ),
        ("lemma L() requires Valid(); ensures Q;\nlemma G() {}\n", [("dafny-bodyless-proof", 1)]),
        (
            "method M() {\n  while i < 10\n    decreases 10 - i;\n}\n",
            [("dafny-bodyless-loop", 2)],
        ),
        (
            "method M() {\n  while i < 10\n    decreases 10 - i;\n  K();\n}\n",
            [("dafny-bodyless-loop", 2)],
        ),
        (
            "lemma K() {}\nmethod M() {\n  for i := K(); 3 to 8\n}\n",
            [("dafny-bodyless-loop", 3)],
        ),
        ("method M() {\n  for i := K(); 3 {}\n}\n", [("dafny-bodyless-loop", 2)]),
        # Stricter than the reference grammar, on purpose.
        # A call before the `;` that ends the last clause of a loop.
        (
            "method M() {\n  while i < 10\n    invariant Valid();\n  { i := i + 1; }\n}\n",
            [("dafny-bodyless-loop", 2)],
        ),
        # A `;` that ends the last clause of a forall statement.
        (
            "lemma L() {\n  forall i: int\n    ensures P(i);\n  { K(); }\n}\n",
            [("dafny-bodyless-forall", 2)],
        ),
        # A call before the `;` directly in front of the body of a function.
        ("function F(): int\n  ensures Valid(); { 1 }\n", [("dafny-bodyless-proof", 1)]),
        # Inside an open construct a `;` still continues a statement expression.
        ("method M() requires if 1 == 1 then K(); true { }", [("dafny-bodyless-proof", 1)]),
    ],
)
def test_deprecated_semicolon_limits(source: str, expected: list[tuple[str, int]]) -> None:
    assert findings(source) == expected


def bodyless(text: str) -> list[tuple[str, int]]:
    return [hit for hit in findings(text) if hit[0].startswith("dafny-bodyless")]


# Nesting depths: within and beyond the parser budget.
DEPTHS = [50, 200, 1000, 5000]
# Header up to the nesting (`NEST`), the finding, and what closes the enclosing block.
NESTED_HEADERS = [
    ("lemma L()\n  ensures false\n  decreases NEST", "dafny-bodyless-proof", 1, ""),
    ("lemma L()\n  ensures false\n  requires NEST == 1", "dafny-bodyless-proof", 1, ""),
    ("lemma L()\n  ensures K(NEST)", "dafny-bodyless-proof", 1, ""),
    ("lemma L()\n  ensures false\n  decreases K(NEST);", "dafny-bodyless-proof", 1, ""),
    ("twostate lemma L()\n  ensures K@L(NEST)", "dafny-bodyless-proof", 1, ""),
    ("ghost method M()\n  modifies NEST", "dafny-bodyless-proof", 1, ""),
    ("class C {\n  constructor ()\n    ensures NEST == 1", "dafny-bodyless-proof", 2, "\n}"),
    ("method M() {\n  while NEST == 1", "dafny-bodyless-loop", 2, "\n}"),
    ("method M() {\n  while x > 0\n    invariant NEST == 1", "dafny-bodyless-loop", 2, "\n}"),
    ("method M() {\n  for i := NEST to 3", "dafny-bodyless-loop", 2, "\n}"),
    ("method M() {\n  for i := 0 to NEST", "dafny-bodyless-loop", 2, "\n}"),
    (
        "lemma L() {\n  forall i: int | NEST == i\n    ensures false",
        "dafny-bodyless-forall",
        2,
        "\n}",
    ),
    ("lemma L() {\n  forall i: int\n    ensures NEST == i", "dafny-bodyless-forall", 2, "\n}"),
]


@pytest.mark.parametrize("depth", DEPTHS)
@pytest.mark.parametrize(("opening", "closing"), ["()", "[]", "{}"])
def test_deep_nesting_fails_closed(depth: int, opening: str, closing: str) -> None:
    limit = sys.getrecursionlimit()
    nest = opening * depth + "1" + closing * depth
    for header, rule, line, close in NESTED_HEADERS:
        head = header.replace("NEST", nest)
        # Without a body, and with an expression in braces, it is always reported.
        assert (rule, line) in bodyless(f"{head}{close}\n"), (depth, header)
        assert (rule, line) in bodyless(f"{head} {{1}}{close}\n"), (depth, header)
        assert (rule, line) in bodyless(f"{head} {{{nest}}}{close}\n"), (depth, header)
        with_body = bodyless(f"{head}\n{{ K(); }}{close}\n")
        if depth <= 200:
            assert with_body == [], (depth, header)
        elif depth >= 5000:
            # Too deep to read: reported although a body follows.
            assert (rule, line) in with_body, (depth, header)
    # In a body. A brace that holds only the nesting is an expression.
    for prefix in ["lemma L() ensures false", "lemma L() ensures false decreases K();"]:
        assert bodyless(f"{prefix} {{{nest}}}") == [("dafny-bodyless-proof", 1)], depth
        statement = bodyless(f"{prefix} {{ x := {nest}; }}")
        if depth <= 200:
            assert statement == [], depth
        elif depth >= 5000:
            assert statement == [("dafny-bodyless-proof", 1)], depth
    loop = f"method M() {{\n  while x > 0 {{{nest}}}\n}}\n"
    assert ("dafny-bodyless-loop", 2) in bodyless(loop), depth
    quantified = f"lemma L() {{\n  forall i: int ensures false {{{nest}}}\n}}\n"
    assert ("dafny-bodyless-forall", 2) in bodyless(quantified), depth
    # Unbalanced nesting and nesting in an attribute are never a way out.
    assert bodyless(f"lemma L() ensures false {opening * depth}") == [("dafny-bodyless-proof", 1)]
    assert bodyless(f"@A({nest}) lemma L() ensures false") == [("dafny-bodyless-proof", 1)]
    assert bodyless(f"lemma L() {{:a {nest}}} ensures false") == [("dafny-bodyless-proof", 1)]
    assert sys.getrecursionlimit() == limit


def test_reported_deep_nesting_reproduction() -> None:
    source = "lemma L() ensures false decreases K(); {" + "(" * 250 + "1" + ")" * 250 + "}"
    assert findings(source) == [("dafny-bodyless-proof", 1)]
    assert not dafny_vacuity.statement_block("{" + "(" * 250 + "1" + ")" * 250 + "}")
    for depth in DEPTHS:
        block = "{" + "(" * depth + "1" + ")" * depth + "}"
        assert not dafny_vacuity.statement_block(block), depth


@pytest.mark.parametrize("statement", ["assert a; ", "var x := 1; ", "reveal P(); ", "K(); "])
def test_long_bodies_are_read(statement: str) -> None:
    # A long proof is one long chain for the parser and must not be unreadable.
    for count in [100, 1000, 3000]:
        head = "lemma L() ensures false decreases K(); {" + statement * count
        assert bodyless(head + "}") == [], count
        assert bodyless(head + "if c { K(); } }") == [], count
        assert bodyless(head + "match b { case true => {} case false => {} } }") == [], count
        assert bodyless(head + "x }") == [("dafny-bodyless-proof", 1)], count


MATCH_OF_BLOCKS = "match b { case true => {} case false => {} }"
# What may precede a `match` statement in a body.
BEFORE_MATCH = [
    "assert {1} == {1};",
    "assert {1} == {1} by { K(); }",
    "match b { case _ => {} };",
    "",
    "assert true;",
    "assert P(b) by { K(); }",
    "assume {:axiom} true;",
    "expect true;",
    "reveal P();",
    "calc { 1; == { K(); } 1; }",
    "var x := b;",
    "ghost var x := b;",
    "var x :| P(x);",
    "var x := 1; var y := 2;",
    "var s := {1};",
    "var s := {}; assert s == {};",
    "x := {1, 2};",
    "assert P(b) by { K(); } assert s == {};",
    "assert {:focus} P(b) by { K(); }",
    "calc { 1; } calc { 2; }",
    "K({1});",
    "K();",
    "a.K(x);",
    "K@L();",
    "x := 1;",
    "x := K();",
    "x, y := 1, 2;",
    "a[0] := 1;",
    "this.f := 1;",
    "x :| P(x);",
    "label A:",
    "label A: assert true; label B:",
    "if b {}",
    "if b { K(); } else { }",
    "while x > 0 { x := x - 1; }",
    "forall z | P(z) ensures Q(z) { K(); }",
    "{ K(); }",
    "{ }",
    f"{MATCH_OF_BLOCKS}",
    "return;",
    "assert true; K(); var x := 1; x := 2; if b {}",
]
AFTER_MATCH = ["", "assert true;", "K();", "x := 1;", "if b {}", "{ }", "return;", MATCH_OF_BLOCKS]
MATCH_FORMS = [
    MATCH_OF_BLOCKS,
    "match b case true => {} case false => {}",
    "match b { case true => { K(); } case false => }",
    "match (a, b) { case (x, y) => {} }",
    "match b { case true => { assert true; match b { case _ => {} } } case false => {} }",
]


@pytest.mark.parametrize("before", BEFORE_MATCH)
def test_match_statement_at_any_statement_start(before: str) -> None:
    for match in MATCH_FORMS:
        for after in AFTER_MATCH:
            if after and "{" not in match.split("case")[0] and match.startswith("match b case"):
                continue  # Without braces the last arm takes what follows.
            body = f"{{ {before} {match} {after} }}"
            assert dafny_vacuity.statement_block(body), body
            for header, _rule, _line, close in BLOCK_HEADERS:
                assert bodyless(f"{header}{body}\n{close}") == [], (header, body)


# What is no statement, so that a block that continues with a `match` of empty
# blocks stays an expression in braces.
NOT_STATEMENTS = [
    "match b { case _ => 1 };",
    "match b { case _ => {} }, K();",
    "match b { case A => {} case B => 1 };",
    "match b { case _ => {} } + K();",
    "1;",
    "x;",
    "(K());",
    "!K();",
    "a + b;",
    "if c then {} else K();",
    "forall z :: K();",
    "x == var y := 1;",
    "-x := 1;",
    "set z | P(z);",
    "old(x);",
    "{1};",
]


@pytest.mark.parametrize("before", NOT_STATEMENTS)
def test_expression_before_a_match_is_not_a_body(before: str) -> None:
    for prefix in ["", "assert true; ", "K(); "]:
        body = f"{{ {prefix}{before} {MATCH_OF_BLOCKS} }}"
        assert not dafny_vacuity.statement_block(body), body
        for header, rule, line, close in BLOCK_HEADERS:
            assert (rule, line) in findings(f"{header}{body}\n{close}"), (header, body)


@pytest.mark.parametrize(
    "body",
    [
        "{ assert true; match b { case true => {1} case false => {} } }",
        "{ assert true; match b { case true => 1 case false => 2 } }",
        "{ assert true; match b { case true => {} case false => {} } + 1 }",
        "{ assert true; match b { case true => {} case false => {} }, 1 }",
        "{ assert true; { } }",
        "{ K(); match b { case true => K(); match b { case true => {} } case false => {} } }",
        "{ var x := match b { case true => {} case false => {} }; x }",
        "{ (match b { case true => {} case false => {} }) }",
        "{ x + match b { case true => {} case false => {} } }",
        "{ if c then 1 else match b { case true => {} case false => {} } }",
    ],
)
def test_match_that_is_no_statement_is_not_a_body(body: str) -> None:
    assert not dafny_vacuity.statement_block(body), body
    for header, rule, line, close in BLOCK_HEADERS:
        assert (rule, line) in findings(f"{header}{body}\n{close}"), (header, body)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # A state label directly after a name is part of the call.
        ("function F(): int ensures false decreases K@L(); {1}", [("dafny-bodyless-proof", 1)]),
        ("function F(): int ensures false decreases K(); {1}", [("dafny-bodyless-proof", 1)]),
        (
            "twostate lemma K() {}\n"
            "lemma Test(n: nat) { label L: assert true; for i := K@L(); n to n {} }",
            [],
        ),
        ("twostate lemma T(c: C) ensures old@L(c.x) == 1 {}", []),
        ("twostate lemma T(c: C) ensures unchanged@L(c) && fresh@L(c) {}", []),
        ("twostate lemma T(c: C) ensures old @L(c.x) == 1 {}", []),
        ("twostate lemma T(c: C) ensures c.F@L(1) == K<int>@L(2) {}", []),
        (
            "twostate lemma T(c: C) ensures K@L() {}\nlemma G() ensures false",
            [("dafny-bodyless-proof", 2)],
        ),
        ("twostate lemma T(c: C) ensures K@L()\nlemma G() {}", [("dafny-bodyless-proof", 1)]),
        ("twostate lemma T(c: C) ensures K@L(); {1}", [("dafny-bodyless-proof", 1)]),
        ("twostate lemma T(c: C) ensures old@L(x); {1}", [("dafny-bodyless-proof", 1)]),
        ("twostate lemma T(c: C) ensures K@L(); { K@L(); }", []),
        # The name after a label is still checked as an attribute name.
        ("lemma A() ensures K@Axiom() {}", [("dafny-axiom", 1)]),
        ("lemma A() ensures K@Verify(false) {}", [("dafny-verify-false", 1)]),
        ("lemma A() ensures K@L(assume false; true) {}", [("dafny-assume-false", 1)]),
        # An `@` after whitespace, a bracket or a literal starts an attribute.
        (
            "lemma A() ensures P(x)\n@Axiom lemma B() ensures false {}",
            [("dafny-bodyless-proof", 1), ("dafny-axiom", 2)],
        ),
        (
            "lemma A() ensures x\n@Verify(false) lemma B() ensures false {}",
            [("dafny-bodyless-proof", 1), ("dafny-verify-false", 2)],
        ),
        (
            "lemma A() ensures P(x) @Axiom lemma B() ensures false",
            [("dafny-axiom", 1), ("dafny-bodyless-proof", 1), ("dafny-bodyless-proof", 1)],
        ),
        (
            "lemma A() ensures x @Verify(false) lemma B() ensures false",
            [("dafny-verify-false", 1), ("dafny-bodyless-proof", 1), ("dafny-bodyless-proof", 1)],
        ),
        (
            "lemma A() ensures P(x)@Axiom lemma B() ensures false",
            [("dafny-axiom", 1), ("dafny-bodyless-proof", 1), ("dafny-bodyless-proof", 1)],
        ),
        (
            "lemma A() ensures 1@Verify(false) lemma B() ensures false",
            [("dafny-verify-false", 1), ("dafny-bodyless-proof", 1), ("dafny-bodyless-proof", 1)],
        ),
        ("lemma A() {}\n@Verify(false) lemma L() {}", [("dafny-verify-false", 2)]),
        ("@Axiom lemma L() ensures false", [("dafny-axiom", 1), ("dafny-bodyless-proof", 1)]),
        # Without arguments it is no state label, and a keyword takes none.
        (
            "lemma A() ensures x@Axiom lemma B() ensures false",
            [("dafny-axiom", 1), ("dafny-bodyless-proof", 1), ("dafny-bodyless-proof", 1)],
        ),
        (
            "lemma A() ensures true@L(x) lemma B() ensures false",
            [("dafny-bodyless-proof", 1), ("dafny-ensures-true", 1), ("dafny-bodyless-proof", 1)],
        ),
    ],
)
def test_state_labels_and_attributes(source: str, expected: list[tuple[str, int]]) -> None:
    assert findings(source) == expected


@pytest.mark.parametrize("depth", [250, 3000, 20000])
def test_local_nesting_budget(depth: int) -> None:
    nested = "(" * depth + "1" + ")" * depth
    head = "lemma L() ensures false "
    missing = [("dafny-bodyless-proof", 1)]
    limit = sys.getrecursionlimit()
    with patch.object(sys, "setrecursionlimit", side_effect=AssertionError):
        assert bodyless(head + "{" + nested + "}") == missing
        assert bodyless(head + "decreases " + nested + " {}") == ([] if depth == 250 else missing)
        assert bodyless(head + "{ " + "assert true; " * depth + "}") == []
        assert bodyless(head + "{ " + "| " * depth + "1" + " |" * depth + " }") == missing
    assert sys.getrecursionlimit() == limit


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("method M() { { :- F(); while false } }", "bodyless-loop"),
        ("method M() { { :- F(); forall i: int ensures i == i } }", "bodyless-forall"),
        ("method M() { { :- F(); while true decreases * {} } }", "decreases-star"),
        ("lemma L() ensures (true) {}", "ensures-true"),
        ("lemma L() ensures true && true {}", "ensures-true"),
        ("lemma L() ensures Triv: true {}", "ensures-true"),
        ("@VerifyOnly lemma L() {}", "only"),
        ("type T = x: int | x > 0 witness *\nfunction F(): T", "witness-star"),
        ("module M refines Base { ... }", "refinement-elision"),
        ("module M refines Base { lemma L ... { ...; } }", "refinement-elision"),
    ],
)
def test_checked_proof_policy(source: str, rule: str) -> None:
    assert ("dafny-" + rule, 1) in findings(source)


@pytest.mark.parametrize(
    "source",
    [
        "lemma L(x: int) requires P(x) ensures true ==> P(x) {}",
        "lemma L(x: bool) requires x ensures x == true {}",
        "lemma L(x: bool) requires x ensures (true && x) {}",
        "lemma L() ensures forall i: int {:trigger P(i)} :: P(i) ==> P(i) {}",
        "type T = x: int | x >= 0 witness 0",
        "module M refines Base { method M ... { ...; } }",
        "module R refines Base { method M(x: int) returns (y: int) { ...; } }",
        "module R refines Base { class C { constructor ... { ...; } } }",
        "module R refines Base { class C { constructor Init ... { ...; } } }",
    ],
)
def test_checked_proof_controls(source: str) -> None:
    assert findings(source) == []
