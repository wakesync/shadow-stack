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


@pytest.mark.parametrize(
    "declaration",
    [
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
    ],
)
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


@pytest.mark.parametrize(
    "source",
    [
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
        "lemma L() ensures false ensures iset{} == iset{}\nlemma Next() {}",
    ],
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
