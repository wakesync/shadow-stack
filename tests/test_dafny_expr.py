"""Unit tests for the Dafny expression parser: where does an expression end?"""

import pytest

from shadow_stack.dafny_expr import ParseError, Parser, parse_expression
from shadow_stack.dafny_vacuity import lex


def rest(source: str) -> str:
    """Parse the expression that starts `source` and return the unparsed tokens."""
    tokens = lex(source)
    return " ".join(t.text for t in tokens[parse_expression(tokens, 0) :])


COMPLETE = [
    "1",
    "1.5",
    "0x1F",
    "'c'",
    '"s" + @"v"',
    "true",
    "null",
    "this.f",
    "x'",
    "Cons?",
    "a.b.c",
    "t.0",
    "f(x, y)",
    "f(x := 1, y := 2)",
    "F<int>(x)",
    "M.F<int, seq<bool>>(x).g",
    "a[i]",
    "a[i, j]",
    "a[i..j]",
    "a[..j]",
    "a[i..]",
    "a[..]",
    "a[i := v]",
    "m[k := v][k]",
    "-x",
    "!b",
    "!!b",
    "- -x",
    "a <==> b",
    "a ==> b ==> c",
    "a <== b",
    "a && b || c",
    "&& a && b",
    "|| a || b",
    "a !! b",
    "a == b != c",
    "0 <= i < n",
    "a > b >= c",
    "x in s",
    "x !in s",
    "a + b - c * d / e % f",
    "a & b | c ^ d",
    "a << 2 >> 1",
    "x as int",
    "x as bv8 + 1",
    "x is T<A, B>",
    "x is M.T",
    "f as int -> int",
    "old(x)",
    "old@L(x)",
    "fresh(x)",
    "fresh@L(x)",
    "allocated(x)",
    "unchanged(x, y`f)",
    "unchanged@L(this)",
    "if a then b else c",
    "if a then b else if c then d else e",
    "if a then K(); b else c",
    "if y :| P(y) then y else 0",
    "if y: int, z :| y > z then y else z",
    "if y {:trigger P(y)} :| P(y) then K(); y else 0",
    "z requires z > 0 => z",
    "z reads {} => z",
    "z requires P(z) reads * requires Q(z) => z + 1",
    "var f := z requires z > 0 => z; f(1)",
    "var s := set i: int | 0 <= i < 3; s == {0, 1, 2}",
    "var s := iset i | P(i); var t := set j | j in s; t",
    "var s := if b then {} else set i | P(i); s",
    "var s := (set i | K(); P(i)); s",
    "assert s == set i | P(i); true",
    "match x { case A => 1 case B(y) => y }",
    "match x { case (a, b) => a + b }",
    "match x { }",
    "match x case A => 1 case B(y) => y",
    "var x := 1; x + 1",
    "var x, y := 1, 2; x + y",
    "var (a, b) := p; a",
    "var x: set<int> := {}; x",
    "ghost var x := 1; x",
    "var x :| x in s; x",
    "var x :- F(); x",
    ":- F(); 1",
    "forall x :: P(x)",
    "forall x: int, y: int :: x == y",
    "forall x | P(x) :: Q(x)",
    "forall x: int {:trigger P(x)} | P(x) :: Q(x)",
    "forall x <- s | P(x), y <- t :: Q(x, y)",
    "forall x | forall y :: R(x, y) :: Q(x)",
    "exists x | P(x) :: Q(x)",
    "set x | P(x)",
    "set x: int | P(x) :: x + 1",
    "iset x | P(x)",
    "|set x | P(x)|",
    "|set x | P(x) :: f(x)| + 1",
    "map x | P(x) :: x + 1",
    "map x | P(x) :: f(x) := g(x)",
    "imap x :: x",
    "[1, 2, 3]",
    "[]",
    "{1, 2}",
    "{}",
    "iset{1}",
    "multiset{1, 1}",
    "multiset(s)",
    "map[1 := 2, 3 := 4]",
    "map[]",
    "seq(n, i => i * 2)",
    "seq(n, (i: int) requires 0 <= i => a[i])",
    "x => x + 1",
    "(x) => x",
    "(x, y) => x + y",
    "(x: int) => x",
    "() => 1",
    "(x: int) requires x >= 0 => x",
    "(x: int) reads {} => {x}",
    "(x: int) reads * => x",
    "(x: int) requires P(x) reads a requires Q(x) => x",
    "(x: int) requires (y => y)(x) => x",
    "(f: int -> int, s: seq<int>) => f(s[0])",
    "assert p; e",
    "assert L: p; e",
    "assert {:split_here} p; e",
    "assert p by { K(); } e",
    "assume p; e",
    "expect p; e",
    'expect p, "message"; e',
    "reveal F(); e",
    "reveal F(), G; e",
    "calc { a; == b; } e",
    "calc ==> { a; b; } e",
    "(K(); e)",
    "(K(); assert p; var x := 1; x)",
    "|s|",
    "|s| + |t|",
    "| |s| - |t| |",
    "(a, b)",
    "()",
    "(ghost a, b)",
    "(a | b)",
    "|(a | b)|",
    "d.(f := v)",
    "d.(f := v, g := w).f",
    "P#[k](x)",
    "a ==#[k] b",
    "...",
    "least + greatest + to + downto",
    "x.requires.ensures",
    "if i == 0 then match i { case _ => true } else var f := (x: int) requires x >= 0 => x; f(1) == 1",
    "if i == 0 then match i { case _ => true } else var f := (x: int) reads {} => {x}; f(1) == {1}",
    "var f := if b then (x: int) requires x >= 0 => x else (x: int) => 0; f(1) >= 0",
]


@pytest.mark.parametrize("source", COMPLETE)
def test_complete_expressions(source: str) -> None:
    assert rest(source) == ""


@pytest.mark.parametrize("source", COMPLETE)
@pytest.mark.parametrize("tail", ["ensures false", "{ }", "lemma K ( ) { }", "}", ""])
def test_expression_ends_before_the_rest_of_a_header(source: str, tail: str) -> None:
    assert rest(f"{source}\n{tail}") == tail


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("x { }", "{ }"),
        ("f(x) { y }", "{ y }"),
        ("x == y requires z", "requires z"),
        ("x; y", "; y"),
        ("K(); y", "; y"),
        ("x, y", ", y"),
        ("x :: y", ":: y"),
        ("x := y", ":= y"),
        ("x then y", "then y"),
        ("|x| | y", ""),
        ("F<T> { }", ""),
        ("x as T<A> { }", "{ }"),
        ("x is T { }", "{ }"),
        ("set x | P(x) { }", "{ }"),
        ("x in s { }", "{ }"),
        ("(x) => x { }", "{ }"),
        ("(x) requires y { }", "requires y { }"),
        ("(x) requires => x", "requires => x"),
        ("var x: T := 1; x requires y", "requires y"),
        ("if a then b else c { }", "{ }"),
        ("match x { case A => 1 } { }", "{ }"),
        ("var x := 1; x { }", "{ }"),
        ("assert p; e { }", "{ }"),
        ("1 method M()", "method M ( )"),
        ("a.method", ""),
        ("a decreases b", "decreases b"),
        # Without an arrow the word after a name is a header clause.
        ("z requires => z", "requires => z"),
        ("z reads * z", "reads * z"),
        ("z requires z > 0 ensures z", "requires z > 0 ensures z"),
        # A reserved word is never a lambda parameter or a bound variable.
        ("false reads z => z", "reads z => z"),
        ("this requires z => z", "requires z => z"),
        # A range under a `var` leaves the `;` of the let alone.
        ("var s := set i | P(i); s ensures b", "ensures b"),
    ],
)
def test_end_index(source: str, expected: str) -> None:
    assert rest(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "",
        "+",
        "a +",
        "a + requires",
        "requires",
        "lemma",
        "(a",
        "(a b)",
        "[a b]",
        "a.",
        "a as",
        "a is 1",
        "if a then b",
        "if y :| then b else c",
        "if y : :| P(y) then b else c",
        "var s := set i | P(i) s",
        "if a b else c",
        "match x { y }",
        "match x { case A }",
        "var x; y",
        "var x := 1",
        "var := 1; x",
        "forall x",
        "forall :: x",
        "exists x | P(x)",
        "map x | P(x)",
        "assert p",
        "assert p e",
        "assume p",
        "reveal F()",
        "calc e",
        "|s",
        "|s + ",
        "*",
        "new C",
        "x => ",
        "else",
        "then",
        "((((x)))",
    ],
)
def test_parse_errors(source: str) -> None:
    with pytest.raises(ParseError):
        rest(source)


def test_deep_nesting_is_a_parse_error_or_parses() -> None:
    depth = 20000
    tokens = lex("(" * depth + "x" + ")" * depth)
    try:
        assert parse_expression(tokens, 0) == len(tokens)
    except ParseError as error:
        assert "nested" in str(error)


@pytest.mark.parametrize(
    ("source", "tail"),
    [
        ("K@L() ensures", "ensures"),
        ("a.K@L(x) == old@L(y) {", "{"),
        ("K<int>@L(x) + 1 ensures", "ensures"),
        ("unchanged@L(c) && fresh@L(c) decreases", "decreases"),
        ("F<int, bool>@L(x).g {", "{"),
    ],
)
def test_state_labels_end_with_their_call(source: str, tail: str) -> None:
    assert rest(source) == tail


def test_start_index_and_attribute_free_streams() -> None:
    tokens = lex("ensures old(x) == y invariant z")
    assert parse_expression(tokens, 1) == 7
    assert parse_expression(tokens, 8) == 9
    # The scanner strips `@L(...)` labels as attributes, leaving a bare word.
    assert rest("old == fresh") == ""


@pytest.mark.parametrize(
    ("source", "call"),
    [
        ("K();", True),
        ("a.K(x);", True),
        ("K<int>(x);", True),
        ("F(1)(2);", True),
        ("a[0](1);", True),
        ("(f)(x);", True),
        ("P#[k](x);", True),
        ("z => K();", True),
        ("forall z :: K();", True),
        ("if b then 1 else K();", True),
        ("var v := 1; K();", True),
        ("x > K();", False),
        ("(K());", False),
        ("!K();", False),
        ("K() as int;", False),
        ("K().f;", False),
        ("a[K()];", False),
        ("x;", False),
        ("old(x);", False),
        ("fresh(x);", False),
        ("unchanged(x);", False),
        ("K@L();", True),
        ("a.K@L(x);", True),
        ("K<int>@L();", True),
        ("old@L(x);", False),
        ("fresh@L(x);", False),
        ("unchanged@L(x);", False),
        ("old@L(x).K();", True),
        ("old@L(x).K@M();", True),
        ("K@L().f;", False),
        (
            "F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(F(x))))))))))))))))))))))))))))));",
            True,
        ),
    ],
)
def test_expressions_that_are_exactly_a_call(source: str, call: bool) -> None:
    tokens = lex(source)
    parser = Parser(tokens)
    end = parser.expression(0)
    assert end == len(tokens) - 1
    assert (end in parser.calls) == call
