"""Grammar-driven fuzz test of the Dafny missing-body scan.

A seeded generator builds well-formed expressions up to a fixed depth from the
constructs that the header parser must follow: lambdas with ``requires`` and
``reads`` specifications, ``match`` inside ``if``, chains of ``var`` lets,
statement expressions, quantifiers, comprehensions and displays. Each
expression is spliced into a declaration, ``forall`` statement or loop header:

* Without a body the header must ALWAYS be reported, whatever the expression.
  A ``forall`` nested in the expression may be reported in addition: after a
  ``;`` in a method-like body it is read as a statement, and the clause that
  follows the spliced expression then looks like its own.
* With a real body the header must be clean, except for the documented
  fail-closed forms in ``EXCEPTIONS``, which must be reported.

The generator only writes forms whose reading does not depend on the choices
listed in the ``dafny_vacuity`` module docstring: a comprehension without a
term is parenthesized, and the bitwise ``|`` is not used.
"""

import random
from collections import Counter
from typing import NamedTuple

from shadow_stack import dafny_vacuity
from shadow_stack.dafny_expr import parse_expression

SEED = 20260607
CASES = 5400
PARSE_CASES = 1500
MAX_DEPTH = 4

# The explicit list of fail-closed exceptions: (header position, expression
# property) pairs for which a header WITH a real body is still reported.
#
# "open-statement": the expression has, outside all brackets and outside any
# construct that delimits it, a statement expression `K(); e` whose `e` starts
# with a token that could also start a statement (a name, `(`, `if`, `var`,
# ...). In a clause of a loop or `forall` statement such a `;` ends the
# statement, because the next statement could otherwise supply a body. Write
# `(K(); e)` there. Declaration clauses, loop guards and `forall` ranges follow
# every such `;`, so they have no exception.
EXCEPTIONS = frozenset({("forall-clause", "open-statement"), ("loop-clause", "open-statement")})

# Tokens that start an expression and can never start a statement.
EXPRESSION_ONLY = {"true", "false", "null", "fresh", "unchanged", "allocated", "exists"} | {
    "!",
    "-",
    "|",
}

Hits = list[tuple[str, int]]


class Expr(NamedTuple):
    text: str
    # Usable as the left operand of an operator or before a suffix.
    closed: bool = False
    # None, or how the scan treats the `;` of a trailing, undelimited `K(); e`:
    # "expression" if it always continues, "statement" if it can end a statement.
    open: str | None = None


ATOMS = [
    "x",
    "y'",
    "b",
    "0",
    "1.5",
    "true",
    "false",
    "null",
    '"s"',
    "'c'",
    "c.f",
    "c.reads",
    "this.requires",
    "P(x)",
    "F(x, 1)",
    "G<int>(x)",
    "a[0]",
    "a[1..]",
    "a[..x]",
    "a[0 := 1]",
    "|s|",
    "|set z | P(z)|",
    "{}",
    "{1, 2}",
    "[x]",
    "iset{}",
    "multiset{1, 1}",
    "map[1 := 2]",
    "old(x)",
    "fresh(c)",
    "t.0",
    "d.(f := 1)",
    "(x, y)",
    "(x as int)",
    "(x is T<A, B>)",
    "seq(3, i => i)",
    "(set z | P(z))",
    "least",
    "to",
]
LOGICAL = ["<==>", "==>", "<==", "&&", "||", "==", "!=", "<", "<=", ">", ">=", "in", "!in", "!!"]
BINARY = [*LOGICAL, "+", "-", "*", "/", "%"]


def first_token(text: str) -> dafny_vacuity.Token:
    return dafny_vacuity.lex(text)[0]


def starts_only_expression(text: str) -> bool:
    token = first_token(text)
    return token.kind == "literal" or token.text[0].isdigit() or token.text in EXPRESSION_ONLY


class Generator:
    def __init__(self, seed: int) -> None:
        self.random = random.Random(seed)
        self.kinds: Counter[str] = Counter()

    def closed(self, depth: int) -> Expr:
        """An expression that can be an operand anywhere."""
        e = self.expression(depth)
        return e if e.closed else Expr(f"({e.text})", True)

    def inner(self, depth: int) -> Expr:
        """An expression for a position that something other than `;` must end."""
        e = self.expression(depth)
        return Expr(f"({e.text})", True) if e.open else e

    def spec(self, depth: int) -> str:
        """A lambda specification: no unparenthesized lambda or statement."""
        text = self.closed(depth).text
        if self.random.random() < 0.5:
            text += f" {self.random.choice(BINARY)} {self.closed(depth).text}"
        return text

    def expression(self, depth: int) -> Expr:
        pick = self.random
        if depth <= 0 or pick.random() < 0.12:
            return Expr(pick.choice(ATOMS), True)
        d = depth - 1
        kind = pick.choice(
            [
                "binary",
                "unary",
                "parens",
                "call",
                "if",
                "match-in-if",
                "match",
                "match-cases",
                "let",
                "let-chain",
                "quantifier",
                "comprehension",
                "lambda",
                "lambda-spec",
                "assert",
                "assert-by",
                "expect",
                "reveal",
                "calc",
                "call-statement",
                "cardinality",
                "display",
            ]
        )
        self.kinds[kind] += 1
        if kind == "binary":
            right = self.expression(d)
            return Expr(
                f"{self.closed(d).text} {pick.choice(BINARY)} {right.text}", open=right.open
            )
        if kind == "unary":
            return Expr(f"{pick.choice(['!', '-'])}{self.closed(d).text}", True)
        if kind == "parens":
            return Expr(f"({self.expression(d).text})", True)
        if kind == "call":
            return Expr(f"F({self.expression(d).text}, {self.expression(d).text})", True)
        if kind == "if":
            tail = self.expression(d)
            text = f"if {self.expression(d).text} then {self.expression(d).text} else {tail.text}"
            return Expr(text, open=tail.open)
        if kind == "match-in-if":
            tail = self.expression(d)
            block = f"match x {{ case _ => {self.expression(d).text} }}"
            return Expr(f"if {self.inner(d).text} then {block} else {tail.text}", open=tail.open)
        if kind == "match":
            cases = f"case A => {self.expression(d).text} case B(z) => {self.expression(d).text}"
            return Expr(f"match {self.closed(d).text} {{ {cases} }}", True)
        if kind == "match-cases":
            tail = self.expression(d)
            text = (
                f"match {self.closed(d).text} case A => {self.inner(d).text} case _ => {tail.text}"
            )
            return Expr(text, open=tail.open)
        if kind == "let":
            tail = self.expression(d)
            binding = pick.choice(["var v :=", "ghost var v :=", "var v: int :=", "var (v, w) :="])
            binding = pick.choice([binding, binding, "var v :|", "var v :-"])
            return Expr(f"{binding} {self.inner(d).text}; {tail.text}", open=tail.open)
        if kind == "let-chain":
            tail = self.expression(d)
            lets = "".join(f"var v{n} := {self.inner(d).text}; " for n in range(pick.randint(2, 3)))
            return Expr(lets + tail.text, open=tail.open)
        if kind == "quantifier":
            tail = self.expression(d)
            head = pick.choice(["forall z ::", "exists z: int ::", "forall z, w | {} ::"])
            head = head.replace("{}", self.inner(d).text)
            return Expr(f"{head} {tail.text}", open=tail.open)
        if kind == "comprehension":
            tail = self.expression(d)
            head = pick.choice(["set z | {} ::", "map z: int | {} ::", "iset z | {} ::"])
            head = head.replace("{}", self.inner(d).text)
            return Expr(f"{head} {tail.text}", open=tail.open)
        if kind == "lambda":
            tail = self.expression(d)
            head = pick.choice(["z =>", "(z) =>", "(z: int, w: T<A>) =>", "() =>"])
            return Expr(f"{head} {tail.text}", open=tail.open)
        if kind == "lambda-spec":
            tail = self.expression(d)
            specs = [
                pick.choice([f"requires {self.spec(d)}", f"reads {self.spec(d)}", "reads *"])
                for _ in range(pick.randint(1, 2))
            ]
            return Expr(f"(z: int) {' '.join(specs)} => {tail.text}", open=tail.open)
        if kind in {"assert", "expect"}:
            tail = self.expression(d)
            return Expr(f"{kind} {self.inner(d).text}; {tail.text}", open=tail.open)
        if kind == "assert-by":
            tail = self.expression(d)
            return Expr(f"assert {self.inner(d).text} by {{ K(); }} {tail.text}", open=tail.open)
        if kind == "reveal":
            tail = self.expression(d)
            return Expr(f"reveal P(); {tail.text}", open=tail.open)
        if kind == "calc":
            tail = self.expression(d)
            return Expr(f"calc {{ 1; == {{ K(); }} 1; }} {tail.text}", open=tail.open)
        if kind == "call-statement":
            tail = self.expression(d)
            follows = starts_only_expression(tail.text) and tail.open != "statement"
            return Expr(f"K(); {tail.text}", open="expression" if follows else "statement")
        if kind == "cardinality":
            # Adjacent bars would be the `||` operator.
            text = self.closed(d).text
            return Expr(f"|({text})|" if "|" in {text[0], text[-1]} else f"|{text}|", True)
        items = f"{self.expression(d).text}, {self.expression(d).text}"
        return Expr(pick.choice([f"[{items}]", f"{{{items}}}", f"({items})"]), True)


# Header position -> (text before the expression, text after it up to the last
# clause, rule, line, ends without a body, end with a real body).
POSITIONS: dict[str, tuple[str, str, str, int, list[str], str]] = {
    "declaration-requires": (
        "lemma L()\n  requires ",
        "\n  ensures false",
        "dafny-bodyless-proof",
        1,
        ["", "\n", "\nlemma G() { }\n"],
        "\n{ }\nlemma G() { }\n",
    ),
    "declaration-ensures": (
        "function F(x: int): int\n  ensures ",
        "\n  ensures false",
        "dafny-bodyless-proof",
        1,
        ["", "\nmethod G() { }\n"],
        "\n{ 1 }\n",
    ),
    "forall-range": (
        "lemma L() {\n  forall i: int | ",
        "\n    ensures false",
        "dafny-bodyless-forall",
        2,
        ["\n}\n", "\n  K();\n}\n"],
        "\n  { K(); }\n  K();\n}\n",
    ),
    "forall-clause": (
        "lemma L() {\n  forall i: int | i > 0\n    ensures ",
        "\n    ensures false",
        "dafny-bodyless-forall",
        2,
        ["\n}\n", "\n  K();\n}\n"],
        "\n  { }\n}\n",
    ),
    "loop-guard": (
        "method M() {\n  while ",
        "\n    invariant 1 == 1",
        "dafny-bodyless-loop",
        2,
        ["\n}\n", "\n  K();\n}\n"],
        "\n  { K(); }\n}\n",
    ),
    "loop-clause": (
        "method M() {\n  while x > 0\n    invariant ",
        "\n    decreases x",
        "dafny-bodyless-loop",
        2,
        ["\n}\n", "\n  x := 1;\n}\n"],
        "\n  { x := x - 1; }\n}\n",
    ),
}


def missing_bodies(source: str) -> Hits:
    return [
        (str(rule), line)
        for rule, line in dafny_vacuity.scan(source)
        if str(rule).startswith("dafny-bodyless")
    ]


def test_generated_expressions_parse_to_their_end() -> None:
    generator = Generator(SEED)
    for _ in range(PARSE_CASES):
        text = generator.expression(MAX_DEPTH).text
        tokens = dafny_vacuity.lex(f"({text}) ensures")
        assert parse_expression(tokens, 0) == len(tokens) - 1, text


def test_grammar_fuzz() -> None:
    generator = Generator(SEED + 1)
    names = sorted(POSITIONS)
    hidden: list[str] = []
    unexpected: list[str] = []
    exceptions = 0
    for case in range(CASES):
        position = names[case % len(names)]
        before, after, rule, line, ends, body = POSITIONS[position]
        e = generator.expression(MAX_DEPTH)
        header = before + e.text + after
        flagged = [(rule, line)]
        # A `forall` nested in the expression may be reported as well, never instead.
        end = ends[case // len(names) % len(ends)]
        if flagged[0] not in missing_bodies(header + end):
            hidden.append(header + end)
        excepted = e.open == "statement" and (position, "open-statement") in EXCEPTIONS
        exceptions += excepted
        if missing_bodies(header + body) != (flagged if excepted else []):
            unexpected.append(header + body)
    assert not hidden, f"{len(hidden)} missing bodies hidden, first:\n{hidden[0]}"
    assert not unexpected, f"{len(unexpected)} real bodies misjudged, first:\n{unexpected[0]}"
    # The corpus really exercises the constructs and the exceptions stay rare.
    assert CASES >= 5000
    assert min(generator.kinds.values()) >= 200, generator.kinds
    assert 0 < exceptions < CASES // 20, exceptions
