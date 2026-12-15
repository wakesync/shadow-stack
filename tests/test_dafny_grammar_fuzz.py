"""Grammar-driven fuzz test of the Dafny missing-body scan.

A seeded generator builds well-formed expressions up to a fixed depth from the
constructs that the header parser must follow: lambdas with ``requires`` and
``reads`` specifications (with parenthesized parameters and with a single bare
parameter), ``match`` inside ``if``, binding guards (``if x :| P(x)``), chains
of ``var`` lets, comprehensions without a term under a let, statement
expressions (also ones whose value is a display), quantifiers with typed and
untyped bound variables, comprehensions, displays and the bitwise ``|``.

Each expression is spliced into every header position of ``POSITIONS``: every
clause kind of every declaration kind (lemma, method, function, predicate,
constructor, iterator, with ``ghost`` parameters, ``returns`` and ``yields``),
of ``while`` and ``for`` loops and of ``forall`` statements, the guards and
ranges of those statements, and the comma-separated ``reads``, ``modifies``
and ``decreases`` lists. Every clause is exercised both before another clause
and in TERMINAL position, where nothing but the body or the next declaration
follows the expression.

* Without a body the header must ALWAYS be reported, whatever the expression.
  A ``forall`` nested in the expression may be reported in addition: after a
  ``;`` in a method-like body it is read as a statement, and the clause that
  follows the spliced expression then looks like its own.
* With a real body the header must be clean, except for the documented
  fail-closed forms in ``EXCEPTIONS``, which must be reported.

The generator only writes forms whose reading does not depend on the choices
listed in the ``dafny_vacuity`` module docstring: a comprehension without a
term is parenthesized unless a ``var`` delimits it, the bitwise ``|`` is
parenthesized inside a range, and the start value of a ``for`` loop is
parenthesized when it is a statement expression. After a call the value of a
statement expression is never an empty brace, which is an empty body.

A second seeded test, ``test_deprecated_semicolon_fuzz``, ends every clause of
every header with the deprecated ``;``, after generated expressions and after
calls on every kind of receiver, and then puts a block of statements, an
expression in braces or nothing after it. It also writes unparenthesized
statement expressions as the start value of ``for`` loops. Its fail-closed
exceptions are listed in ``SEMICOLON_EXCEPTIONS``.
"""

import random
from collections import Counter
from typing import NamedTuple

from shadow_stack import dafny_vacuity
from shadow_stack.dafny_expr import parse_expression

SEED = 20260607
# Cases per header position. The corpus is `PER_POSITION * len(POSITIONS)`.
PER_POSITION = 40
PARSE_CASES = 1500
MAX_DEPTH = 4
# Stands for the bitwise `|` while an expression is built, so that the
# generator can tell it from the `|` of a range or a cardinality.
BITOR = "\x00"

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
#
# This is the complete list. In particular a declaration header of any kind
# has no exception: with a body it is clean in every position.
EXCEPTIONS = frozenset({("forall-clause", "open-statement"), ("loop-clause", "open-statement")})

# The fail-closed exceptions of the deprecated `;` that ends the LAST clause in
# front of a real body: (header position, what precedes the `;`) pairs that
# are still reported. Everywhere else such a header is clean.
#
# * In a clause of a `forall` statement no `;` is accepted before the body.
# * In a clause of a loop, and in a clause of a function or predicate (whose
#   body is an expression and cannot be told from a display), a `;` directly
#   after a call is not accepted before the body. Drop the `;`.
#
# This is the complete list. A lemma, method, constructor or iterator has no
# exception: any clause may end in `;`, also after a call.
SEMICOLON_EXCEPTIONS = frozenset(
    {("forall-clause", "any"), ("loop-clause", "call"), ("expression-body-clause", "call")}
)
# Cases per clause form in `test_deprecated_semicolon_fuzz`.
SEMICOLON_PER_FORM = 8
FOR_START_CASES = 150
# Calls on every kind of receiver. `@` is replaced by a generated expression.
RECEIVER_CALLS = [
    "K()",
    "c.K(@)",
    "a[@].K()",
    "(@).K()",
    "F(@).K()",
    "this.K()",
    "x.(f := @).g.K()",
    "d.(i := 1).K()",
    "old(@).K()",
    "K<int>(@)",
    "a.K<int, bool>(@)",
    "F<int>(x).K(@)",
    "F(@)(@)",
]
# Bodies that are blocks of statements, and braces that hold an expression.
STATEMENT_BODIES = [
    "{ }",
    "{}",
    "{ K(); }",
    "{ x := 1; }",
    "{ var s := {1}; assert s == {1}; }",
    "{ if x > 0 { K(); } else { } }",
    "{ assert P(x) by { K(); } }",
    "{ match x { case A => K(); case B => } }",
    "{ match x { case A => {} case B => {} } }",
    "{ forall z | P(z) ensures Q(z) { K(); } }",
    "{ calc { 1; == { K(); } 1; } }",
    "{ while x > 0 { x := x - 1; } }",
    "{ return; }",
    "{ ... }",
]
EXPRESSION_BODIES = [
    "{1}",
    "{x}",
    "{1, 2}",
    "{a + b}",
    "{{}}",
    "{K(); 1}",
    "{set z | P(z)}",
    "{set z | P(z) :: z}",
    "{map z | P(z) :: z}",
    "{if b then 1 else 2}",
    "{var v := 1; v}",
    "{match x { case _ => 1 }}",
]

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


def exposed_bar(text: str) -> bool:
    """Whether `text` has a bitwise `|` outside all brackets."""
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == BITOR and not depth:
            return True
    return False


def emit(text: str) -> str:
    return text.replace(BITOR, "|")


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

    def ranged(self, depth: int) -> Expr:
        """A range: `;` cannot continue it and `|` is not an operator in it."""
        e = self.expression(depth)
        return Expr(f"({e.text})", True) if e.open or exposed_bar(e.text) else e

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
                "bitwise",
                "if-binding",
                "lambda-name-spec",
                "let-comprehension",
                "quantifier-untyped",
                "statement-display",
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
            head = head.replace("{}", self.ranged(d).text)
            return Expr(f"{head} {tail.text}", open=tail.open)
        if kind == "comprehension":
            tail = self.expression(d)
            head = pick.choice(["set z | {} ::", "map z: int | {} ::", "iset z | {} ::"])
            head = head.replace("{}", self.ranged(d).text)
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
        if kind == "bitwise":
            operator = pick.choice([BITOR, BITOR, "&", "^"])
            return Expr(f"{self.closed(d).text} {operator} {self.closed(d).text} {BITOR} b")
        if kind == "if-binding":
            tail = self.expression(d)
            head = pick.choice(["v :|", "v: int :|", "v, w :|", "v: int, w :|"])
            text = f"if {head} {self.expression(d).text} then {self.expression(d).text}"
            return Expr(f"{text} else {tail.text}", open=tail.open)
        if kind == "lambda-name-spec":
            tail = self.expression(d)
            specs = [
                pick.choice([f"requires {self.spec(d)}", f"reads {self.spec(d)}", "reads *"])
                for _ in range(pick.randint(1, 2))
            ]
            return Expr(f"z {' '.join(specs)} => {tail.text}", open=tail.open)
        if kind == "let-comprehension":
            tail = self.expression(d)
            head = pick.choice(["set z |", "set z: int |", "iset z, w |", "ghost var t := set z |"])
            head = head if head.startswith("ghost") else f"var s := {head}"
            return Expr(f"{head} {self.ranged(d).text}; {tail.text}", open=tail.open)
        if kind == "quantifier-untyped":
            tail = self.expression(d)
            head = pick.choice(
                [
                    "forall z, w ::",
                    "exists z, w ::",
                    "forall z: int, w ::",
                    "exists z, w | {} ::",
                    "forall z: int, w | {} ::",
                    "forall u, z, w | {} ::",
                ]
            )
            head = head.replace("{}", self.ranged(d).text)
            return Expr(f"{head} {tail.text}", open=tail.open)
        if kind == "statement-display":
            display = pick.choice(
                ["{}", "{1}", "{x, 1}", "[x]", "map[1 := 2]", "multiset{1}", "iset{}", "{{}}"]
            )
            lead = pick.choice(
                [
                    "K();",
                    "K();",
                    "c.K(x);",
                    f"assert {self.inner(d).text};",
                    f"expect {self.inner(d).text};",
                    "reveal P();",
                    "calc { 1; == { K(); } 1; }",
                    f"var v := {self.inner(d).text};",
                ]
            )
            # After a call the `;` belongs to the scan, which sees a brace next.
            call = lead in {"K();", "c.K(x);"}
            if call and display == "{}":
                # After a call an empty brace is the empty body of a method.
                display = "{1}"
            return Expr(f"{lead} {display}", open="statement" if call else None)
        items = f"{self.expression(d).text}, {self.expression(d).text}"
        return Expr(pick.choice([f"[{items}]", f"{{{items}}}", f"({items})"]), True)


class Position(NamedTuple):
    category: str
    # The text before the expression, and after it up to the last clause.
    before: str
    after: str
    rule: str
    line: int
    # Ends without a body. Empty where a missing body is not an obligation.
    ends: tuple[str, ...]
    # Ends with a real body.
    bodies: tuple[str, ...]
    # A statement expression must be parenthesized here.
    delimited: bool = False
    # A bitwise `|` must be parenthesized here.
    ranged: bool = False


PROOF = "dafny-bodyless-proof"
LOOP = "dafny-bodyless-loop"
FORALL = "dafny-bodyless-forall"
LISTS = {"decreases", "reads", "modifies", "yield reads", "yield modifies"}
# What follows a top-level declaration without a body, and what follows a body.
NEXT = (
    "",
    "\n",
    "\nlemma G() { }\n",
    "\nghost method G(ghost g: int) { }\n",
    "\nfunction G(ghost g: int): int { 1 }\n",
    "\nstatic const G := 1\n",
)
AFTER_BODY = ("\n", "\nlemma G() { }\n", "\nghost predicate G(ghost g: int) { true }\n")
# The same inside a class.
MEMBER = (
    "\n}\n",
    "\n  method G(ghost g: int) { }\n}\n",
    "\n  ghost var v: int\n}\n",
    "\n  var v: int\n}\n",
    "\n  static function G(ghost g: int): int { 1 }\n}\n",
)
AFTER_MEMBER = ("\n}\n", "\n  ghost var v: int\n}\n", "\n  static method G() { }\n}\n")
# Declaration kind -> (text before it, signature, clause kinds, body, in a class).
DECLARATIONS: dict[str, tuple[str, str, tuple[str, ...], str, bool]] = {
    "lemma": (
        "",
        "lemma L<T>(x: T, y: int) returns (r: int)",
        ("requires", "ensures"),
        "{ }",
        False,
    ),
    "twostate-lemma": ("", "twostate lemma L(c: C)", ("ensures", "decreases"), "{ }", False),
    "method": (
        "",
        "method M(ghost g: int, x: int) returns (ghost r: int, s: int)",
        ("requires", "ensures", "modifies", "decreases"),
        "{ }",
        False,
    ),
    "ghost-method": ("", "ghost method M(x: int)", ("requires", "modifies"), "{ }", False),
    "function": (
        "",
        "function F(ghost g: int, x: int): int",
        ("requires", "ensures", "reads", "decreases"),
        "{ 1 }",
        False,
    ),
    "predicate": (
        "",
        "predicate P(ghost g: int)",
        ("requires", "ensures", "reads", "decreases"),
        "{ true }",
        False,
    ),
    "least-predicate": (
        "",
        "least predicate P(x: int)",
        ("requires", "ensures"),
        "{ true }",
        False,
    ),
    "constructor": (
        "class C {\n  ",
        "constructor (ghost g: int, x: int)",
        ("requires", "ensures", "modifies"),
        "{ }",
        True,
    ),
    "static-method": (
        "class C {\n  ",
        "static method M(a: array<int>, ghost g: int) returns (ghost r: int)",
        ("ensures", "modifies"),
        "{ }",
        True,
    ),
    "iterator": (
        "",
        "iterator I(ghost g: int, x: int) yields (ghost y: int, z: int)",
        (
            "requires",
            "ensures",
            "yield requires",
            "yield ensures",
            "reads",
            "modifies",
            "decreases",
        ),
        "{ }",
        False,
    ),
}


def clause_forms(clause: str) -> list[tuple[str, str, str]]:
    """Name, text before and text after the expression for each form of a clause."""
    forms = [(clause, f"{clause} ", "")]
    if clause in LISTS:
        first = "x" if clause == "decreases" else "c`f"
        forms.append((f"{clause}-last", f"{clause} {first}, 1, ", ""))
        forms.append((f"{clause}-first", f"{clause} ", ", x, a"))
    return forms


def build_positions() -> dict[str, Position]:
    positions: dict[str, Position] = {}
    for kind, (prefix, signature, clauses, body, member) in DECLARATIONS.items():
        line = prefix.count("\n") + 1
        ends = MEMBER if member else NEXT
        bodies = tuple(f"\n{body}{end}" for end in (AFTER_MEMBER if member else AFTER_BODY))
        head = f"{prefix}{signature}\n  "
        for clause in clauses:
            for name, before, after in clause_forms(clause):
                positions[f"{kind}/{name}"] = Position(
                    "declaration",
                    head + before,
                    f"{after}\n  ensures false",
                    PROOF,
                    line,
                    ends,
                    bodies,
                )
                positions[f"{kind}/{name}/terminal"] = Position(
                    "declaration",
                    f"{head}ensures false\n  {before}",
                    after,
                    PROOF,
                    line,
                    ends,
                    bodies,
                )
    method = "method M() {\n  "
    no_loop = ("\n}\n", "\n  K();\n}\n", "\n  x := 1;\n}\n")
    loop_bodies = ("\n  { K(); }\n}\n", "\n  { x := x - 1; }\n  K();\n}\n")
    guards = {
        "while": ("while ", False),
        "for-bound": ("for i := 0 to ", False),
        "for-bound-down": ("for i: int := x downto ", False),
        "for-start": ("for i := ", True),
    }
    for name, (before, delimited) in guards.items():
        after = " to 3" if delimited else ""
        positions[f"{name}/guard"] = Position(
            "loop-guard",
            method + before,
            f"{after}\n    invariant 1 == 1",
            LOOP,
            2,
            no_loop,
            loop_bodies,
            delimited,
        )
        positions[f"{name}/guard/terminal"] = Position(
            "loop-guard", method + before, after, LOOP, 2, no_loop, loop_bodies, delimited
        )
    for loop in ["while x > 0", "for i := 0 to 3"]:
        kind = loop.split()[0]
        for clause in ["invariant", "decreases", "modifies"]:
            for name, before, after in clause_forms(clause):
                head = f"{method}{loop}\n    "
                positions[f"{kind}/{name}"] = Position(
                    "loop-clause",
                    head + before,
                    f"{after}\n    invariant 1 == 1",
                    LOOP,
                    2,
                    no_loop,
                    loop_bodies,
                )
                positions[f"{kind}/{name}/terminal"] = Position(
                    "loop-clause",
                    f"{head}invariant 1 == 1\n    {before}",
                    after,
                    LOOP,
                    2,
                    no_loop,
                    loop_bodies,
                )
    lemma = "lemma L() {\n  "
    no_forall = ("\n}\n", "\n  K();\n}\n")
    forall_bodies = ("\n  { K(); }\n  K();\n}\n", "\n  { }\n}\n")
    for name, variables in {"typed": "i: int", "untyped": "i, j", "mixed": "i: int, j"}.items():
        positions[f"forall-{name}/range"] = Position(
            "forall-range",
            f"{lemma}forall {variables} | ",
            "\n    ensures false",
            FORALL,
            2,
            no_forall,
            forall_bodies,
            ranged=True,
        )
        # Without an `ensures` a `forall` statement has no obligation.
        positions[f"forall-{name}/range/terminal"] = Position(
            "forall-range",
            f"{lemma}forall {variables} | ",
            "",
            FORALL,
            2,
            (),
            forall_bodies,
            ranged=True,
        )
    heads = {
        "typed": "forall i: int | i > 0",
        "untyped": "forall i, j",
        "untyped-range": "forall i, j | i < j",
        "parenthesized": "forall (i, j)",
    }
    for name, head in heads.items():
        positions[f"forall-{name}/ensures"] = Position(
            "forall-clause",
            f"{lemma}{head}\n    ensures ",
            "\n    ensures false",
            FORALL,
            2,
            no_forall,
            forall_bodies,
        )
        positions[f"forall-{name}/ensures/terminal"] = Position(
            "forall-clause",
            f"{lemma}{head}\n    ensures false\n    ensures ",
            "",
            FORALL,
            2,
            no_forall,
            forall_bodies,
        )
    return positions


POSITIONS = build_positions()
CASES = PER_POSITION * len(POSITIONS)
# Every shape that a review has named must really be generated.
REQUIRED_KINDS = {
    "bitwise",
    "call-statement",
    "if-binding",
    "lambda-name-spec",
    "lambda-spec",
    "let-comprehension",
    "quantifier-untyped",
    "statement-display",
}
REQUIRED_POSITIONS = {
    "method/requires/terminal",
    "method/modifies-first",
    "function/reads-last/terminal",
    "predicate/ensures/terminal",
    "constructor/modifies/terminal",
    "iterator/yield ensures/terminal",
    "iterator/decreases/terminal",
    "lemma/requires/terminal",
    "while/guard/terminal",
    "while/decreases/terminal",
    "for-start/guard",
    "for-bound/guard/terminal",
    "for/modifies-first/terminal",
    "forall-untyped/range",
    "forall-untyped/ensures/terminal",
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
        e = generator.expression(MAX_DEPTH)
        text = emit(e.text)
        tokens = dafny_vacuity.lex(f"({text}) ensures")
        assert parse_expression(tokens, 0) == len(tokens) - 1, text
        if e.open is None:
            # Undelimited, the expression still ends in front of a clause or a body.
            for tail in ["ensures", "{"]:
                tokens = dafny_vacuity.lex(f"{text} {tail}")
                assert parse_expression(tokens, 0) == len(tokens) - 1, text
    assert set(generator.kinds) >= REQUIRED_KINDS


def test_positions_cover_every_header() -> None:
    assert set(POSITIONS) >= REQUIRED_POSITIONS
    kinds = {name.split("/")[0] for name in POSITIONS}
    assert set(DECLARATIONS) <= kinds
    for kind in ["method", "function", "predicate", "constructor", "iterator", "lemma"]:
        assert f"{kind}/ensures/terminal" in POSITIONS
    signatures = " ".join(signature for _prefix, signature, *_rest in DECLARATIONS.values())
    for part in ["(ghost g: int", "returns (ghost r: int", "yields (ghost y: int"]:
        assert part in signatures
    # Every clause kind has a terminal position, and every list clause a list.
    for clause in ["requires", "ensures", "reads", "modifies", "decreases", "invariant"]:
        assert any(name.endswith(f"/{clause}/terminal") for name in POSITIONS), clause
    for clause in ["reads", "modifies", "decreases"]:
        assert any(name.endswith(f"/{clause}-first/terminal") for name in POSITIONS), clause
        assert any(name.endswith(f"/{clause}-last/terminal") for name in POSITIONS), clause


def test_grammar_fuzz() -> None:
    generator = Generator(SEED + 1)
    names = sorted(POSITIONS)
    hidden: list[str] = []
    unexpected: list[str] = []
    exceptions: Counter[str] = Counter()
    for case in range(CASES):
        name = names[case % len(names)]
        turn = case // len(names)
        position = POSITIONS[name]
        e = generator.expression(MAX_DEPTH)
        text, opened = e.text, e.open
        if (position.delimited and opened) or (position.ranged and exposed_bar(text)):
            text, opened = f"({text})", None
        header = position.before + emit(text) + position.after
        flagged = [(position.rule, position.line)]
        # A `forall` nested in the expression may be reported as well, never instead.
        if position.ends:
            end = position.ends[turn % len(position.ends)]
            if flagged[0] not in missing_bodies(header + end):
                hidden.append(header + end)
        excepted = opened == "statement" and (position.category, "open-statement") in EXCEPTIONS
        exceptions[position.category] += excepted
        body = position.bodies[turn % len(position.bodies)]
        if missing_bodies(header + body) != (flagged if excepted else []):
            unexpected.append(header + body)
    assert not hidden, f"{len(hidden)} missing bodies hidden, first:\n{hidden[0]}"
    assert not unexpected, f"{len(unexpected)} real bodies misjudged, first:\n{unexpected[0]}"
    # The corpus really exercises the constructs and the exceptions stay rare.
    assert CASES >= 5000
    assert set(generator.kinds) >= REQUIRED_KINDS
    assert min(generator.kinds.values()) >= 200, generator.kinds
    assert set(exceptions) <= {category for category, _property in EXCEPTIONS} | {
        "declaration",
        "loop-guard",
        "forall-range",
    }
    assert exceptions["declaration"] == exceptions["loop-guard"] == exceptions["forall-range"] == 0
    assert 0 < sum(exceptions.values()) < CASES // 20, exceptions


def receiver_call(generator: Generator, used: Counter[str]) -> str:
    """A call on a random receiver with generated arguments, counted in `used`."""
    call = generator.random.choice(RECEIVER_CALLS)
    used[call] += 1
    while "@" in call:
        call = call.replace("@", emit(generator.inner(1).text), 1)
    return call


def test_deprecated_semicolon_fuzz() -> None:
    generator = Generator(SEED + 2)
    pick = generator.random
    wrong: list[str] = []
    exceptions: Counter[str] = Counter()
    receivers: Counter[str] = Counter()
    cases = 0

    def check(source: str, expected: Hits) -> None:
        nonlocal cases
        cases += 1
        if missing_bodies(source) != expected:
            wrong.append(source)

    def clause_text(turn: int, parenthesize: bool) -> tuple[str, bool]:
        """A clause expression, and whether it is exactly a call."""
        if turn % 2 == 0:
            return receiver_call(generator, receivers), True
        e = generator.expression(3)
        text = emit(e.text)
        return (f"({text})" if parenthesize or e.open else text), False

    for _kind, (prefix, signature, clauses, body, member) in DECLARATIONS.items():
        flagged = [(PROOF, prefix.count("\n") + 1)]
        close = "\n}\n" if member else "\n"
        statements = body == "{ }"
        for clause in clauses:
            for _name, before, after in clause_forms(clause):
                for turn in range(SEMICOLON_PER_FORM):
                    text, call = clause_text(turn, parenthesize=not statements)
                    last = f"{prefix}{signature}\n  ensures false\n  {before}{text}{after};"
                    inner = f"{prefix}{signature}\n  {before}{text}{after};\n  ensures false;"
                    for header in [last, inner]:
                        # Without a body the header is always reported.
                        ends = MEMBER if member else NEXT
                        check(header + ends[turn % len(ends)], flagged)
                    if statements:
                        for header in [last, inner]:
                            block = pick.choice(STATEMENT_BODIES)
                            check(f"{header}\n{block}{close}", [])
                            check(f"{header} {block}{close}", [])
                            block = pick.choice(EXPRESSION_BODIES)
                            check(f"{header}\n{block}{close}", flagged)
                            check(f"{header} {block}{close}", flagged)
                    else:
                        excepted = call and not after
                        exceptions["expression-body-clause"] += excepted
                        check(f"{last} {body}{close}", flagged if excepted else [])
                        check(f"{inner}\n{body}{close}", [])
    for loop in ["while x > 0", "for i := 0 to 3"]:
        for clause in ["invariant", "decreases", "modifies"]:
            for _name, before, after in clause_forms(clause):
                for turn in range(SEMICOLON_PER_FORM):
                    text, call = clause_text(turn, parenthesize=True)
                    header = f"method M() {{\n  {loop}\n    {before}{text}{after};"
                    excepted = call and not after
                    exceptions["loop-clause"] += excepted
                    block = pick.choice(STATEMENT_BODIES)
                    for end in ["\n}\n", "\n  K();\n}\n", "\n  x := 1;\n}\n"]:
                        check(f"{header}\n  {block}{end}", [(LOOP, 2)] if excepted else [])
                        check(f"{header}\n  {pick.choice(EXPRESSION_BODIES)}{end}", [(LOOP, 2)])
                        check(header + end, [(LOOP, 2)])
                    # Before another clause the `;` is always accepted.
                    check(f"{header}\n    invariant 1 == 1\n  {block}\n}}\n", [])
    for head in ["forall i: int | i > 0", "forall i, j", "forall (i, j)"]:
        for turn in range(SEMICOLON_PER_FORM):
            text, _call = clause_text(turn, parenthesize=True)
            header = f"lemma L() {{\n  {head}\n    ensures {text};"
            exceptions["forall-clause"] += 1
            check(f"{header}\n  {pick.choice(STATEMENT_BODIES)}\n}}\n", [(FORALL, 2)])
            check(f"{header}\n  {pick.choice(EXPRESSION_BODIES)}\n}}\n", [(FORALL, 2)])
            check(f"{header}\n}}\n", [(FORALL, 2)])
    # Unparenthesized statement expressions as the start value of a `for` loop.
    for _turn in range(FOR_START_CASES):
        leads = "".join(
            f"{receiver_call(generator, receivers)}; " for _ in range(pick.randint(1, 2))
        )
        value = generator.expression(2)
        text = f"({emit(value.text)})" if value.open == "statement" else emit(value.text)
        variable = pick.choice(["i", "i: int", "i: T<A>"])
        bound = pick.choice(["to 3", "downto 0", "to *", "to K(); 3"])
        header = f"method M() {{\n  for {variable} := {leads}{text} {bound}"
        block = pick.choice(STATEMENT_BODIES)
        check(f"{header} {block}\n}}\n", [])
        check(f"{header}\n    invariant 1 == 1\n  {block}\n  K();\n}}\n", [])
        check(f"{header}\n}}\n", [(LOOP, 2)])
        check(f"{header} {pick.choice(EXPRESSION_BODIES)}\n}}\n", [(LOOP, 2)])
        check(f"method M() {{\n  for {variable} := {leads}{text} {block}\n}}\n", [(LOOP, 2)])
    assert not wrong, f"{len(wrong)} of {cases} headers misjudged, first:\n{wrong[0]}"
    assert cases >= 5000
    assert set(receivers) == set(RECEIVER_CALLS)
    assert min(receivers.values()) >= 10, receivers
    assert set(exceptions) == {position for position, _lead in SEMICOLON_EXCEPTIONS}
    assert all(exceptions.values()), exceptions
