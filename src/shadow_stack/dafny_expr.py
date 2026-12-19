"""Recursive-descent parser for Dafny expressions over the vacuity token stream.

The parser answers one question: where does the expression that starts at a
given token end? It builds no tree. It reads the tokens produced by
``dafny_vacuity.lex`` (or the attribute-free stream of the scanner) and either
returns the index of the first token after the expression or raises
``ParseError``. It never guesses: a caller that cannot parse a header must treat
the header as unverified.

The parser is an approximation over tokens. It does not implement the
reference grammar: it tracks no precedence and no types, and it accepts some
ill-formed input (any sequence of operands and binary operators, any tokens
between ``case`` and ``=>``). What it must get right, and what the tests pin,
is the END of every well-formed expression. Its context flags are modelled on
the flags that the reference grammar passes down while parsing an expression:

* ``semi``: a ``;`` continues a statement expression (``K(); e``). It is set
  inside brackets and in the condition and the ``then`` arm of an ``if``, where
  the end of the expression is delimited anyway. At the top level it is left
  to the caller, because the reference grammar reads no statement expression
  at the top level of a specification clause: there a ``;`` is the deprecated
  terminator. A ``;`` never continues in front of a clause keyword.
* ``terminated``: a ``;`` ends this expression, as it does for the value of a
  ``var`` and the condition of an ``assert``. A range that ends such an
  expression (``var s := set i | P(i); s``) therefore stops at the ``;``.
* ``bar``: ``|`` is a bitwise operator. It is cleared inside a cardinality and
  in the range of a quantifier or comprehension, and set again inside brackets
  and in the condition and the ``then`` arm of an ``if``.
* ``lam``: a lambda may start here. It is cleared in the ``requires`` and
  ``reads`` specifications of a lambda, and set again inside brackets.

A brace is consumed only where an operand is expected (a display, a ``match``
block, a ``calc`` or ``by`` block). No operator starts with a brace, so the
parser always stops in front of a brace that follows a complete expression.

Nesting is bounded explicitly, with no dependence on the stack of the
interpreter and no state outside the parser:

* Brackets. A bracketed list with more than ``MAX_NESTING`` levels of brackets
  inside it does not parse. Below that bound the depth of the brackets costs
  no stack: before a list with ``_SEGMENT`` or more levels inside it is read,
  every such list inside it is read on its own, innermost first, and its end
  is kept. A list depends on nothing but its tokens, so reading it ahead
  cannot change the result.
* Expressions that end with another expression (the ``else`` arm of an ``if``,
  what follows ``assert e;``, ``var x := e;``, ``reveal``, ``calc`` and
  ``:-``, the body of ``x => e`` and the term of a quantifier) are read in a
  loop. A long proof or a long ``else if`` chain is not nested.
* Everything else that nests without brackets (the condition and the ``then``
  arm of an ``if``, a cardinality, the arms of a ``match``, ...) counts
  against ``MAX_OPEN`` expressions that may be open at once.

Exceeding a bound raises ``NestingError``, a ``ParseError``: nothing is known
about such source, and callers fail closed.
"""

from __future__ import annotations

from typing import NamedTuple, NoReturn

from shadow_stack.dafny_vacuity import (
    CLAUSE_KEYWORDS,
    TERMINATING_KEYWORDS,
    Token,
    bracket_pairs,
    type_end,
)


class ParseError(Exception):
    """The tokens at ``index`` do not continue a well-formed expression."""

    def __init__(self, index: int, message: str) -> None:
        super().__init__(f"token {index}: {message}")
        self.index = index


class NestingError(ParseError):
    """The tokens are nested too deeply to be read. Nothing is known about them."""


class Context(NamedTuple):
    semi: bool = False
    bar: bool = True
    lam: bool = True
    # Read `e as T<A, B> {` as comparisons, as comma-separated clauses require.
    cautious: bool = False
    # A `;` must end this expression (the value of a `var`, an `assert`, ...),
    # so the range of a comprehension that ends it leaves that `;` alone.
    terminated: bool = False


# Levels of brackets inside a bracketed list that are read. More do not parse.
MAX_NESTING = 512
# Expressions that may be open at once. A level of brackets opens one, and the
# brackets alone never open more than `_SEGMENT` of them.
MAX_OPEN = 64
# A list with this many levels of brackets inside it is read ahead of time.
_SEGMENT = 16
_TOP = Context()
_BRACKETED = Context(semi=True)
# After a `;` these never start the value of a statement expression: the `;`
# ends what precedes it (a statement, or a clause in the deprecated syntax).
_AFTER_LAST_SEMICOLON = CLAUSE_KEYWORDS | {"", ")", "]", "}"}
_CLOSE = {"(": ")", "[": "]", "{": "}"}
_BINARY = {
    "<==>",
    "==>",
    "<==",
    "&&",
    "||",
    "==",
    "!=",
    "<",
    "<=",
    ">",
    ">=",
    "in",
    "!in",
    "!!",
    "+",
    "-",
    "*",
    "/",
    "%",
    "&",
    "^",
}
_UNARY = {"-", "!", "!!"}
_BINDINGS = {":=", ":|", ":-"}
_QUANTIFIERS = {"forall", "exists"}
_COMPREHENSIONS = {"set", "iset", "map", "imap"}
_DISPLAYS = _COMPREHENSIONS | {"multiset"}
_CALC_OPERATORS = {"==", "!=", "<", ">", "<=", ">=", "<==>", "==>", "<=="}
# What may follow the `>` of explicit type arguments in an expression.
_AFTER_TYPE_ARGUMENTS = {"(", ".", ")", "]", ",", ";", "==", "!=", "@"}
_LAMBDA_AFTER_PARAMETERS = {"=>", "requires", "reads"}
_SEPARATORS = {"(": {",", ":="}, "[": {",", ":=", "..", ":"}, "{": {",", ":="}}
# Reserved words that never start an operand. The words that do are handled
# before this set is consulted.
_NOT_OPERANDS = TERMINATING_KEYWORDS | {"new", "then", "else"}
# Reserved words that take parenthesized arguments without being calls.
_BUILT_IN_OPERANDS = {"old", "fresh", "unchanged", "allocated"}
# Reserved words that are operands but can never be bound as a variable.
_NOT_VARIABLES = {"true", "false", "null", "this", "old", "fresh", "unchanged", "allocated"}


class Parser:
    """Expression parser over one token list. Every method returns an end index."""

    def __init__(self, tokens: list[Token], pairs: dict[int, int] | None = None) -> None:
        self.tokens = tokens
        self.pairs = bracket_pairs(tokens) if pairs is None else pairs
        # End indices of the expressions that are exactly a call (`K()`,
        # `a.K(x)`, a call on any receiver). The scanner uses them for its
        # deliberately strict readings of a `;` in front of a brace.
        self.calls: set[int] = set()
        # Levels of brackets inside each balanced bracket, computed on demand.
        self._heights: dict[int, int] | None = None
        # Where a list that was read ahead ends, or why it does not parse.
        self._lists: dict[int, int | ParseError] = {}
        # Expressions that are open, and the start of an expression that ends
        # the one being read (see `_then`).
        self._open = 0
        self._next = -1

    def statement_end(self, i: int) -> int:
        """Read just the statement prefix of a statement expression."""
        try:
            end = self.primary(i, _TOP)
            if self._next != end:
                self.fail(i, "expected a statement")
            return end
        finally:
            self._next = -1

    def at(self, i: int) -> str:
        return self.tokens[i].text if 0 <= i < len(self.tokens) else ""

    def fail(self, i: int, message: str) -> NoReturn:
        raise ParseError(i, f"{message}, found {self.at(i) or 'end of input'!r}")

    def expect(self, i: int, text: str) -> int:
        if self.at(i) != text:
            self.fail(i, f"expected {text!r}")
        return i + 1

    def close(self, i: int) -> int:
        """Return the index of the bracket that closes the one at `i`."""
        if i not in self.pairs:
            self.fail(i, "unbalanced bracket")
        return self.pairs[i]

    def is_identifier(self, i: int) -> bool:
        if not 0 <= i < len(self.tokens):
            return False
        t = self.tokens[i]
        return t.kind == "word" and not t.text[0].isdigit() and t.text not in _NOT_OPERANDS

    def attributes(self, i: int) -> int:
        while self.at(i) == "{" and self.at(i + 1) == ":":
            i = self.close(i) + 1
        return i

    def expression(self, i: int, ctx: Context | None = None) -> int:
        """Parse one expression at `i`, with `S; e` continuations where allowed."""
        ctx = ctx or _TOP
        if self._open >= MAX_OPEN:
            raise NestingError(i, "expression is nested too deeply")
        self._open += 1
        try:
            start = i
            while True:
                i = self.chain(start, ctx)
                if self._next >= 0:
                    # The expression ends with the one that starts here.
                    start, self._next = self._next, -1
                elif ctx.semi and self.at(i) == ";" and self.at(i + 1) not in _AFTER_LAST_SEMICOLON:
                    start = i + 1
                else:
                    break
        finally:
            self._open -= 1
        if self.at(i) == ";" and self.is_call(start, i):
            self.calls.add(i)
        return i

    def _then(self, i: int) -> int:
        """End the operand being read with the expression at `i`, in the same context.

        The expression is not parsed here. The index goes back to `expression`,
        which reads it next in its loop, so a chain of such endings
        (`assert a; assert b; ...`, `if a then b else if c then d else ...`)
        is not nested.
        """
        self._next = i
        return i

    def is_call(self, i: int, end: int) -> bool:
        """Whether the tokens from `i` to `end` are one operand that ends in arguments.

        `old(x)`, `fresh(x)` and the like are built-in operands and not calls,
        but a call on any receiver is one: `old(x).K()`, `d.(f := 1).K()`,
        `a[0].K()`, `(e).K()`, `F(x).K()`.
        """
        j = self.pairs.get(i, i) + 1 if self.at(i) in _CLOSE else i + 1
        if self.at(i) in _BUILT_IN_OPERANDS:
            if self.at(j) == "@" and j + 1 < end and self.tokens[j + 1].kind == "word":
                j += 2  # The state label of `old@L(x)`.
            if j in self.pairs:
                j = self.pairs[j] + 1
        arguments = False
        while j < end:
            word = self.at(j)
            arguments = word == "("
            if word in {"(", "["} and j in self.pairs:
                j = self.pairs[j] + 1
            elif word == "." and j + 1 < end and self.tokens[j + 1].kind == "word":
                j += 2
                arguments = False
            elif word == "." and self.at(j + 1) == "(" and j + 1 in self.pairs:
                j = self.pairs[j + 1] + 1  # A datatype update.
                arguments = False
            elif word == "<" and (after := self.type_arguments(j)) is not None:
                j = after
            elif word == "#" and j + 1 in self.pairs:
                j = self.pairs[j + 1] + 1
            elif word == "@" and j + 1 < end and self.tokens[j + 1].kind == "word":
                j += 2  # The state label of a call: `K@L()`.
            else:
                return False
        return arguments and j == end

    def chain(self, i: int, ctx: Context) -> int:
        """Operands joined by binary operators. Precedence cannot move the end."""
        if self.at(i) in {"&&", "||"}:
            i += 1
        i = self.unary(i, ctx)
        while self._next < 0:
            word = self.at(i)
            if word in {"as", "is"}:
                end = type_end(self.tokens, self.pairs, i + 1, ctx.cautious)
                if end is None:
                    self.fail(i + 1, "expected a type")
                i = end
            elif word in _BINARY or (word == "|" and ctx.bar):
                j = i + 1
                if word in {"<", ">"} and self.at(j) == word and self.adjacent(i):
                    j += 1  # A shift.
                elif word in {"==", "!="} and self.at(j) == "#" and self.at(j + 1) == "[":
                    j = self.group(j + 1)  # A prefix equality.
                i = self.unary(j, ctx)
            else:
                break
        return i

    def adjacent(self, i: int) -> bool:
        a, b = self.tokens[i], self.tokens[i + 1]
        return a.offset >= 0 and b.offset == a.offset + len(a.text)

    def unary(self, i: int, ctx: Context) -> int:
        while self.at(i) in _UNARY:
            i += 1
        return self.primary(i, ctx)

    def primary(self, i: int, ctx: Context) -> int:
        if i >= len(self.tokens):
            self.fail(i, "expected an operand")
        t = self.tokens[i]
        word = t.text
        if t.kind == "literal":
            return self.suffixes(i + 1)
        if t.kind == "malformed":
            self.fail(i, "malformed token")
        if t.kind == "symbol":
            return self.symbol(i, ctx)
        if word[0].isdigit():
            if self.at(i + 1) == "." and self.at(i + 2)[:1].isdigit():
                return i + 3
            return i + 1
        if word == "if":
            guard = self.binding_guard(i + 1)
            # `then` and `else` delimit the condition and the first arm.
            arm = ctx._replace(semi=True, bar=True, lam=True, terminated=False)
            j = self.expression(guard or i + 1, arm)
            j = self.expect(j, "then")
            j = self.expression(j, arm)
            return self._then(self.expect(j, "else"))
        if word == "match":
            return self.match(i, ctx)
        if word == "var" or (word == "ghost" and self.at(i + 1) == "var"):
            return self.let(i + (2 if word == "ghost" else 1), ctx)
        if (word in _DISPLAYS and self.at(i + 1) in {"{", "["}) or (
            word == "multiset" and self.at(i + 1) == "("
        ):
            return self.suffixes(self.group(i + 1))
        if word in _QUANTIFIERS or word in _COMPREHENSIONS:
            return self.binder(i, ctx)
        if word in {"assert", "assume", "expect"}:
            return self.assertion(i, ctx)
        if word == "reveal":
            j = i + 1
            while self.at(j) != ";":
                if self.at(j) in {"", "{", "}"}:
                    self.fail(j, "expected ';'")
                j = self.close(j) + 1 if self.at(j) in _CLOSE else j + 1
            return self._then(j + 1)
        if word == "calc":
            j = self.attributes(i + 1)
            if self.at(j) in _CALC_OPERATORS:
                j += 1
                if self.at(j) == "#" and self.at(j + 1) == "[":
                    j = self.group(j + 1)
            if self.at(j) != "{":
                self.fail(j, "expected a calc block")
            return self._then(self.close(j) + 1)
        if word in _NOT_OPERANDS:
            self.fail(i, "expected an operand")
        if ctx.lam and self.at(i + 1) == "=>":
            return self._then(i + 2)
        if ctx.lam and word not in _NOT_VARIABLES and self.at(i + 1) in _LAMBDA_AFTER_PARAMETERS:
            try:
                return self.lambda_tail(i + 1, ctx)
            except NestingError:
                raise
            except ParseError:
                pass  # A name followed by a header clause.
        return self.suffixes(i + 1)

    def binding_guard(self, i: int) -> int | None:
        """Return the index after the `x, y: T :|` of a binding guard at `i`, if any."""
        while True:
            if not self.is_identifier(i) or self.at(i) in _NOT_VARIABLES:
                return None
            i += 1
            if self.at(i) == ":":
                end = type_end(self.tokens, self.pairs, i + 1, False)
                if end is None:
                    return None
                i = end
            if self.at(i) != ",":
                break
            i += 1
        i = self.attributes(i)
        return i + 1 if self.at(i) == ":|" else None

    def symbol(self, i: int, ctx: Context) -> int:
        word = self.tokens[i].text
        if word == "(":
            end = self.close(i)
            if ctx.lam and self.at(end + 1) in _LAMBDA_AFTER_PARAMETERS:
                try:
                    return self.lambda_tail(end + 1, ctx)
                except NestingError:
                    raise
                except ParseError:
                    pass  # A parenthesized operand followed by a header clause.
            return self.suffixes(self.group(i))
        if word in {"[", "{"}:
            return self.suffixes(self.group(i))
        if word == "|":
            j = self.expression(i + 1, Context(bar=False))
            return self.suffixes(self.expect(j, "|"))
        if word == "...":
            return i + 1
        if word == "`" and self.is_identifier(i + 1):
            return i + 2
        if word == ":-":
            j = self.expression(i + 1, ctx._replace(semi=False, terminated=True))
            return self._then(self.expect(j, ";"))
        self.fail(i, "expected an operand")

    def lambda_tail(self, i: int, ctx: Context) -> int:
        """The specifications, arrow and body that follow lambda parameters."""
        spec = ctx._replace(semi=False, lam=False)
        while self.at(i) in {"requires", "reads"}:
            i = i + 2 if self.at(i + 1) == "*" else self.expression(i + 1, spec)
        return self.expression(self.expect(i, "=>"), ctx)

    def heights(self) -> dict[int, int]:
        """Map every balanced opening bracket to the levels of brackets inside it."""
        if self._heights is None:
            heights: dict[int, int] = {}
            pairs = self.pairs
            opened: list[int] = []
            for i in range(len(self.tokens)):
                if i in pairs:
                    opened.append(i)
                    heights[i] = 0
                elif opened and pairs[opened[-1]] == i:
                    inner = heights[opened.pop()] + 1
                    if opened and heights[opened[-1]] < inner:
                        heights[opened[-1]] = inner
            self._heights = heights
        return self._heights

    def group(self, i: int) -> int:
        """Parse the bracketed list opening at `i` and return the index after it."""
        end = self.close(i)
        heights = self._heights or self.heights()
        if heights.get(i, 0) < _SEGMENT:
            return self._list(i, end)
        known = self._lists.get(i)
        if known is None:
            if heights[i] > MAX_NESTING:
                raise NestingError(i, "brackets are nested too deeply")
            # Innermost first: a bracket closes before the ones around it.
            inside = [j for j in range(i + 1, end) if heights.get(j, 0) >= _SEGMENT]
            inside.sort(key=self.pairs.__getitem__)
            for j in [*inside, i]:
                if j not in self._lists:
                    try:
                        self._lists[j] = self._list(j, self.pairs[j])
                    except ParseError as error:
                        self._lists[j] = error.with_traceback(None)
            known = self._lists[i]
        if isinstance(known, ParseError):
            raise known.with_traceback(None)
        return known

    def _list(self, i: int, end: int) -> int:
        separators = _SEPARATORS[self.tokens[i].text]
        j = i + 1
        while j < end:
            if self.at(j) in separators:
                j += 1
                continue
            if self.at(j) == "ghost" and self.at(j + 1) != "var":
                j += 1
            j = self.expression(j, _BRACKETED)
            if j < end and self.at(j) not in separators:
                self.fail(j, "expected a separator")
        if j != end:
            self.fail(j, "unbalanced bracket")
        return end + 1

    def suffixes(self, i: int) -> int:
        while True:
            word = self.at(i)
            if word == ".":
                if self.at(i + 1) == "(":
                    i = self.group(i + 1)  # A datatype update.
                elif i + 1 < len(self.tokens) and self.tokens[i + 1].kind == "word":
                    i += 2
                else:
                    self.fail(i + 1, "expected a member name")
            elif word in {"(", "["}:
                i = self.group(i)
            elif word == "<":
                end = self.type_arguments(i)
                if end is None:
                    return i
                i = end
            elif (
                word in {"`", "@"}
                and i + 1 < len(self.tokens)
                and self.tokens[i + 1].kind == "word"
            ):
                i += 2
            elif word == "#" and self.at(i + 1) == "[":
                i = self.group(i + 1)
            else:
                return i

    def type_arguments(self, i: int) -> int | None:
        """Return the index after the `<...>` at `i` if it is a type argument list."""
        if self.tokens[i - 1].kind != "word":
            return None
        j = type_end(self.tokens, self.pairs, i + 1, False)
        while j is not None and self.at(j) == ",":
            j = type_end(self.tokens, self.pairs, j + 1, False)
        if j is None or self.at(j) != ">" or self.at(j + 1) not in _AFTER_TYPE_ARGUMENTS:
            return None
        return j + 1

    def match(self, i: int, ctx: Context) -> int:
        j = self.expression(i + 1, ctx._replace(semi=False, lam=True))
        if self.at(j) == "{":
            end = self.close(j)
            j += 1
            while self.at(j) == "case":
                j = self.case(j, _BRACKETED)
            if j != end:
                self.fail(j, "expected 'case'")
            return end + 1
        while self.at(j) == "case":
            j = self.case(j, ctx)
        return j

    def case(self, i: int, ctx: Context) -> int:
        j = i + 1
        while self.at(j) != "=>":
            if self.at(j) in {"", "{", "}", ";", ")", "]", "case"}:
                self.fail(j, "expected '=>'")
            j = self.close(j) + 1 if self.at(j) in _CLOSE else j + 1
        return self.expression(j + 1, ctx)

    def let(self, i: int, ctx: Context) -> int:
        """`var pattern := value; body`, from the token after `var`."""
        j = self.attributes(i)
        if not (self.is_identifier(j) or self.at(j) == "("):
            self.fail(j, "expected a pattern")
        while self.at(j) not in _BINDINGS:
            word = self.at(j)
            if word == ":":
                end = type_end(self.tokens, self.pairs, j + 1, False)
                if end is None:
                    self.fail(j + 1, "expected a type")
                j = end
            elif word == "," or self.is_identifier(j):
                j += 1
            elif word == "(":
                j = self.close(j) + 1
            else:
                self.fail(j, "expected ':='")
        value = ctx._replace(semi=False, lam=True, terminated=True)
        j = self.expression(self.attributes(j + 1), value)
        while self.at(j) == ",":
            j = self.expression(j + 1, value)
        return self._then(self.expect(j, ";"))

    def domain(
        self,
        i: int,
        semi: bool = True,
        follow: frozenset[str] = frozenset(),
        terminated: bool = False,
    ) -> int:
        """The bound variables and ranges of a quantifier, after its keyword.

        `semi` says whether a `;` continues a range. It does not where a `;`
        must end the enclosing expression (`terminated`), as under a `var`.
        `follow` lists what may come directly after a last bound variable that
        has neither a type nor a range.
        """
        part = Context(semi=semi, bar=False, terminated=terminated)
        i = self.attributes(i)
        while True:
            if not self.is_identifier(i):
                self.fail(i, "expected a bound variable")
            i += 1
            if self.at(i) == ":":
                end = type_end(self.tokens, self.pairs, i + 1, False)
                if end is None:
                    self.fail(i + 1, "expected a type")
                i = end
            if self.at(i) == "<" and self.at(i + 1) == "-":
                i = self.expression(i + 2, part._replace(semi=False))
            i = self.attributes(i)
            if self.at(i) == "|":
                i = self.expression(i + 1, part)
            if (
                self.at(i) == ","
                and self.is_identifier(i + 1)
                and (self.at(i + 2) in {":", "<", ",", "|", "::"} or self.at(i + 2) in follow)
            ):
                i += 1
                continue
            return i

    def binder(self, i: int, ctx: Context) -> int:
        word = self.tokens[i].text
        ended = ctx.terminated and not ctx.semi
        j = self.domain(i + 1, semi=not ended, terminated=ended)
        if self.at(j) != "::":
            if word in {"set", "iset"}:
                if not ended and not ctx.semi:
                    # Without a term nothing delimits the range, so at the top
                    # level a `;` ends it, as it ends the clause.
                    return self.domain(i + 1, semi=False, terminated=True)
                return j
            self.fail(j, "expected '::'")
        if word not in {"map", "imap"}:
            return self._then(j + 1)
        j = self.expression(j + 1, ctx)
        if self.at(j) == ":=":
            j = self.expression(j + 1, ctx)
        return j

    def assertion(self, i: int, ctx: Context) -> int:
        word = self.tokens[i].text
        j = self.attributes(i + 1)
        if self.is_identifier(j) and self.at(j + 1) == ":":
            j += 2  # A label.
        part = ctx._replace(semi=False, lam=True, terminated=True)
        j = self.expression(j, part)
        if word == "expect" and self.at(j) == ",":
            j = self.expression(j + 1, part)
        if word == "assert" and self.at(j) == "by" and self.at(j + 1) == "{":
            j = self.close(j + 1) + 1
            if self.at(j) == ";":
                j += 1
        else:
            j = self.expect(j, ";")
        return self._then(j)


def parse_expression(tokens: list[Token], start: int) -> int:
    """Return the index after the expression at `start`, or raise `ParseError`."""
    try:
        return Parser(tokens).expression(start)
    except RecursionError:
        # Not reached while the bounds above hold. Kept so that running out of
        # stack for any other reason is still a parse failure.
        raise NestingError(start, "expression is nested too deeply") from None
