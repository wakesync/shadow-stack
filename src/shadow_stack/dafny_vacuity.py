"""Fast defense-in-depth static pre-check for Dafny, not a compiler front-end.

Wave 3 should pair this lexer with ``dafny audit`` and
``dafny verify --allow-axioms:false``.

Missing bodies are found by parsing each declaration, loop and ``forall``
statement header: every clause keyword is followed by one expression, read by
the recursive-descent parser in ``dafny_expr``. After the last clause the next
token decides: ``{`` opens the body if it holds statements, the start of
another declaration (or a ``;`` after a statement) means that there is no
body, and anything else is a parse failure.

This is a token-level approximation of the reference grammar and not an
implementation of it. Where it follows the grammar and where it is stricter
on purpose is listed below. It is never knowingly more lenient: whenever the
two could disagree about a body, the scanner reports a missing body.

Fail-closed parse policy: a header that does not parse is never resumed by
guessing. A loop, a ``forall`` statement or a declaration of any kind (lemma,
method, function, predicate, constructor, iterator, with any modifiers) whose
header cannot be read is reported as missing its body, even when a body
follows and whether or not an ``ensures`` was seen. There is no search for the
next declaration after a parse failure, so no token inside a signature or an
expression can end an unreadable header. Losing track never hides an
obligation.

Intentional fail-closed choices where token-level analysis is ambiguous:

* Explicit type arguments in an expression are recognized only where ``(``,
  ``.``, ``)``, ``]``, ``,``, ``;``, ``==``, ``!=`` or the ``@`` of a state
  label follows the ``>``.
  ``F<T> {`` is read as two comparisons, so the brace is an expression.
  Parenthesize explicit type applications that end a clause.
* In comma-separated clauses (``decreases``, ``reads``, ``modifies``) the form
  ``e as T<A, B> {`` is read as comparisons. Scalar built-in types never take
  type arguments. Parenthesize the type test or conversion to disambiguate.
* A ``forall`` at statement position (after ``{``, ``}``, ``;``, a label or a
  case arrow inside a method-like body) with a ``::`` after its bound variables
  is a statement if a clause follows its term, and is then reported unless a
  body follows. Elsewhere a ``::`` there makes it an expression.
* A brace after the last clause is the body only if it ends its declaration:
  ``{ case`` and a brace that is followed by anything other than the next
  declaration are reported.
* ``static`` trait members are concrete and need bodies like any other member.
* A ``;`` after a clause (deprecated syntax) does not end a declaration header.
* A brace after a header is a body only if it holds statements. The body of
  a lemma, method, constructor, iterator, loop or ``forall`` statement is a
  block of statements, so a brace whose whole content reads as one expression
  or a list of expressions (``{1}``, ``{x}``, ``{1, 2}``, ``{a + b}``,
  ``{K(); 1}``, a comprehension, a nested display) is reported as a missing
  body, whatever precedes it. An empty ``{}`` and every block that does not
  read as a display are bodies. Stricter than the grammar: a block that holds
  nothing but empty blocks (``{ { } }``, ``{ K(); { } }``) also reads as a
  display of empty sets and is reported. A ``match`` whose arms are all empty
  or blocks of statements is accepted as a statement, also after other
  statements in the block. The body of a function or predicate is an
  expression and is not checked this way.
* Nesting that is too deep to read (thousands of nested brackets) is a parse
  failure like any other, in a header and in a body: the declaration, loop or
  ``forall`` statement is reported, also when a body of statements follows,
  and so is every declaration whose body contains such nesting.
* An ``@`` is a state label (``K@L()``, ``old@L(x)``) only directly after a
  name or its type arguments, or after ``old``, ``fresh`` or ``unchanged``,
  and only in front of arguments, as in the reference grammar. A labeled call
  is a call. Any other ``@`` starts an attribute, and the name after a label
  is still checked as an attribute name.
* A ``;`` at the top level of a clause. Here the scanner FOLLOWS the reference
  grammar, which parses clause expressions without statement expressions at
  their top level: in a declaration clause the ``;`` is the deprecated
  terminator of the clause after any expression, also after a call
  (``requires Valid(); modifies Repr; ensures Valid(); { }`` is clean). A
  comprehension without a term ends at that ``;`` too. Whether a brace after
  the ``;`` is a body is decided at the brace, as above, so
  ``decreases K(); {1}`` and ``decreases d.(i := 1).K(); {1}`` have no body.
* Where the scanner is deliberately STRICTER than the reference grammar about
  such a ``;``:

  - After the ``;`` of a declaration clause, a token that cannot follow a
    clause (anything but a clause, a body or the next declaration) or a brace
    that does not end the declaration makes the scanner read on as a
    statement expression ``K(); e``. The grammar rejects that source. The
    scanner reports it unless a real body follows, and never takes the brace
    in ``decreases K(); {1} + {2}`` for a body.
  - In a function or predicate, a brace directly after ``K();`` (a ``;`` after
    an expression that is exactly a call, on any receiver) is read as the
    value of a statement expression and never as the body, because an
    expression body cannot be told from a display. Drop that ``;``.
  - In a clause of a loop, the ``;`` is the deprecated terminator only before
    another clause, or before a block of statements when it does not follow a
    call (``decreases 10 - i; { }`` is clean, ``invariant Valid(); { }`` is
    reported). In a clause of a ``forall`` statement it is the terminator
    only before another clause. Otherwise the ``;`` ends the statement, which
    then has no body, unless the next token cannot start a statement (a
    literal, ``!``, ``-``, ``|``, ...), where it continues a statement
    expression. Drop the ``;`` or parenthesize: ``(K(); P(x))``.
  - In a loop guard, the start and end value of a ``for`` loop and the range
    of a ``forall`` statement, a ``;`` after a call or before a token that
    cannot start a statement continues a statement expression
    (``for i := K(); 3 to 8``). Any other ``;`` there ends the statement.

  Inside an open construct (brackets, the arms of an ``if``, after ``var``,
  ``assert``, ``assume``, ``expect``, ``reveal`` and ``calc``) the scanner
  follows the grammar: a ``;`` continues the statement expression, so
  ``requires if b then K(); true`` without ``else`` does not parse.
* ``requires`` and ``reads`` directly after a parenthesized operand or a single
  name are lambda specifications if an ``=>`` follows them, and header clauses
  otherwise. A reserved word (``true``, ``false``, ``null``, ``this``, ...) is
  never such a lambda parameter.
* ``...`` stands for an inherited signature after a declaration name and for an
  inherited guard directly after ``while``. Anywhere else it is an operand, and
  a brace directly after it is never accepted as a body.

Only reserved words end an expression, and never as a member name after ``.``.
Words that Dafny reserves only in context (``least``, ``greatest``,
``replaceable``, ``to``, ``downto``, ...) are identifiers everywhere else.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class Rule(StrEnum):
    MALFORMED = "dafny-malformed"
    VERIFY_FALSE = "dafny-verify-false"
    AXIOM = "dafny-axiom"
    EXTERN = "dafny-extern"
    WITNESS_STAR = "dafny-witness-star"
    REFINEMENT_ELISION = "dafny-refinement-elision"
    ONLY = "dafny-only"
    ASSUME = "dafny-assume"
    ASSUME_FALSE = "dafny-assume-false"
    ENSURES_TRUE = "dafny-ensures-true"
    DECREASES_STAR = "dafny-decreases-star"
    REPLACEABLE = "dafny-replaceable-module"
    TERMINATION_FALSE = "dafny-termination-false"
    BODYLESS_FORALL = "dafny-bodyless-forall"
    BODYLESS_LOOP = "dafny-bodyless-loop"
    BODYLESS = "dafny-bodyless-proof"


@dataclass(frozen=True, slots=True)
class Token:
    kind: Literal["word", "symbol", "literal", "malformed"]
    text: str
    line: int
    offset: int = -1
    # Inside a balanced `(...)` or `[...]`, where no declaration can start.
    nested: bool = False


# A prime belongs to an identifier only after its first character. Consume exactly
# one character or escape so a stray quote cannot swallow subsequent statements.
_CHAR = re.compile(r"'([^'\\\n]|\\(?:u[\da-fA-F]{4}|U\{[\da-fA-F_]+\}|[^uU\n]))'")
_WORD = re.compile(r"[a-zA-Z_?][a-zA-Z_?'0-9]*|[0-9][0-9a-zA-Z_]*")


def _comment_end(text: str, pos: int) -> int | None:
    depth = 1
    while pos < len(text):
        if text.startswith("/*", pos):
            depth += 1
            pos += 2
        elif text.startswith("*/", pos):
            depth -= 1
            pos += 2
            if not depth:
                return pos
        else:
            pos += 1
    return None


def _string_end(text: str, pos: int, verbatim: bool) -> int | None:
    while pos < len(text):
        if verbatim and text.startswith('""', pos):
            pos += 2
        elif text[pos] == '"':
            return pos + 1
        elif not verbatim and text[pos] == "\n":
            return None
        elif not verbatim and text[pos] == "\\":
            if text.startswith("\\\n", pos):
                return None
            pos += 2
        else:
            pos += 1
    return None


def tokenize(text: str) -> Iterator[Token]:
    """Yield significant tokens, or an explicit error at the opening delimiter."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    pos, line = 0, 1
    while pos < len(text):
        start = pos
        ch = text[pos]
        if ch.isspace():
            pos += 1
        elif text.startswith("//", pos):
            pos = text.find("\n", pos)
            if pos < 0:
                return
        elif text.startswith("/*", pos):
            end = _comment_end(text, pos + 2)
            if end is None:
                yield Token("malformed", "/*", line)
                return
            pos = end
        elif ch == '"' or text.startswith('@"', pos):
            verbatim = ch == "@"
            end = _string_end(text, pos + (2 if verbatim else 1), verbatim)
            if end is None:
                yield Token("malformed", ch, line)
                return
            yield Token("literal", text[pos:end], line, pos)
            pos = end
        elif ch == "'":
            match = _CHAR.match(text, pos)
            if not match:
                yield Token("malformed", ch, line)
                return
            yield Token("literal", match[0], line, pos)
            pos = match.end()
        elif match := _WORD.match(text, pos):
            yield Token("word", match[0], line, pos)
            pos = match.end()
        else:
            yield Token("symbol", ch, line, pos)
            pos += 1
        line += text.count("\n", start, pos)


_CLOSE = {"(": ")", "[": "]", "{": "}"}


def _pairs(tokens: list[Token]) -> dict[int, int]:
    """Index balanced groups once, including nested attribute arguments."""
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for i, token in enumerate(tokens):
        if token.text in _CLOSE:
            stack.append(i)
        elif stack and token.text == _CLOSE[tokens[stack[-1]].text]:
            pairs[stack.pop()] = i
    return pairs


def _nest(tokens: list[Token], pairs: dict[int, int]) -> list[Token]:
    """Mark every token that lies inside a balanced `(...)` or `[...]`."""
    marked: list[Token] = []
    closers: list[int] = []
    for i, t in enumerate(tokens):
        while closers and i >= closers[-1]:
            closers.pop()
        marked.append(Token(t.kind, t.text, t.line, t.offset, True) if closers else t)
        if t.text in {"(", "["} and i in pairs:
            closers.append(pairs[i])
    return marked


_ATTRIBUTES = {
    "axiom": Rule.AXIOM,
    "only": Rule.ONLY,
    "verifyonly": Rule.ONLY,
    "assumecrossmodule": Rule.ASSUME,
    "assumecrossmoduletermination": Rule.TERMINATION_FALSE,
}


def _at(tokens: list[Token], i: int) -> str:
    return tokens[i].text if 0 <= i < len(tokens) else ""


# Built-in operands that take a state label: `old@L(x)`.
_LABELED_OPERANDS = {"old", "fresh", "unchanged"}


def _is_state_label(tokens: list[Token], pairs: dict[int, int], i: int) -> bool:
    """Whether the `@` at `i`, in front of a word, labels the state of a call.

    The reference grammar reads `name@Label(args)` as a call in the state at
    `Label` only if the `@` directly follows the name or its explicit type
    arguments, with nothing in between, and `old`, `fresh` and `unchanged`
    take a label wherever an `@` follows them. Arguments must follow the
    label. Every other `@` starts an attribute: after whitespace, after `)`
    or `]`, and at the start of a declaration.
    """
    if i == 0 or _at(tokens, i + 2) != "(" or i + 2 not in pairs:
        return False
    label = tokens[i + 1].text
    if label in _NOT_TYPES and not label[0].isdigit():
        return False  # A reserved word is no label.
    previous = tokens[i - 1]
    if previous.text in _LABELED_OPERANDS:
        return True
    if previous.offset < 0 or previous.offset + len(previous.text) != tokens[i].offset:
        return False
    if previous.kind == "word":
        return _is_name(tokens, i - 1)
    return previous.text == ">"


def _attributes(tokens: list[Token], hits: list[tuple[int, Rule]]) -> list[Token]:
    """Check attributes and remove them from the declaration/statement stream.

    A state label (`K@L()`, `old@L(x)`) is not an attribute and stays in the
    stream with its arguments. Its name is still checked like an attribute
    name, so that no reading of an `@` can hide an attribute.
    """
    pairs = _pairs(tokens)
    code: list[Token] = []
    attribute_end = -1
    for i, t in enumerate(tokens):
        label = False
        if t.text == "{" and _at(tokens, i + 1) == ":":
            name = _at(tokens, i + 2).lower()
            arg = i + 3
            end = pairs.get(i)
        elif t.text == "@" and i + 1 < len(tokens) and tokens[i + 1].kind == "word":
            name = tokens[i + 1].text.lower()
            arg = i + 3
            end = pairs.get(i + 2) if _at(tokens, i + 2) == "(" else i + 1
            label = i > attribute_end and _is_state_label(tokens, pairs, i)
            if label:
                code.append(t)
        else:
            if i > attribute_end:
                code.append(t)
            elif t.text == "assume":
                # Arguments can themselves contain statement expressions.
                rule = Rule.ASSUME_FALSE if _at(tokens, i + 1) == "false" else Rule.ASSUME
                hits.append((t.line, rule))
            continue
        if end is None:
            hits.append((t.line, Rule.MALFORMED))
            continue
        rule = Rule.EXTERN if name.startswith("extern") else _ATTRIBUTES.get(name)
        if name in {"verify", "termination"} and any(
            tokens[j].text == "false" for j in range(arg, end)
        ):
            rule = Rule.VERIFY_FALSE if name == "verify" else Rule.TERMINATION_FALSE
        if rule:
            hits.append((t.line, rule))
        if not label:
            attribute_end = max(attribute_end, end)
    return code


_PROOFS = {"lemma", "method", "function", "predicate", "constructor", "iterator"}
_DECLARATIONS = _PROOFS | {
    "module",
    "class",
    "trait",
    "datatype",
    "codatatype",
    "newtype",
    "type",
    "const",
    "var",
    "import",
    "export",
}
_CLAUSES = {"requires", "ensures", "reads", "modifies", "decreases", "invariant"}
_MODIFIERS = {"ghost", "static", "opaque", "twostate"}
# Reserved words that can start a declaration.
_DECLARATION_START = _DECLARATIONS | _MODIFIERS | {"abstract", "include"}
# Not reserved: a keyword only directly before one of the listed words, and an
# ordinary identifier anywhere else.
_CONTEXTUAL = {
    "least": {"predicate", "lemma"},
    "greatest": {"predicate", "lemma"},
    "inductive": {"predicate", "lemma"},
    "replaceable": {"module"},
}
# Not reserved: range keywords in a `for` header only.
_FOR_RANGE = {"to", "downto"}
# Statements that cannot continue an expression in any position.
_TERMINATORS = {"return", "while", "for", "print", "break", "continue"}
# Keywords that sit between two operands or header parts.
_INFIX = {"in", "!in", "then", "else", "case", "returns", "yields", "yield"}
_BINDERS = {"forall", "exists", "set", "iset", "map", "imap"}
_STATEMENT_EXPRESSIONS = {"assert", "assume", "expect", "reveal"}
# Keywords that can only start an operand.
_PREFIX = _BINDERS | _STATEMENT_EXPRESSIONS | {"if", "match", "new", "multiset", "calc"}
_NOT_TYPES = (
    _CLAUSES
    | _DECLARATION_START
    | _TERMINATORS
    | _INFIX
    | _STATEMENT_EXPRESSIONS
    | {"is", "as", "if", "match", "new", "calc", "forall", "exists"}
    | {"true", "false", "null", "this", "old", "fresh", "unchanged", "allocated"}
)
_SCALAR_TYPE = re.compile(r"int|real|bool|char|nat|string|object\??|ORDINAL|bv[0-9]+")
_ARROWS = {"->", "-->", "~>"}
_LIST_CLAUSES = {"decreases", "reads", "modifies"}
# Tokens that start an expression and never a statement.
_EXPRESSION_ONLY = {"true", "false", "null", "fresh", "unchanged", "allocated", "exists"} | {
    "!",
    "-",
    "|",
}
# Every word that can end or redirect a header scan. All must be reserved words,
# because an identifier with one of these names would otherwise hide a clause.
TERMINATING_KEYWORDS = frozenset(
    w
    for w in _DECLARATION_START | _CLAUSES | _TERMINATORS | _INFIX | _PREFIX | {"by", "is", "as"}
    if w.isalpha()
)
CONTEXTUAL_KEYWORDS = frozenset(_CONTEXTUAL) | _FOR_RANGE
CLAUSE_KEYWORDS = frozenset(_CLAUSES)
# A forall statement can only follow one of these tokens.
_STATEMENT_START = {"{", "}", ";", ":", "=>"}
# Longest first. Operators are joined only when their characters are adjacent.
_OPERATORS = (
    "<==>",
    "...",
    "==>",
    "<==",
    "-->",
    "==",
    "!=",
    "<=",
    ">=",
    ":=",
    "::",
    ":|",
    ":-",
    "=>",
    "->",
    "~>",
    "&&",
    "||",
    "..",
    "!!",
)


_OPERATOR_STARTS = frozenset(operator[0] for operator in _OPERATORS)


def _operators(tokens: list[Token]) -> list[Token]:
    """Join multi-character operators so `<`, `>`, `:` and `|` stay unambiguous."""
    merged: list[Token] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.kind == "symbol" and t.text in _OPERATOR_STARTS:
            for operator in _OPERATORS:
                part = tokens[i : i + len(operator)]
                if len(part) == len(operator) and all(
                    p.kind == "symbol" and p.text == ch and p.offset == t.offset + k
                    for k, (p, ch) in enumerate(zip(part, operator, strict=True))
                ):
                    t = Token("symbol", operator, t.line, t.offset)
                    i += len(operator) - 1
                    break
            else:
                following = tokens[i + 1] if i + 1 < len(tokens) else None
                if (
                    t.text == "!"
                    and following is not None
                    and following.text == "in"
                    and following.offset == t.offset + 1
                ):
                    t = Token("symbol", "!in", t.line, t.offset)
                    i += 1
        merged.append(t)
        i += 1
    return merged


def _is_name(tokens: list[Token], i: int) -> bool:
    if not 0 <= i < len(tokens) or tokens[i].kind != "word":
        return False
    text = tokens[i].text
    return not text[0].isdigit() and text not in _NOT_TYPES


def _type_end(tokens: list[Token], pairs: dict[int, int], i: int, cautious: bool) -> int | None:
    """Return the index after the type starting at `i`, or None if none starts there.

    Type arguments are consumed only when they form a complete type list.
    """
    if _at(tokens, i) == "(":
        if i not in pairs:
            return None
        end = pairs[i] + 1
    elif _is_name(tokens, i):
        scalar = _SCALAR_TYPE.fullmatch(tokens[i].text) is not None
        end = i + 1
        while _at(tokens, end) == "." and _is_name(tokens, end + 1):
            end += 2
            scalar = False
        if _at(tokens, end) == "<" and not scalar:
            arguments = 1
            j = _type_end(tokens, pairs, end + 1, False)
            while j is not None and _at(tokens, j) == ",":
                j = _type_end(tokens, pairs, j + 1, False)
                arguments += 1
            if (
                j is not None
                and _at(tokens, j) == ">"
                and not (cautious and arguments > 1 and _at(tokens, j + 1) == "{")
            ):
                end = j + 1
    else:
        return None
    if _at(tokens, end) in _ARROWS:
        result = _type_end(tokens, pairs, end + 1, cautious)
        if result is not None:
            return result
    return end


def _type_parameters_end(tokens: list[Token], pairs: dict[int, int], i: int) -> int | None:
    """Return the index after the `<...>` type parameter list opening at `i`."""
    depth = 0
    while i < len(tokens):
        t = tokens[i]
        if t.text == "<":
            depth += 1
        elif t.text == ">":
            depth -= 1
            if not depth:
                return i + 1
        elif t.text == "(" and i in pairs:
            i = pairs[i]
        elif t.kind != "word" and t.text not in {",", "+", "-", "*", "!"}:
            return None
        i += 1
    return None


def _starts_declaration(tokens: list[Token], i: int) -> bool:
    """Whether the token at `i` can begin a declaration.

    A member name cannot, and neither can any word inside parentheses or
    square brackets: the `ghost` of a parameter (`(ghost g: int)`) or of a
    result (`returns (ghost r: int)`) is not a declaration.
    """
    if not 0 <= i < len(tokens) or tokens[i].nested or _at(tokens, i - 1) == ".":
        return False
    word = _at(tokens, i)
    return word in _DECLARATION_START or _at(tokens, i + 1) in _CONTEXTUAL.get(word, ())


def _ends_body(tokens: list[Token], i: int) -> bool:
    """Whether the token at `i` may follow the closing brace of a declaration body."""
    return _at(tokens, i) in {"", "}", ";", "by"} or _starts_declaration(tokens, i)


def _is_let(tokens: list[Token], pairs: dict[int, int], i: int) -> bool:
    """Whether the `var` or `ghost var` at `i` binds a value, unlike a field."""
    i += 2 if tokens[i].text == "ghost" else 1
    while i < len(tokens):
        word = tokens[i].text
        if word in {":=", ":|", ":-"}:
            return True
        if word in {";", "{", "}"} or word in _CLAUSES or _starts_declaration(tokens, i):
            return False
        i = pairs.get(i, i) + 1 if word in _CLOSE else i + 1
    return False


def _ends_clause(tokens: list[Token], pairs: dict[int, int], i: int) -> bool:
    """Whether the token at `i`, after a `;`, shows that the `;` ended a clause."""
    word = _at(tokens, i)
    if word == "var" or (word == "ghost" and _at(tokens, i + 1) == "var"):
        return not _is_let(tokens, pairs, i)
    if word == "yield" and _at(tokens, i + 1) in _CLAUSES:
        return True
    return word in _CLAUSES | {"", "{", "}", ";", "by"} or _starts_declaration(tokens, i)


def _only_expression(tokens: list[Token], i: int) -> bool:
    """Whether the token at `i` starts an expression but can never start a statement."""
    if not 0 <= i < len(tokens):
        return False
    t = tokens[i]
    return t.kind == "literal" or t.text[0].isdigit() or t.text in _EXPRESSION_ONLY


def _modifiers(tokens: list[Token], start: int) -> set[str]:
    i = start - 1
    # Legacy `function method` and `predicate method` are one declaration.
    if tokens[start].text == "method" and _at(tokens, i) in {"function", "predicate"}:
        i -= 1
    if tokens[start].text in _CONTEXTUAL.get(_at(tokens, i), ()):
        i -= 1
    found: set[str] = set()
    while _at(tokens, i) in _MODIFIERS:
        found.add(tokens[i].text)
        i -= 1
    return found


def _clauses(
    parser: _expr.Parser,
    i: int,
    declaration: bool,
    guard: bool = False,
    calls: bool = True,
    loop: bool = False,
    expression_body: bool = False,
) -> tuple[int, bool, bool]:
    """Parse the clauses at `i`, after an optional `;` continuation of a guard.

    Returns the index after them, whether an `ensures` was read and whether a
    `;` ended the statement. Raises `ParseError` where an expression is not
    well formed. `loop` marks the clauses of a loop, where a `;` can end
    the last clause in front of the body. `expression_body` marks a
    declaration whose body is an expression (a function or a predicate).
    """
    tokens, pairs = parser.tokens, parser.pairs
    ensures = False
    clause = ""
    while True:
        context = _expr.Context(cautious=clause in _LIST_CLAUSES)
        if not guard:
            if _at(tokens, i) == "yield" and _at(tokens, i + 1) in _CLAUSES:
                i += 1
            clause = _at(tokens, i)
            if clause not in _CLAUSES:
                return i, ensures, False
            ensures |= clause == "ensures"
            context = _expr.Context(cautious=clause in _LIST_CLAUSES)
            i += 1
            if clause in {"requires", "ensures"} and _at(tokens, i + 1) == ":":
                if not _is_name(tokens, i):
                    raise _expr.ParseError(i, "expected a label")
                i += 2
            starred = _at(tokens, i) == "*" and clause in _LIST_CLAUSES
            i = i + 1 if starred else parser.expression(i, context)
        while True:
            word = _at(tokens, i)
            if word == "," and clause in _LIST_CLAUSES | {"invariant"}:
                starred = _at(tokens, i + 1) == "*" and clause in _LIST_CLAUSES
                i = i + 2 if starred else parser.expression(i + 1, context)
                continue
            if word != ";":
                break
            if declaration:
                # At the top level of a clause a `;` is the deprecated
                # terminator whatever precedes it, also a call: the reference
                # grammar reads no `K(); e` there. Whether the brace after it
                # is a body is decided at the brace. Two readings are kept
                # stricter than that. Before a token that cannot follow a
                # clause, and before a brace that does not end the
                # declaration, the `;` continues a statement expression, which
                # is then parsed in full. In a function or predicate, whose
                # body is an expression and cannot be told from a display, a
                # brace directly after `K();` is read as the value of a
                # statement expression and never as the body.
                lead = expression_body and i in parser.calls and _at(tokens, i + 1) == "{"
                display = i + 1 in pairs and not _ends_body(tokens, pairs[i + 1] + 1)
                if not lead and _ends_clause(tokens, pairs, i + 1) and not display:
                    # Deprecated clause terminator.
                    i += 1
                    break
            elif loop and not guard and _loop_body_follows(parser, i):
                # Deprecated terminator of the last clause of a loop, before
                # its body.
                i += 1
                break
            elif not (
                _only_expression(tokens, i + 1) or (guard and calls and _at(tokens, i - 1) == ")")
            ):
                if _at(tokens, i + 1) not in _CLAUSES:
                    return i, ensures, True
                i += 1
                break
            # A statement expression `S; e`, whose value is what follows.
            i = parser.expression(i + 1, context)
        guard = False


def _declaration(parser: _expr.Parser, start: int) -> tuple[bool, int | None]:
    tokens, pairs = parser.tokens, parser.pairs
    kind = tokens[start].text
    legacy = kind == "method" and _at(tokens, start - 1) in {"function", "predicate"}
    expression_body = legacy or kind in {"function", "predicate"}
    required = kind == "lemma" or (kind == "method" and "ghost" in _modifiers(tokens, start))
    i = start + 1
    if _is_name(tokens, i) or (
        i < len(tokens)
        and tokens[i].kind == "word"
        and _at(tokens, i + 1) in {"(", "<", "[", "..."}
    ):
        i += 1
    if _at(tokens, i) == "<":
        i = _type_parameters_end(tokens, pairs, i) or i
    signature = i
    if _at(tokens, i) == "...":
        # The signature inherited by a refinement.
        i += 1
    else:
        while _at(tokens, i) in {"(", "["}:
            i = parser.close(i) + 1
        if _at(tokens, i) in {"returns", "yields"}:
            i = parser.close(parser.expect(i + 1, "(") - 1) + 1
        if _at(tokens, i) == ":":
            end = _type_end(tokens, pairs, i + 1, False)
            if end is None:
                raise _expr.ParseError(i + 1, "expected a result type")
            i = end
    while True:
        i, ensures, _ = _clauses(parser, i, True, expression_body=expression_body)
        required |= ensures
        if _at(tokens, i) != ";":
            break
        # A `;` after a signature or a clause does not end a declaration header.
        i += 1
    if _at(tokens, i) == "{":
        end = parser.close(i)
        placeholder = _at(tokens, i - 1) == "..." and i - 1 != signature
        if placeholder or _at(tokens, i + 1) == "case" or not _ends_body(tokens, end + 1):
            # Not a body that ends its declaration: the header was misread.
            return True, i
        if not expression_body and not _statement_block(parser, i):
            raise _expr.ParseError(i, EXPRESSION_BLOCK)
        return False, i
    if _at(tokens, i) in {"", "}"} or _starts_declaration(tokens, i):
        return required, None
    raise _expr.ParseError(i, "expected a clause, a body or the next declaration")


def _loop_body_follows(parser: _expr.Parser, i: int) -> bool:
    """Whether the `;` at `i` ends the last clause of a loop in front of its body.

    It does after an expression that is not exactly a call, before a brace
    that holds statements and is followed by the next statement or the end of
    the enclosing block. After a call the `;` is still read as the start of a
    statement expression, which keeps `invariant K(); {...}` reported.
    """
    tokens, pairs = parser.tokens, parser.pairs
    if i in parser.calls or _at(tokens, i + 1) != "{" or i + 1 not in pairs:
        return False
    after = pairs[i + 1] + 1
    follows = _at(tokens, after) in {"", "{", "}"} or (
        tokens[after].kind == "word" and _at(tokens, after) not in {"in", "as", "is"}
    )
    return follows and _statement_block(parser, i + 1)


# Why a brace after a header is not accepted as a statement body.
EXPRESSION_BLOCK = "expected a statement block, found an expression in braces"


def _statement_block(parser: _expr.Parser, i: int) -> bool:
    """Whether the balanced brace at `i` opens a block of statements.

    The body of a method-like declaration, of a loop and of a `forall`
    statement is a block of statements. A brace whose whole content reads as
    one expression or a list of expressions up to the closing brace (`{1}`,
    `{x}`, `{1, 2}`, `{a + b}`, `{K(); 1}`, `{{1}}`, a comprehension) is an
    expression in braces and never a body. An empty block is a body, and so
    is every block that does not read that way: a statement ends in `;` or in
    a block, or starts with a keyword that starts no expression, and none of
    these is an element of a display.

    One form reads both ways and is a statement here: a `match` whose arms
    are all empty or blocks of statements (`match d { case A => {} }`), the
    usual shape of a proof by cases. It is recognized wherever a statement
    can start in the block, so also after other statements
    (`assert P; match d { case A => {} }`). Deliberately strict: any other
    block that holds nothing but empty blocks (`{ { } }`, `{ K(); { } }`) also
    reads as a display of empty sets and is not accepted as a body.

    Fails closed: a block that is nested too deeply to be read is not
    accepted as a body, whatever it holds.
    """
    end = parser.close(i)
    if end == i + 1 or (_at(parser.tokens, i + 1) == "..." and end == i + 2):
        return True
    try:
        try:
            parser.group(i)
        except _expr.NestingError:
            return False
        except _expr.ParseError:
            return True
        return _statement_sequence(parser, i + 1, end)
    except (_expr.ParseError, RecursionError):
        # Nothing was learned about the block, so it is not known to be a body.
        return False


# Keywords that start a statement which is also read inside an expression.
_STATEMENT_KEYWORDS = _STATEMENT_EXPRESSIONS | {"calc", "var", "ghost", ":-"}
_BINDING_OPERATORS = {":=", ":|", ":-"}


def _statement_sequence(parser: _expr.Parser, i: int, end: int) -> bool:
    """Disambiguate a display by consuming complete statements up to a final match."""
    at = parser.at
    while i < end:
        if at(i) == "match":
            i = _match_end(parser, i, end)
            if i == end:
                return True
            if at(i) == ";":
                i += 1
        elif at(i) in _STATEMENT_KEYWORDS:
            i = parser.statement_end(i)
        else:
            start = i
            if parser.is_identifier(i):
                i = parser.suffixes(i + 1)
            elif at(i) in _CLOSE:
                i = parser.suffixes(parser.group(i))
            else:
                return False
            if at(i) == ";" and parser.is_call(start, i):
                i += 1
                continue
            if not parser.is_identifier(start):
                return False
            while at(i) == "," and parser.is_identifier(i + 1):
                i = parser.suffixes(i + 2)
            if at(i) not in _BINDING_OPERATORS:
                return False
            i = parser.expression(i + 1, _expr.Context(semi=False))
            while at(i) == ",":
                i = parser.expression(i + 1, _expr.Context(semi=False))
            i = parser.expect(i, ";")
    return False


def _match_end(parser: _expr.Parser, i: int, end: int) -> int:
    """Consume a match with only empty arms or statement blocks."""
    at = parser.at
    j = parser.expression(i + 1, _expr.Context(semi=False))
    braced = at(j) == "{"
    if braced:
        end = parser.close(j)
        j += 1
    if at(j) != "case":
        parser.fail(j, "expected case")
    while j < end and at(j) == "case":
        while at(j) != "=>":
            if j >= end or at(j) in {"{", "}", ",", ";", ""}:
                parser.fail(j, "expected case pattern")
            j = parser.close(j) + 1 if at(j) in {"(", "["} else j + 1
        j += 1
        while j < end and at(j) == "{":
            if not _statement_block(parser, j):
                parser.fail(j, "expected statement block")
            j = parser.close(j) + 1
    if j != end:
        parser.fail(j, "unexpected arm value")
    return j + int(braced)


# What may follow the last, untyped bound variable of a `forall` statement.
_AFTER_FORALL_VARIABLES = frozenset(_CLAUSES | {"{"})


def _forall(parser: _expr.Parser, start: int, statement: bool) -> tuple[bool, int | None]:
    tokens = parser.tokens
    i = start + 1
    ended = False
    if _at(tokens, i) not in _CLAUSES | {"{"}:
        if _at(tokens, i) == "(" and _at(tokens, parser.close(i) + 1) != "::":
            # Parenthesized bound variables, as in older forall statements.
            if parser.domain(i + 1, follow=frozenset({")"})) != parser.close(i):
                raise _expr.ParseError(i, "expected bound variables")
            i = parser.close(i) + 1
        else:
            i = parser.domain(i, semi=False, follow=_AFTER_FORALL_VARIABLES)
        term = _at(tokens, i) == "::"
        if term:
            if not statement:
                return False, None
            i = parser.expression(i + 1)
            if _at(tokens, i) not in _CLAUSES:
                # A quantifier after all: no clause can make it an obligation.
                return False, None
        i, ensures, ended = _clauses(parser, i, False, guard=True, calls=not term)
    else:
        ensures = False
    if not ended:
        i, later, ended = _clauses(parser, i, False)
        ensures |= later
    if _at(tokens, i) == "{" and not ended:
        if not _statement_block(parser, i):
            raise _expr.ParseError(i, EXPRESSION_BLOCK)
        return False, i
    if ended or _at(tokens, i) in {"", "}"}:
        return ensures, None
    raise _expr.ParseError(i, "expected a clause, a body or ';'")


def _loop(parser: _expr.Parser, start: int) -> tuple[bool, int | None]:
    tokens = parser.tokens
    i = start + 1
    alternative = False
    if tokens[start].text == "for":
        if not _is_name(tokens, i):
            raise _expr.ParseError(i, "expected a loop variable")
        i += 1
        if _at(tokens, i) == ":":
            end = _type_end(tokens, parser.pairs, i + 1, False)
            if end is None:
                raise _expr.ParseError(i + 1, "expected a type")
            i = end
        i = parser.expression(parser.expect(i, ":="))
        # The start value continues as a statement expression exactly where
        # the end value and a `while` guard do.
        while _at(tokens, i) == ";" and (
            _only_expression(tokens, i + 1) or _at(tokens, i - 1) == ")"
        ):
            i = parser.expression(i + 1)
        if _at(tokens, i) not in _FOR_RANGE:
            raise _expr.ParseError(i, "expected 'to' or 'downto'")
        i = i + 2 if _at(tokens, i + 1) == "*" else parser.expression(i + 1)
        guard = True
    elif _at(tokens, i) in {"...", "*"}:
        # The guard inherited by a refinement, or a nondeterministic guard.
        i += 1
        guard = False
    elif _at(tokens, i) in _CLAUSES or (_at(tokens, i) == "{" and _at(tokens, i + 1) == "case"):
        # An alternative loop. Any other brace here starts a guard expression.
        alternative = True
        guard = False
    else:
        i = parser.expression(i)
        guard = True
    ended = False
    if guard:
        i, _, ended = _clauses(parser, i, False, guard=True, loop=True)
    if not ended:
        i, _, ended = _clauses(parser, i, False, loop=True)
    if _at(tokens, i) == "{" and not ended:
        parser.close(i)
        if alternative and _at(tokens, i + 1) == "case":
            return False, i
        if _at(tokens, i + 1) != "case":
            if not _statement_block(parser, i):
                raise _expr.ParseError(i, EXPRESSION_BLOCK)
            return False, i
    return True, None


def _body(parser: _expr.Parser, start: int, statement: bool = False) -> tuple[bool, int | None]:
    """Return whether a required body is missing, and the body brace if present.

    `statement` marks a `forall` known to be at statement position. A header
    that does not parse is reported as missing its body, for every kind of
    header: the scan fails closed and never guesses where an unreadable header
    ends, so nothing in it (a `ghost` parameter, a `var`) is taken for the
    start of the next declaration.
    """
    kind = parser.tokens[start].text
    try:
        if kind in _PROOFS:
            return _declaration(parser, start)
        if kind == "forall":
            return _forall(parser, start, statement)
        return _loop(parser, start)
    except (_expr.ParseError, RecursionError):
        return True, None


def lex(text: str) -> list[Token]:
    """Tokenize `text` and join its multi-character operators, keeping attributes."""
    return _operators(list(tokenize(text)))


def bracket_pairs(tokens: list[Token]) -> dict[int, int]:
    """Map the index of every balanced opening bracket to its closing bracket."""
    return _pairs(tokens)


def type_end(tokens: list[Token], pairs: dict[int, int], i: int, cautious: bool) -> int | None:
    """Return the index after the type starting at `i`, or None if none starts there."""
    return _type_end(tokens, pairs, i, cautious)


def statement_block(text: str) -> bool:
    """Whether `text`, a balanced `{...}`, is accepted as a block of statements."""
    tokens = lex(text)
    return _statement_block(_expr.Parser(tokens), 0)


_SCANNED = _PROOFS | {"forall", "while", "for", "trait", "module"}


def _trivial_ensures(parser: _expr.Parser, start: int) -> bool:
    tokens = parser.tokens
    if _at(tokens, start + 1) == ":" and _is_name(tokens, start):
        start += 2
    if _at(tokens, start) not in {"true", "("}:
        return False
    try:
        end = parser.expression(start)
    except _expr.ParseError:
        return False
    if _at(tokens, end) not in _CLAUSES | {"{"} and not _ends_body(tokens, end):
        return False
    return any(t.text == "true" for t in tokens[start:end]) and all(
        t.text in {"true", "&&", "(", ")"} for t in tokens[start:end]
    )


def scan(text: str, allowed_abstract_modules: tuple[str, ...] = ()) -> list[tuple[Rule, int]]:
    """Report policy violations in line order. Exceptions apply only to missing bodies."""
    hits: list[tuple[int, Rule]] = []
    raw = list(tokenize(text))
    if raw and raw[-1].kind == "malformed":
        hits.append((raw.pop().line, Rule.MALFORMED))
    tokens = _attributes(_operators(raw), hits)
    pairs = _pairs(tokens)
    tokens = _nest(tokens, pairs)
    parser = _expr.Parser(tokens, pairs)
    modules: list[tuple[int, str, bool]] = []
    refinements: set[int] = set()
    inherited_methods: set[int] = set()
    trait_bodies: set[int] = set()
    # Declaration body brace -> whether it holds statements rather than an expression.
    bodies: dict[int, bool] = {}
    braces: list[int] = []
    for i, t in enumerate(tokens):
        while modules and i >= modules[-1][0]:
            modules.pop()
        word = t.text
        following = _at(tokens, i + 1)
        if word in _SCANNED and _at(tokens, i - 1) == ".":
            # A member name never starts a declaration or statement.
            continue
        if word == "{":
            braces.append(i)
        elif word == "}" and braces:
            braces.pop()
        elif word == "trait":
            j = i + 1
            while j < len(tokens) and tokens[j].text not in {"{", ";", "}"} | _DECLARATIONS:
                j += 1
            if j in pairs and tokens[j].text == "{":
                trait_bodies.add(j)
        elif word == "module":
            j = i + 2
            while _at(tokens, j) == "." and j + 1 < len(tokens):
                j += 2
            refines = _at(tokens, j) == "refines"
            local_name = "".join(token.text for token in tokens[i + 1 : j])
            while j < len(tokens) and tokens[j].text not in {"{", ";", "}"} | _DECLARATIONS:
                j += 1
            if j in pairs and tokens[j].text == "{":
                name = (modules[-1][1] + "." if modules else "") + local_name
                allowed = _at(tokens, i - 1) == "abstract" and name in allowed_abstract_modules
                if refines and _at(tokens, i - 1) != "abstract":
                    refinements.add(j)
                modules.append((pairs[j], name, allowed))
        elif word == "by" and following == "method" and _at(tokens, i + 2) == "{":
            bodies[i + 2] = True
        elif word == "replaceable" and following == "module":
            hits.append((t.line, Rule.REPLACEABLE))
        elif word == "assume":
            hits.append((t.line, Rule.ASSUME_FALSE if following == "false" else Rule.ASSUME))
        elif word == "ensures" and _trivial_ensures(parser, i + 1):
            hits.append((t.line, Rule.ENSURES_TRUE))
        elif word == "witness" and following == "*":
            hits.append((t.line, Rule.WITNESS_STAR))
        elif word == "..." and _at(tokens, i - 1) == "{" and any(b in refinements for b in braces):
            # An inherited method may replay base statements with `...;`.
            if following == "}" or (
                following == ";"
                and _at(tokens, i + 2) == "}"
                and braces[-1] not in inherited_methods
                and (braces[-1] in bodies or braces[-1] in refinements)
            ):
                hits.append((t.line, Rule.REFINEMENT_ELISION))
        elif word == "decreases" and following == "*":
            hits.append((t.line, Rule.DECREASES_STAR))
        elif word in {"while", "for"}:
            if _body(parser, i)[0]:
                hits.append((t.line, Rule.BODYLESS_LOOP))
        elif word == "forall":
            # Position decides: at the start of a statement in a method-like body
            # this is a forall statement whatever its range contains.
            enclosing = next((bodies[b] for b in reversed(braces) if b in bodies), False)
            statement = enclosing and _at(tokens, i - 1) in _STATEMENT_START
            if _body(parser, i, statement)[0]:
                hits.append((t.line, Rule.BODYLESS_FORALL))
        elif word in _PROOFS and not (word in {"function", "predicate"} and following == "method"):
            missing, body = _body(parser, i)
            if body is not None:
                legacy = word == "method" and _at(tokens, i - 1) in {"function", "predicate"}
                # A refining method or constructor may splice base statements with `...;`,
                # whether its signature is abbreviated or repeated in full.
                if word in {"method", "constructor"} and not legacy:
                    inherited_methods.add(body)
                bodies[body] = word not in {"function", "predicate"} and not legacy
            # Only instance members of a trait are abstract. Static ones are concrete.
            abstract = (
                bool(braces)
                and braces[-1] in trait_bodies
                and "static" not in _modifiers(tokens, i)
            )
            if missing and not abstract and not (modules and modules[-1][2]):
                hits.append((t.line, Rule.BODYLESS))
    return [(rule, line) for line, rule in sorted(hits, key=lambda hit: hit[0])]


# The parser reads this module's tokens and helpers, so it is bound last. Either
# module can be imported first.
import shadow_stack.dafny_expr as _expr  # noqa: E402
