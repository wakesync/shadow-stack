"""Lexical Dafny policy checks, independent of solver availability.

Missing bodies are found by walking each declaration, loop and ``forall`` header
with an operand/operator state machine instead of inspecting one previous token:

* A brace met while an operand is still expected (after any operator, ``|``,
  ``,``, ``:=``, ``::``, ``in``, ``then``, ``else``, a clause keyword, a loop or
  ``for`` header keyword, ...) is always an expression, never a body.
* ``<`` and ``>`` are brackets only while a type is being parsed: after ``:``,
  ``is`` and ``as``, and in the type parameters that follow a declaration name.
  Everywhere else they are relational operators.
* ``|`` opens a cardinality where an operand is expected. After an operand it is
  the range bar of the innermost binder, else closes the open cardinality, else
  is a binary operator.
* ``::`` is consumed by the innermost open quantifier or comprehension, so a
  ``forall`` is an expression only when a ``::`` reaches its own binder.

Intentional fail-closed choices where token-level analysis is ambiguous:

* Outside type contexts ``F<T> {`` is read as two comparisons, so the brace is an
  expression. Parenthesize explicit type applications that end a clause.
* In comma-separated clauses (``decreases``, ``reads``, ``modifies``) the form
  ``e as T<A, B> {`` is read as comparisons. Scalar built-in types never take
  type arguments. Parenthesize the type test or conversion to disambiguate.
* A ``forall`` at statement position (after ``{``, ``}``, ``;``, a label or a
  case arrow inside a method-like body) is a statement even if a ``::`` appears
  to reach its binder. Elsewhere only a ``::`` that reaches its own binder makes
  it an expression.
* ``{ case`` only opens a ``match`` or an alternative loop, never a proof body.
* A brace that is followed by anything other than the end of its declaration is
  an expression, and two adjacent operands end the construct being checked.
* ``static`` trait members are concrete and need bodies like any other member.
* When a header scan stops at a token that cannot start the next declaration
  (the scan lost track of the expression), any later ``ensures`` clause of the
  same header still makes the declaration or ``forall`` statement reported, even
  if a body follows. Losing track never hides an obligation.
* A ``;`` after a clause (deprecated syntax) does not end a declaration header.
* A ``;`` ends a statement or header only where the expression before it is
  complete. It continues a statement expression (``K(); e``, ``assert p; e``,
  ``var x := a; e``) while a ``var``, ``assert``, ``assume``, ``expect`` or
  ``reveal`` is open and while an ``if`` still awaits its ``else``. Otherwise:
  in a declaration clause it continues unless a clause, a body or the next
  declaration follows. In a loop guard or the range of a ``forall`` statement
  it continues after a call. In a clause of a loop or ``forall`` statement it
  continues only before a token that cannot start a statement (a literal,
  ``!``, ``-``, ``|``, ...), because the next statement could otherwise supply
  a body. Parenthesize other statement expressions there: ``(K(); P(x))``.
* An ``if`` that still awaits its ``else`` when a clause or a body brace is met
  means the scan lost track, which is handled as above. A brace is classified
  first, by the one rule that every scan shares: the block of a ``match``, a
  display, a comprehension or a lambda body is consumed as an expression before
  any open ``if`` or ``var`` is consulted, so it can never be taken for a body.
* The fallback that follows a lost scan starts from the constructs that were
  open where the scan stopped (``var``, ``if``, ``match``), never from nothing.
* ``...`` stands for an inherited signature after a declaration name and for an
  inherited guard directly after ``while``. Anywhere else it is an operator, so
  a brace after it is never a body.

Only reserved words end a header scan, and only where a declaration can start:
after a complete operand, outside any bracket and not as a member name after
``.``. Words that Dafny reserves only in context (``least``, ``greatest``,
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


_ATTRIBUTES = {
    "axiom": Rule.AXIOM,
    "only": Rule.ONLY,
    "assumecrossmodule": Rule.ASSUME,
    "assumecrossmoduletermination": Rule.TERMINATION_FALSE,
}


def _at(tokens: list[Token], i: int) -> str:
    return tokens[i].text if 0 <= i < len(tokens) else ""


def _attributes(tokens: list[Token], hits: list[tuple[int, Rule]]) -> list[Token]:
    """Check attributes and remove them from the declaration/statement stream."""
    pairs = _pairs(tokens)
    code: list[Token] = []
    attribute_end = -1
    for i, t in enumerate(tokens):
        if t.text == "{" and _at(tokens, i + 1) == ":":
            name = _at(tokens, i + 2).lower()
            arg = i + 3
            end = pairs.get(i)
        elif t.text == "@" and i + 1 < len(tokens) and tokens[i + 1].kind == "word":
            name = tokens[i + 1].text.lower()
            arg = i + 3
            end = pairs.get(i + 2) if _at(tokens, i + 2) == "(" else i + 1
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
# The operator that may sit between `calc` and its block.
_CALC_OPERATORS = {"==", "!=", "<", ">", "<=", ">=", "<==>", "==>", "<=="}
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


def _operators(tokens: list[Token]) -> list[Token]:
    """Join multi-character operators so `<`, `>`, `:` and `|` stay unambiguous."""
    merged: list[Token] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.kind == "symbol":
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
    """Whether the token at `i` can begin a declaration. A member name cannot."""
    if _at(tokens, i - 1) == ".":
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
    return word in _CLAUSES | {"", "{", "}", ";", "by"} or _starts_declaration(tokens, i)


def _only_expression(tokens: list[Token], i: int) -> bool:
    """Whether the token at `i` starts an expression but can never start a statement."""
    if not 0 <= i < len(tokens):
        return False
    t = tokens[i]
    return t.kind == "literal" or t.text[0].isdigit() or t.text in _EXPRESSION_ONLY


def _expression_brace(
    tokens: list[Token],
    pairs: dict[int, int],
    i: int,
    operand: bool,
    context: list[str],
    declaration: bool,
    alternative: bool = False,
) -> bool:
    """Whether the paired brace at `i` belongs to an expression, so is not a body.

    The single decision shared by the header scan, its handling of open `if`
    and `var` expressions and the lost-scan fallback. It reads the brace and
    the innermost open construct only, never the open `if`/`var` expressions:
    those are consulted only for a brace that this function calls a body.
    """
    if not operand:
        # A display, a comprehension term, a lambda body or any other operand.
        return True
    if context and context[-1] == "match":
        return True
    if _at(tokens, i + 1) == "case" and not alternative:
        return True
    return declaration and not _ends_body(tokens, pairs[i] + 1)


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


def _body(
    tokens: list[Token], pairs: dict[int, int], start: int, statement: bool = False
) -> tuple[bool, int | None]:
    """Return whether a required body is missing, and the body brace if present.

    `statement` marks a `forall` known to be at statement position. Both results
    are set when the scan lost track before a brace that looks like the body.
    """
    kind = tokens[start].text
    declaration = kind in _PROOFS
    required = kind in {"lemma", "while", "for"} or (
        kind == "method" and "ghost" in _modifiers(tokens, start)
    )
    i = start + 1
    alternative = kind == "while" and _at(tokens, i) in _CLAUSES | {"{"}
    # True once a complete operand has been read, so that only an operator,
    # a clause or the body can follow.
    operand = False
    # Open constructs: "own" (this forall), "binder", their "-range" forms once
    # the range bar was read, "card" and "match".
    context: list[str] = []
    # Open expressions that a `;` does not end, innermost last: a "let" until
    # its own `;`, an "if" until its `else`.
    pending: list[str] = []
    clause = ""
    if declaration:
        if _is_name(tokens, i):
            i += 1
        if _at(tokens, i) == "<":
            i = _type_parameters_end(tokens, pairs, i) or i
        operand = True
    elif kind == "forall":
        context.append("own")
    elif alternative and _at(tokens, i + 1) == "case" and i in pairs:
        return False, i
    while i < len(tokens):
        t = tokens[i]
        word = t.text
        if t.kind == "word" and _at(tokens, i - 1) == ".":
            # A member name, whatever its spelling.
            operand = True
        elif word in _CLAUSES and "if" in pending:
            # An `if` without its `else`: the scan lost track.
            break
        elif word in _CLAUSES:
            clause = word
            required |= word == "ensures"
            operand = False
            context.clear()
            pending.clear()
        elif word == "..." and (i == start + 1 if kind == "while" else declaration and not clause):
            # The signature or guard inherited by a refinement.
            operand = True
        elif word == ";" and pending and pending[-1] == "let":
            pending.pop()
            operand = False
        elif word == ";" and (
            pending
            or (declaration and clause and not _ends_clause(tokens, pairs, i + 1))
            or (
                _at(tokens, i - 1) == ")"
                and not clause
                and (kind == "while" or "own-range" in context)
            )
            or (not declaration and _only_expression(tokens, i + 1))
        ):
            # A statement expression `S; e`, whose value is what follows.
            operand = False
        elif word == ";" and (declaration or _at(tokens, i + 1) in _CLAUSES):
            # Deprecated clause terminator: the header continues with another
            # clause, its body or the next declaration.
            operand = True
            context.clear()
            clause = ""
        elif word in {";", "}", ")", "]"} or word in _TERMINATORS:
            break
        elif word == "ghost" and not operand and _at(tokens, i + 1) == "var":
            # `ghost var x := e; rest` is the same let expression as `var`.
            pass
        elif word == "var" and not operand and (clause or not declaration):
            pending.append("let")
        elif operand and _starts_declaration(tokens, i):
            break
        elif (
            word == "by"
            and pending
            and pending[-1] == "let"
            and _at(tokens, i + 1) == "{"
            and i + 1 in pairs
        ):
            # The proof block of an assert-by statement expression.
            i = pairs[i + 1]
            pending.pop()
            operand = False
        elif word in {"(", "["}:
            if i not in pairs:
                break
            i = pairs[i]
            operand = True
        elif word == "{":
            if i not in pairs:
                break
            if not _expression_brace(tokens, pairs, i, operand, context, declaration, alternative):
                if "if" in pending:
                    # A body inside an `if` without its `else`: the scan lost track.
                    break
                return False, i
            if operand and context and context[-1] == "match":
                context.pop()
            i = pairs[i]
            operand = True
        elif word == "|":
            if not operand:
                context.append("card")
            elif context and context[-1] in {"own", "binder"}:
                context[-1] += "-range"
                operand = False
            else:
                j = len(context) - 1
                while j >= 0 and context[j] == "binder-range":
                    j -= 1
                if j >= 0 and context[j] == "card":
                    # Comprehensions without a term end with the cardinality.
                    del context[j:]
                else:
                    operand = False
        elif word == "::":
            j = len(context) - 1
            while j >= 0 and context[j] in {"card", "match"}:
                j -= 1
            if j >= 0:
                if context[j].startswith("own") and not statement:
                    return False, None
                del context[j:]
            operand = False
        elif word in {":", "is", "as"}:
            cautious = word != ":" and clause in _LIST_CLAUSES
            end = _type_end(tokens, pairs, i + 1, cautious) if operand else None
            operand = end is not None
            if end is not None:
                i = end - 1
        elif word == "*":
            # A wildcard where an operand is expected, else multiplication.
            operand = not operand
        elif word in _INFIX:
            if word == "case" and context and context[-1] == "match":
                context.pop()
            elif word == "else" and "if" in pending:
                while pending.pop() != "if":
                    pass
            operand = False
        elif word in _FOR_RANGE and kind == "for" and operand:
            operand = False
        elif word in _PREFIX:
            if operand:
                break
            following = i + 1
            if word in {"forall", "exists"} or (word in _BINDERS and _is_name(tokens, following)):
                context.append("binder")
            elif word == "match":
                context.append("match")
            elif word == "if":
                pending.append("if")
            elif word in _STATEMENT_EXPRESSIONS:
                pending.append("let")
            elif word == "calc":
                # `calc [op] { steps }` is a statement: its value is what follows.
                if _at(tokens, following) in _CALC_OPERATORS:
                    following += 1
                    if _at(tokens, following) == "#" and following + 1 in pairs:
                        following = pairs[following + 1] + 1
                if _at(tokens, following) == "{" and following in pairs:
                    i = pairs[following]
        elif word == ":-":
            # `:- e; rest` is a statement expression unless it completes a binding.
            if not operand:
                pending.append("let")
            operand = False
        elif t.kind == "symbol":
            operand = False
        elif operand:
            # Two adjacent operands: the next statement or declaration starts here.
            break
        else:
            operand = True
        i += 1
    if kind in {"while", "for"}:
        return True, None
    later, body = _lost_tail(tokens, pairs, i, declaration, statement, context, pending)
    return required or later, body


def _lost_tail(
    tokens: list[Token],
    pairs: dict[int, int],
    i: int,
    declaration: bool,
    statement: bool,
    context: list[str],
    pending: list[str],
) -> tuple[bool, int | None]:
    """Look for an `ensures` and a body after a header scan stopped at `i`.

    Stops at once where the header really ends, so this only reads further when
    the scan stopped inside an expression it could not follow. A `;` that the
    scan itself stopped at is final. Any later `;` that may continue a statement
    expression is not an end. Reading too far can only report more, never less.

    `context` and `pending` are the constructs the scan had open at `i`. They
    are continued here, so an enclosing `var`, `if` or `match` is not forgotten.
    Without operand tracking this is coarser than the scan and only ever keeps
    more open: an `else` closes one `if` and leaves every `var` open.
    """
    ensures = False
    body = None
    if not declaration and _at(tokens, i) == ";":
        return ensures, body
    context = [entry for entry in context if entry == "match"]
    pending = list(pending)
    while i < len(tokens):
        word = tokens[i].text
        member = _at(tokens, i - 1) == "."
        # A let expression is not the field declaration it resembles.
        let = word == "var" or (word == "ghost" and _at(tokens, i + 1) == "var")
        if word in {"}", ")", "]"} or (_starts_declaration(tokens, i) and not let):
            break
        if not declaration and (word in _TERMINATORS or (word == "::" and not statement)):
            break
        if word == ";":
            if pending and pending[-1] == "let":
                pending.pop()
            elif not (
                declaration
                or pending
                or _at(tokens, i - 1) == ")"
                or _only_expression(tokens, i + 1)
            ):
                break
        elif member:
            pass
        elif word == "var" or word in _STATEMENT_EXPRESSIONS:
            pending.append("let")
        elif word == "by" and pending and pending[-1] == "let" and _at(tokens, i + 1) == "{":
            # The proof block of an assert-by statement expression, as in the scan.
            if i + 1 not in pairs:
                break
            i = pairs[i + 1]
            pending.pop()
        elif word == "if" or (word == "then" and "if" not in pending):
            # A `then` alone belongs to an `if` that the scan could not read.
            pending.append("if")
        elif word == "else" and "if" in pending:
            del pending[len(pending) - 1 - pending[::-1].index("if")]
        elif word == "match":
            context.append("match")
        elif word == "case" and context:
            context.pop()
        elif word == "ensures":
            ensures = True
        elif word in _CLOSE:
            if i not in pairs:
                break
            if word == "{":
                # The scan's own rule, with every brace taken to follow an operand.
                if not _expression_brace(tokens, pairs, i, True, context, declaration):
                    body = i if declaration else body
                elif context:
                    context.pop()
            i = pairs[i]
        i += 1
    return ensures, body


def lex(text: str) -> list[Token]:
    """Tokenize `text` and join its multi-character operators, keeping attributes."""
    return _operators(list(tokenize(text)))


def bracket_pairs(tokens: list[Token]) -> dict[int, int]:
    """Map the index of every balanced opening bracket to its closing bracket."""
    return _pairs(tokens)


def type_end(tokens: list[Token], pairs: dict[int, int], i: int, cautious: bool) -> int | None:
    """Return the index after the type starting at `i`, or None if none starts there."""
    return _type_end(tokens, pairs, i, cautious)


_SCANNED = _PROOFS | {"forall", "while", "for", "trait", "module"}


def scan(text: str, allowed_abstract_modules: tuple[str, ...] = ()) -> list[tuple[Rule, int]]:
    """Report policy violations in line order. Exceptions apply only to missing bodies."""
    hits: list[tuple[int, Rule]] = []
    raw = list(tokenize(text))
    if raw and raw[-1].kind == "malformed":
        hits.append((raw.pop().line, Rule.MALFORMED))
    tokens = _operators(_attributes(raw, hits))
    pairs = _pairs(tokens)
    modules: list[tuple[int, str, bool]] = []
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
            local_name = "".join(token.text for token in tokens[i + 1 : j])
            while j < len(tokens) and tokens[j].text not in {"{", ";", "}"} | _DECLARATIONS:
                j += 1
            if j in pairs and tokens[j].text == "{":
                name = (modules[-1][1] + "." if modules else "") + local_name
                allowed = _at(tokens, i - 1) == "abstract" and name in allowed_abstract_modules
                modules.append((pairs[j], name, allowed))
        elif word == "by" and following == "method" and _at(tokens, i + 2) == "{":
            bodies[i + 2] = True
        elif word == "replaceable" and following == "module":
            hits.append((t.line, Rule.REPLACEABLE))
        elif word == "assume":
            hits.append((t.line, Rule.ASSUME_FALSE if following == "false" else Rule.ASSUME))
        elif word == "ensures" and following == "true":
            after = _at(tokens, i + 2)
            if after in _CLAUSES | {"{"} or _ends_body(tokens, i + 2):
                hits.append((t.line, Rule.ENSURES_TRUE))
        elif word == "decreases" and following == "*":
            hits.append((t.line, Rule.DECREASES_STAR))
        elif word in {"while", "for"}:
            if _body(tokens, pairs, i)[0]:
                hits.append((t.line, Rule.BODYLESS_LOOP))
        elif word == "forall":
            # Position decides: at the start of a statement in a method-like body
            # this is a forall statement whatever its range contains.
            enclosing = next((bodies[b] for b in reversed(braces) if b in bodies), False)
            statement = enclosing and _at(tokens, i - 1) in _STATEMENT_START
            if _body(tokens, pairs, i, statement)[0]:
                hits.append((t.line, Rule.BODYLESS_FORALL))
        elif word in _PROOFS and not (word in {"function", "predicate"} and following == "method"):
            missing, body = _body(tokens, pairs, i)
            if body is not None:
                legacy = word == "method" and _at(tokens, i - 1) in {"function", "predicate"}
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
