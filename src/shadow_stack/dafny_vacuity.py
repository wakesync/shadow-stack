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
    "field",
}
_CLAUSES = {"requires", "ensures", "reads", "modifies", "decreases", "invariant"}
_MODIFIERS = {"ghost", "static", "opaque", "twostate", "least", "greatest", "inductive"}
_CLAUSE_END = (
    _CLAUSES
    | _DECLARATIONS
    | _MODIFIERS
    | {"", "{", "}", ";", "by", "abstract", "replaceable", "include"}
)
# Only these may follow the closing brace of a declaration body.
_BODY_END = _CLAUSE_END - _CLAUSES - {"{"}
# Statements that cannot continue an expression in any position.
_TERMINATORS = {"return", "while", "for", "print", "break", "continue"}
# Keywords that sit between two operands or header parts.
_INFIX = {"in", "!in", "then", "else", "to", "downto", "case", "returns", "yields", "yield"}
_BINDERS = {"forall", "exists", "set", "iset", "map", "imap"}
_STATEMENT_EXPRESSIONS = {"assert", "assume", "expect", "reveal"}
# Keywords that can only start an operand.
_PREFIX = _BINDERS | _STATEMENT_EXPRESSIONS | {"if", "match", "new", "multiset", "calc"}
_NOT_TYPES = (
    _CLAUSES
    | _DECLARATIONS
    | _MODIFIERS
    | _TERMINATORS
    | _INFIX
    | _STATEMENT_EXPRESSIONS
    | {"is", "as", "if", "match", "new", "calc", "forall", "exists"}
    | {"true", "false", "null", "this", "old", "fresh", "unchanged", "allocated"}
)
_SCALAR_TYPE = re.compile(r"int|real|bool|char|nat|string|object\??|ORDINAL|bv[0-9]+")
_ARROWS = {"->", "-->", "~>"}
_LIST_CLAUSES = {"decreases", "reads", "modifies"}
# A forall statement can only follow one of these tokens.
_STATEMENT_START = {"{", "}", ";", ":", "=>"}
# Longest first. Operators are joined only when their characters are adjacent.
_OPERATORS = (
    "<==>",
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


def _modifiers(tokens: list[Token], start: int) -> set[str]:
    i = start - 1
    # Legacy `function method` and `predicate method` are one declaration.
    if tokens[start].text == "method" and _at(tokens, i) in {"function", "predicate"}:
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

    `statement` marks a `forall` known to be at statement position.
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
    lets = 0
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
        if word in _CLAUSES and _at(tokens, i - 1) != ".":
            clause = word
            required |= word == "ensures"
            operand = False
            context.clear()
            lets = 0
        elif word == ";" and lets:
            lets -= 1
            operand = False
        elif word in {";", "}", ")", "]"} or word in _TERMINATORS:
            break
        elif word == "var" and not operand and (clause or not declaration):
            lets += 1
        elif word in _DECLARATIONS:
            break
        elif word == "by" and lets and _at(tokens, i + 1) == "{" and i + 1 in pairs:
            # The proof block of an assert-by statement expression.
            i = pairs[i + 1]
            lets -= 1
            operand = False
        elif word in {"(", "["}:
            if i not in pairs:
                break
            i = pairs[i]
            operand = True
        elif word == "{":
            if i not in pairs:
                break
            end = pairs[i]
            expression = not operand
            if operand and context and context[-1] == "match":
                context.pop()
                expression = True
            elif (_at(tokens, i + 1) == "case" and not alternative) or (
                declaration and _at(tokens, end + 1) not in _BODY_END
            ):
                expression = True
            if not expression:
                return False, i
            i = end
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
            # `to` and `downto` are ordinary identifiers outside loop headers.
            operand = word in {"to", "downto"} and not operand
        elif word in _PREFIX:
            if operand:
                break
            following = i + 1
            if word in {"forall", "exists"} or (word in _BINDERS and _is_name(tokens, following)):
                context.append("binder")
            elif word == "match":
                context.append("match")
            elif word in _STATEMENT_EXPRESSIONS:
                lets += 1
            elif word == "calc" and _at(tokens, following) == "{" and following in pairs:
                i = pairs[following]
        elif t.kind == "symbol":
            operand = False
        elif operand:
            # Two adjacent operands: the next statement or declaration starts here.
            break
        else:
            operand = True
        i += 1
    return required, None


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
            if after in _CLAUSE_END:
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
