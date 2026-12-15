"""Lexical Dafny policy checks, independent of solver availability."""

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


# A prime belongs to an identifier only after its first character. Consume exactly
# one character or escape so a stray quote cannot swallow subsequent statements.
_CHAR = re.compile(r"'([^'\\\n]|\\(?:u[\da-fA-F]{4}|U\{[\da-fA-F_]+\}|[^uU\n]))'")
_WORD = re.compile(r"[a-zA-Z_?][a-zA-Z_?'0-9]*|[0-9]+")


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
            yield Token("literal", text[pos:end], line)
            pos = end
        elif ch == "'":
            match = _CHAR.match(text, pos)
            if not match:
                yield Token("malformed", ch, line)
                return
            yield Token("literal", match[0], line)
            pos = match.end()
        elif match := _WORD.match(text, pos):
            yield Token("word", match[0], line)
            pos = match.end()
        else:
            yield Token("symbol", ch, line)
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
_STATEMENTS = {"assert", "assume", "return", "while", "for", "print", "break", "continue"}
_CLAUSES = {"requires", "ensures", "reads", "modifies", "decreases", "invariant"}
# At an operand position a brace starts a display, not a declaration body.
_OPERAND = (
    _CLAUSES
    | {"in", "then", "else", "if", "iset", "set", "multiset", "calc", "match"}
    | set("=!<>+-*/%&:,≤≥≠∈∉∧\u2228⇒⇔")
)
_CLAUSE_END = (
    _CLAUSES
    | _DECLARATIONS
    | {
        "",
        "{",
        "}",
        ";",
        "ghost",
        "twostate",
        "least",
        "greatest",
        "static",
        "opaque",
        "by",
        "abstract",
        "replaceable",
    }
)


def _expression_brace(tokens: list[Token], i: int, end: int, declaration: bool) -> bool:
    # A declaration body ends the declaration. Displays and match expressions
    # can instead continue into operators, more clauses or the actual body.
    following = _at(tokens, end + 1)
    if declaration and (following not in _CLAUSE_END or following in _CLAUSES | {"{"}):
        return True
    prev = tokens[i - 1].text
    before = _at(tokens, i - 2)
    if prev == "*" and before in {"reads", "decreases", "while", "to", "downto"}:
        return False
    if prev == ">" and before not in {"=", "-"}:
        # A type test can end in nested generic arguments (is C<D<int>>).
        depth = 1
        for j in range(i - 2, -1, -1):
            part = tokens[j].text
            if part == ">":
                depth += 1
            elif part == "<":
                depth -= 1
                if not depth:
                    return _at(tokens, j - 2) not in {"is", "as", "."}
            elif part in _CLAUSES or part in {"{", "}", ";", "="}:
                break
    if prev == "|":
        # Distinguish |{x}| and || {x} from a body following |s|.
        return before in _OPERAND or before == "|"
    return prev in _OPERAND or _at(tokens, i + 1) == "case"


def _bodyless(tokens: list[Token], pairs: dict[int, int], start: int) -> bool:
    kind = tokens[start].text
    modifier = start - 1
    while _at(tokens, modifier) in {"static", "opaque"}:
        modifier -= 1
    required = kind == "lemma" or (kind == "method" and _at(tokens, modifier) == "ghost")
    declaration = kind in _PROOFS
    required |= kind in {"while", "for"}
    in_expression = not declaration
    alternative_loop = kind == "while" and _at(tokens, start + 1) in _CLAUSES | {"{"}
    lets = 0
    i = start + 1
    while i < len(tokens):
        word = tokens[i].text
        if word == "var" and in_expression and tokens[i - 1].text in _OPERAND | {";"}:
            lets += 1
        elif word == ";" and lets:
            lets -= 1
        elif (
            word in _DECLARATIONS or word in {";", "}"} or (not declaration and word in _STATEMENTS)
        ):
            break
        elif kind == "forall" and not required and word == ":" and _at(tokens, i + 1) == ":":
            # A quantified expression, not a proof statement.
            return False
        if word in _CLAUSES:
            in_expression = True
            required |= word == "ensures"
        if alternative_loop and word == "{" and _at(tokens, i + 1) == "case":
            return False
        if (
            word == "{"
            and i in pairs
            and not (in_expression and _expression_brace(tokens, i, pairs[i], declaration))
        ):
            return False
        if word in _CLOSE:
            if i not in pairs:
                break
            i = pairs[i] + 1
        else:
            i += 1
    return required


def scan(text: str, allowed_abstract_modules: tuple[str, ...] = ()) -> list[tuple[Rule, int]]:
    """Report policy violations in line order. Exceptions apply only to missing bodies."""
    hits: list[tuple[int, Rule]] = []
    raw = list(tokenize(text))
    if raw and raw[-1].kind == "malformed":
        hits.append((raw.pop().line, Rule.MALFORMED))
    tokens = _attributes(raw, hits)
    pairs = _pairs(tokens)
    modules: list[tuple[int, str, bool]] = []
    trait_bodies: set[int] = set()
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
        elif word in {"while", "for", "forall"}:
            if _bodyless(tokens, pairs, i):
                rule = Rule.BODYLESS_FORALL if word == "forall" else Rule.BODYLESS_LOOP
                hits.append((t.line, rule))
        elif word in _PROOFS and not (modules and modules[-1][2]):
            if braces and braces[-1] in trait_bodies:
                continue
            # Legacy `function method` and `predicate method` are one declaration.
            if word in {"function", "predicate"} and following == "method":
                continue
            if _bodyless(tokens, pairs, i):
                hits.append((t.line, Rule.BODYLESS))
    return [(rule, line) for line, rule in sorted(hits, key=lambda hit: hit[0])]
