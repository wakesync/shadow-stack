"""Statement locks for formal specifications. This is a syntactic declaration lock.

It does not trace semantic dependencies through helper `def` or `spec fn` bodies.
Proof admissions (`assume false`, `sorry`) belong to vacuity and verification-integrity checks.

Locked declarations by language:
- Dafny: top-level `include "..."`, `module ... refines ...` (and attributed/modified
  module headers), `class`/`trait ... extends ...`, all contract-bearing callables
  (`method`, `lemma`, `function`, `predicate`, `constructor`, `iterator`, including
  `twostate`/`least`/`greatest`/`inductive`/`ghost`/`opaque`/`static`/`abstract`/`protected`
  modifiers, `function method`/`predicate method`, and preceding `{:...}`/`@Attr` attributes)
  with their `requires`, `ensures`, `reads`, `modifies`, `decreases` (and `yield` variants),
  plus loop `invariant` clauses bound to their enclosing callable.
- Quint: all module-level `temporal`, `assume`, `val`, `pure val`, and 0-arg `def`/`pure def`
  declarations (excluding `action`, `var`, `const`, `type`, `run`, `import`, `export`, and
  nested local bindings inside bodies), qualified by module name.
- Lean 4: `theorem`, `lemma`, and `axiom` declarations (with preceding `@[...]` attributes
  and modifiers, qualified by active `namespace`), plus `variable` and `universe` hypotheses
  in enclosing scopes.
- Verus / Rust: `fn` declarations with preceding `#[...]` attributes and contiguous prefix
  modifiers (`pub(...)`, `open`, `closed`, `spec`, `proof`, `exec`, `broadcast`, `unsafe`,
  `const`, `async`) and specification clauses (`requires`, `ensures`, `recommends`,
  `decreases`, `opens_invariants`, `no_unwind`), qualified by enclosing `mod`/`impl`/`trait`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

from shadow_stack import dafny_expr
from shadow_stack.cache import DEFAULT_SKIP_DIRS
from shadow_stack.config import ConfigError, load_config
from shadow_stack.dafny_vacuity import Token, lex, type_end
from shadow_stack.patch_guard import path_matches_any

_SUFFIX = {"quint": "qnt", "dafny": "dfy", "lean": "lean", "verus": "rs"}
_SKIP_DIRS = DEFAULT_SKIP_DIRS | {"target"}


@dataclass(frozen=True)
class Contracts:
    lock_file: str = "verify/contracts.lock"
    languages: tuple[str, ...] = ("quint", "dafny")
    require_postcondition: tuple[str, ...] = ()
    globs: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: {k: (f"specs/**/*.{s}",) for k, s in _SUFFIX.items()}
    )
    shared: bool = False


def _relative(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or "\\" in value
        or ":" in value
        or any(ord(c) < 32 for c in value)
        or ".git" in Path(value).parts
        or Path(value).is_absolute()
        or ".." in Path(value).parts
        or not Path(value).parts
    ):
        raise ConfigError("Expected nonempty repository-relative path or glob")
    return value


def _patterns(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError("Expected nonempty list of strings")
    return tuple(_relative(x) for x in cast(list[object], raw))


def _lock_path(root: Path, name: str) -> Path:
    resolved_root = root.resolve()
    path = root / name
    if (
        not path.resolve().is_relative_to(resolved_root)
        or ".git" in path.resolve().relative_to(resolved_root).parts
        or name.endswith("/")
        or path.is_symlink()
        or path.is_dir()
        or any(ch in name for ch in "*?")
    ):
        raise ConfigError("Invalid contracts.lock_file")
    return path


def parse(raw: dict[str, Any], root: Path) -> Contracts:
    defaults = Contracts()
    if raw.keys() - {"languages", "lock_file", "globs", "require_postcondition"}:
        raise ConfigError("Unknown contracts field")
    name = _relative(raw.get("lock_file", defaults.lock_file))
    _lock_path(root, name)
    languages = _patterns(raw.get("languages", list(defaults.languages)))
    if set(languages) - _SUFFIX.keys() or len(set(languages)) != len(languages):
        raise ConfigError("Invalid contracts.languages")
    required = raw.get("require_postcondition", [])
    post = () if required == [] else _patterns(required)
    if post and "dafny" not in languages:
        raise ConfigError("require_postcondition requires dafny")
    globs: dict[str, tuple[str, ...]] = {
        lang: (f"specs/**/*.{_SUFFIX[lang]}",) for lang in languages
    }
    if "globs" in raw:
        custom = raw["globs"]
        if isinstance(custom, dict):
            mapping = cast(dict[str, Any], custom)
            if not mapping or mapping.keys() - set(languages):
                raise ConfigError("Invalid contracts.globs")
            globs.update({lang: _patterns(patterns) for lang, patterns in mapping.items()})
        else:
            common = _patterns(custom)
            globs = {lang: common for lang in languages}
    resolved_root = root.resolve()
    for pattern in (*post, *(p for patterns in globs.values() for p in patterns)):
        prefix = root
        for part in Path(pattern).parts:
            if "*" in part or "?" in part:
                break
            prefix = prefix / part
        if not prefix.resolve().is_relative_to(resolved_root):
            raise ConfigError("Contract glob escapes repository")
    return Contracts(name, languages, post, globs, isinstance(raw.get("globs"), list))


@dataclass(frozen=True, slots=True)
class _Tok:
    kind: Literal["word", "symbol", "literal"]
    text: str
    offset: int


_CLOSE_MAP = {"(": ")", "[": "]", "{": "}"}
_OPEN_SET = frozenset(_CLOSE_MAP.keys())
_CLOSE_SET = frozenset(_CLOSE_MAP.values())


def _strict_pairs(tokens: list[Token] | list[_Tok]) -> dict[int, int]:
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for i, tok in enumerate(tokens):
        if tok.kind == "literal":
            continue
        w = tok.text
        if w in _OPEN_SET:
            stack.append(i)
        elif w in _CLOSE_SET:
            if not stack or _CLOSE_MAP[tokens[start := stack.pop()].text] != w:
                raise ValueError("Unbalanced delimiters")
            pairs[start] = i
    if stack:
        raise ValueError("Unclosed delimiter")
    return pairs


def _at(tokens: list[Token] | list[_Tok], i: int) -> str:
    return tokens[i].text if 0 <= i < len(tokens) else ""


# ---------------------------------------------------------------------------
# Dafny extraction (using Wave 1 dafny_vacuity.lex + dafny_expr.Parser)
# ---------------------------------------------------------------------------

_DAFNY_CALLABLES = frozenset(
    {"method", "lemma", "function", "predicate", "constructor", "iterator"}
)
_DAFNY_SCOPES = frozenset({"module", "class", "trait", "datatype", "codatatype", "newtype"})
_DAFNY_HEADER_CLAUSES = frozenset({"requires", "ensures", "reads", "modifies", "decreases"})
_DAFNY_ALL_CLAUSES = _DAFNY_HEADER_CLAUSES | {"invariant"}
_DAFNY_LIST_CLAUSES = frozenset({"reads", "modifies", "decreases"})
_DAFNY_PREFIX_MODS = frozenset(
    {
        "ghost",
        "twostate",
        "least",
        "greatest",
        "inductive",
        "opaque",
        "static",
        "abstract",
        "protected",
    }
)
_DAFNY_MODULE_MODS = frozenset({"abstract", "replaceable"})
_DAFNY_DECL_START = (
    _DAFNY_CALLABLES
    | _DAFNY_SCOPES
    | {"type", "const", "var", "import", "export", "include"}
    | {"ghost", "static", "opaque", "twostate", "abstract", "protected"}
)
_DAFNY_CONTEXTUAL: dict[str, set[str]] = {
    "least": {"predicate", "lemma"},
    "greatest": {"predicate", "lemma"},
    "inductive": {"predicate", "lemma"},
    "replaceable": {"module"},
}
_DAFNY_LABELED_OPERANDS = frozenset({"old", "fresh", "unchanged"})
_DAFNY_NOT_LABEL = (
    _DAFNY_ALL_CLAUSES
    | _DAFNY_DECL_START
    | {"return", "while", "for", "print", "break", "continue"}
    | {"in", "!in", "then", "else", "case", "returns", "yields", "yield"}
    | {"assert", "assume", "expect", "reveal", "is", "as", "if", "match", "new", "calc"}
    | {"forall", "exists", "true", "false", "null", "this", "old", "fresh", "unchanged"}
    | {"allocated"}
)


def _is_dafny_name(tokens: list[Token], i: int) -> bool:
    if not 0 <= i < len(tokens) or tokens[i].kind != "word":
        return False
    text = tokens[i].text
    return not text[0].isdigit() and text not in _DAFNY_NOT_LABEL


def _is_dafny_state_label(tokens: list[Token], pairs: dict[int, int], i: int) -> bool:
    if i == 0 or _at(tokens, i + 2) != "(" or (i + 2) not in pairs:
        return False
    label = tokens[i + 1].text
    if label in _DAFNY_NOT_LABEL and not label[0].isdigit():
        return False
    prev = tokens[i - 1]
    if prev.text in _DAFNY_LABELED_OPERANDS:
        return True
    if prev.offset < 0 or prev.offset + len(prev.text) != tokens[i].offset:
        return False
    if prev.kind == "word":
        return _is_dafny_name(tokens, i - 1)
    return prev.text == ">"


def _strip_dafny_attributes(
    raw: list[Token], raw_pairs: dict[int, int]
) -> tuple[list[Token], list[int], dict[int, int]]:
    """Strip `{:...}` and `@Attr(...)` (not state labels), preserving index mapping."""
    code: list[Token] = []
    orig_idx: list[int] = []
    attr_end_to_start: dict[int, int] = {}
    attr_end = -1
    for i, t in enumerate(raw):
        if i <= attr_end:
            continue
        if t.text == "{" and _at(raw, i + 1) == ":":
            end = raw_pairs[i]
            attr_end_to_start[end] = i
            attr_end = end
        elif t.text == "@" and i + 1 < len(raw) and raw[i + 1].kind == "word":
            if _is_dafny_state_label(raw, raw_pairs, i):
                code.append(t)
                orig_idx.append(i)
            else:
                end = raw_pairs[i + 2] if _at(raw, i + 2) == "(" and (i + 2) in raw_pairs else i + 1
                attr_end_to_start[end] = i
                attr_end = end
        else:
            code.append(t)
            orig_idx.append(i)
    return code, orig_idx, attr_end_to_start


def _mark_dafny_nested(tokens: list[Token], pairs: dict[int, int]) -> list[Token]:
    marked: list[Token] = []
    closers: list[int] = []
    for i, t in enumerate(tokens):
        while closers and i >= closers[-1]:
            closers.pop()
        marked.append(Token(t.kind, t.text, t.line, t.offset, True) if closers else t)
        if t.text in {"(", "["} and i in pairs:
            closers.append(pairs[i])
    return marked


def _dafny_starts_declaration(tokens: list[Token], i: int) -> bool:
    if not 0 <= i < len(tokens) or tokens[i].nested or _at(tokens, i - 1) == ".":
        return False
    w = tokens[i].text
    return w in _DAFNY_DECL_START or _at(tokens, i + 1) in _DAFNY_CONTEXTUAL.get(w, set())


def _dafny_ends_body(tokens: list[Token], i: int) -> bool:
    return _at(tokens, i) in {"", "}", ";", "by"} or _dafny_starts_declaration(tokens, i)


def _dafny_is_let(tokens: list[Token], pairs: dict[int, int], i: int) -> bool:
    i += 2 if _at(tokens, i) == "ghost" else 1
    while i < len(tokens):
        w = tokens[i].text
        if w in {":=", ":|", ":-"}:
            return True
        if w in {";", "{", "}"} or w in _DAFNY_ALL_CLAUSES or _dafny_starts_declaration(tokens, i):
            return False
        i = pairs.get(i, i) + 1 if w in _OPEN_SET else i + 1
    return False


def _dafny_ends_clause(tokens: list[Token], pairs: dict[int, int], i: int) -> bool:
    w = _at(tokens, i)
    if w == "var" or (w == "ghost" and _at(tokens, i + 1) == "var"):
        return not _dafny_is_let(tokens, pairs, i)
    if w == "yield" and _at(tokens, i + 1) in _DAFNY_ALL_CLAUSES:
        return True
    return w in _DAFNY_ALL_CLAUSES | {"", "{", "}", ";", "by"} or _dafny_starts_declaration(
        tokens, i
    )


def _dafny_type_params_end(tokens: list[Token], pairs: dict[int, int], i: int) -> int | None:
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


def _fmt_dafny(tokens: list[Token], start: int, end: int) -> str:
    """Format Dafny tokens preserving semantically significant adjacency (`K@L`, `<<`, `>>`)."""
    if start >= end:
        return ""
    parts = [tokens[start].text]
    for k in range(start + 1, end):
        prev = tokens[k - 1]
        curr = tokens[k]
        adjacent = prev.offset >= 0 and prev.offset + len(prev.text) == curr.offset
        if adjacent and (
            curr.text == "@"
            or prev.text == "@"
            or (prev.text == curr.text and prev.text in {"<", ">"})
        ):
            parts.append(curr.text)
        else:
            parts.append(" " + curr.text)
    return "".join(parts)


def _parse_dafny_clause_expr(
    parser: dafny_expr.Parser,
    code: list[Token],
    pairs: dict[int, int],
    start: int,
    clause_kw: str,
    expression_body: bool,
    symbol: str,
    *,
    is_loop: bool = False,
) -> int:
    ctx = dafny_expr.Context(cautious=clause_kw in _DAFNY_LIST_CLAUSES)
    k = start
    if clause_kw in _DAFNY_LIST_CLAUSES and _at(code, k) == "*":
        k += 1
    else:
        try:
            k = parser.expression(k, ctx)
        except dafny_expr.ParseError as exc:
            raise ValueError(f"{symbol}: {exc}") from exc

    previous = start - 1
    while True:
        if k <= previous:
            raise ValueError("clause parser failed to advance")
        previous = k
        w = _at(code, k)
        if w == "," and (clause_kw in _DAFNY_LIST_CLAUSES or is_loop):
            if clause_kw in _DAFNY_LIST_CLAUSES and _at(code, k + 1) == "*":
                k += 2
            else:
                try:
                    k = parser.expression(k + 1, ctx)
                except dafny_expr.ParseError as exc:
                    raise ValueError(f"{symbol}: {exc}") from exc
            continue
        if w != ";":
            break
        if not is_loop:
            lead = expression_body and k in parser.calls and _at(code, k + 1) == "{"
            display = (k + 1) in pairs and not _dafny_ends_body(code, pairs[k + 1] + 1)
            if not lead and _dafny_ends_clause(code, pairs, k + 1) and not display:
                break
        else:
            nxt = _at(code, k + 1)
            if nxt in _DAFNY_ALL_CLAUSES | {"", "{", "}", ";"}:
                break
        try:
            k = parser.expression(k + 1, ctx)
        except dafny_expr.ParseError as exc:
            raise ValueError(f"{symbol}: {exc}") from exc
    return k


def _extract_dafny(source: str, require: bool) -> Iterator[tuple[str, str, str]]:
    raw = lex(source)
    if any(t.kind == "malformed" for t in raw):
        raise ValueError("Malformed Dafny token")
    raw_pairs = _strict_pairs(raw)
    code, orig_idx, attr_end_to_start = _strip_dafny_attributes(raw, raw_pairs)
    code_pairs = _strict_pairs(code)
    code = _mark_dafny_nested(code, code_pairs)
    parser = dafny_expr.Parser(code, code_pairs)

    scope_stack: list[tuple[int, str]] = []
    callable_stack: list[tuple[int, str]] = []
    last_callable = "<global>"

    def qualify(local: str) -> str:
        if not scope_stack:
            return local
        return ".".join([*(name for _, name in scope_stack), local])

    def walk_back_attrs(r_idx: int) -> int:
        while r_idx - 1 in attr_end_to_start:
            r_idx = attr_end_to_start[r_idx - 1]
        return r_idx

    i = 0
    n = len(code)
    previous = -1
    while i < n:
        if i <= previous:
            raise ValueError("scanner failed to advance")
        previous = i
        while scope_stack and i >= scope_stack[-1][0]:
            scope_stack.pop()
        while callable_stack and i >= callable_stack[-1][0]:
            callable_stack.pop()

        t = code[i]
        if t.nested or _at(code, i - 1) == ".":
            i += 1
            continue

        word = t.text

        # Top-level include "..." directives.
        if word == "include" and not scope_stack and not callable_stack:
            if i + 1 < n and code[i + 1].kind == "literal":
                raw_s = walk_back_attrs(orig_idx[i])
                yield code[i + 1].text, "include", _fmt_dafny(raw, raw_s, orig_idx[i + 1] + 1)
                i += 2
                continue
            i += 1
            continue

        # Module / class / trait / datatype scoping and refines/extends locking.
        if word in _DAFNY_SCOPES and not callable_stack:
            mod_start = i
            allowed_mods = _DAFNY_MODULE_MODS if word == "module" else _DAFNY_PREFIX_MODS
            while mod_start > 0 and code[mod_start - 1].text in allowed_mods:
                if _at(code, mod_start - 2) == ".":
                    break
                mod_start -= 1
            raw_start = walk_back_attrs(orig_idx[mod_start])

            j = i + 1
            if j < n and code[j].kind == "word":
                name_parts = [code[j].text]
                j += 1
                if word == "module":
                    while _at(code, j) == "." and j + 1 < n and code[j + 1].kind == "word":
                        name_parts.append(code[j + 1].text)
                        j += 2
                local_name = ".".join(name_parts)
            else:
                i += 1
                continue

            has_refines = False
            has_extends = False
            while j < n:
                w = code[j].text
                if w in {"{", ";", "}"}:
                    break
                if w in {"(", "["} and j in code_pairs:
                    j = code_pairs[j] + 1
                    continue
                if w == "<":
                    tp = _dafny_type_params_end(code, code_pairs, j)
                    if tp is not None:
                        j = tp
                        continue
                if w == "refines":
                    has_refines = True
                elif w == "extends":
                    has_extends = True
                elif _dafny_starts_declaration(code, j) and w != "import":
                    break
                j += 1

            qualified = qualify(local_name)
            lock_header = (
                word == "module" and (has_refines or mod_start < i or raw_start < orig_idx[i])
            ) or (word in {"class", "trait"} and has_extends)
            if lock_header and j > i:
                raw_end = orig_idx[j - 1] + 1
                yield qualified, word, _fmt_dafny(raw, raw_start, raw_end)

            if _at(code, j) == "{" and j in code_pairs:
                scope_stack.append((code_pairs[j], local_name))
                i = j + 1
            else:
                i = j
            continue

        # `by method { ... }` attaches its body to the preceding function/predicate.
        if (
            word == "by"
            and _at(code, i + 1) == "method"
            and _at(code, i + 2) == "{"
            and (i + 2) in code_pairs
        ):
            callable_stack.append((code_pairs[i + 2], last_callable))
            i += 3
            continue

        # Contract-bearing callable declarations.
        if word in _DAFNY_CALLABLES and not callable_stack:
            if word == "method" and _at(code, i - 1) in {"function", "predicate", "by"}:
                i += 1
                continue

            mod_start = i
            while mod_start > 0 and code[mod_start - 1].text in _DAFNY_PREFIX_MODS:
                if _at(code, mod_start - 2) == ".":
                    break
                mod_start -= 1
            raw_start = walk_back_attrs(orig_idx[mod_start])

            j: int = i + 1
            is_legacy_method = word in {"function", "predicate"} and _at(code, j) == "method"
            if is_legacy_method:
                j += 1

            if word == "constructor" and (
                j >= n
                or code[j].kind != "word"
                or code[j].text in _DAFNY_HEADER_CLAUSES | {"yield"}
            ):
                local_name = "constructor"
            else:
                if j >= n or code[j].kind != "word":
                    raise ValueError("Missing callable name")
                local_name = code[j].text
                j += 1

            qualified = qualify(local_name)

            if _at(code, j) == "<":
                tp = _dafny_type_params_end(code, code_pairs, j)
                if tp is not None:
                    j = tp
            if _at(code, j) == "...":
                j += 1
            else:
                while _at(code, j) in {"(", "["} and j in code_pairs:
                    j = code_pairs[j] + 1
                if _at(code, j) in {"returns", "yields"}:
                    j += 1
                    if _at(code, j) == "(" and j in code_pairs:
                        j = code_pairs[j] + 1
                if _at(code, j) == ":":
                    end_t = type_end(code, code_pairs, j + 1, False)
                    if end_t is None:
                        raise ValueError(f"{qualified}: expected a result type")
                    j = end_t

            sig_end_c = j
            sig_raw_end = orig_idx[sig_end_c - 1] + 1
            if sig_end_c < n and code[sig_end_c].text in _DAFNY_HEADER_CLAUSES | {"yield", "{"}:
                # Include any trailing attributes attached directly to this declaration header.
                sig_raw_end = orig_idx[sig_end_c]
            signature = _fmt_dafny(raw, raw_start, sig_raw_end)

            clauses: list[tuple[str, str]] = []
            has_ensures = False
            expression_body = is_legacy_method or word in {"function", "predicate"}

            while j < n:
                if _at(code, j) == ";":
                    j += 1
                    continue
                is_yield = _at(code, j) == "yield" and _at(code, j + 1) in _DAFNY_HEADER_CLAUSES
                clause_start_c = j
                clause_kw = _at(code, j + 1) if is_yield else _at(code, j)
                if clause_kw not in _DAFNY_HEADER_CLAUSES:
                    break
                if clause_kw == "ensures":
                    has_ensures = True
                k = j + (2 if is_yield else 1)
                if (
                    clause_kw in {"requires", "ensures"}
                    and k + 1 < n
                    and _is_dafny_name(code, k)
                    and _at(code, k + 1) == ":"
                ):
                    k += 2
                k = _parse_dafny_clause_expr(
                    parser, code, code_pairs, k, clause_kw, expression_body, qualified
                )
                clause_raw_end = orig_idx[k - 1] + 1
                clause_text = _fmt_dafny(raw, orig_idx[clause_start_c], clause_raw_end)
                ckind = f"yield {clause_kw}" if is_yield else clause_kw
                clauses.append((ckind, clause_text))
                j = k + 1 if _at(code, k) == ";" else k

            if require and word != "predicate" and not has_ensures:
                raise ValueError(f"{qualified}: missing ensures")

            has_semantic_mod = any(
                code[m].text in {"least", "greatest", "inductive", "twostate"}
                for m in range(mod_start, i)
            )
            has_attr = raw_start < orig_idx[mod_start] or sig_raw_end - orig_idx[mod_start] > (
                sig_end_c - mod_start
            )
            if word == "lemma" or clauses or has_semantic_mod or has_attr:
                yield qualified, word, signature
                for ckind, ctext in clauses:
                    yield qualified, ckind, f"{signature} {ctext}"

            last_callable = qualified
            if _at(code, j) == "{" and j in code_pairs:
                callable_stack.append((code_pairs[j], qualified))
                i = j + 1
            else:
                i = j
            continue

        # Loop `invariant` clauses inside callable bodies.
        if word == "invariant":
            owner = callable_stack[-1][1] if callable_stack else "<global>"
            k = _parse_dafny_clause_expr(
                parser, code, code_pairs, i + 1, "invariant", False, owner, is_loop=True
            )
            inv_raw_end = orig_idx[k - 1] + 1
            yield owner, "invariant", _fmt_dafny(raw, orig_idx[i], inv_raw_end)
            i = k + 1 if _at(code, k) == ";" else k
            continue

        i += 1


# ---------------------------------------------------------------------------
# Quint extraction (non-nested /* ... */ comments, module-level declarations)
# ---------------------------------------------------------------------------

_QUINT_TOKEN = re.compile(
    r'\s+|"(?:\\.|[^"\\])*"|[\w\u2080-\u209f]+\x27*|:=|==>|&&|\|\||=>|->|<=|>=|!=|==|\.\.\.|\.\.|.',
    re.S,
)
_QUINT_DECL_START = frozenset(
    {
        "val",
        "def",
        "pure",
        "temporal",
        "action",
        "run",
        "type",
        "var",
        "const",
        "assume",
        "import",
        "export",
        "module",
        "nondet",
    }
)


def _lex_quint(source: str) -> list[_Tok]:
    """Tokenize Quint source; Quint block comments `/* ... */` do NOT nest."""
    tokens: list[_Tok] = []
    pos = 0
    n = len(source)
    previous = -1
    while pos < n:
        if pos <= previous:
            raise ValueError("scanner failed to advance")
        previous = pos
        if source.startswith("//", pos):
            end = source.find("\n", pos)
            pos = n if end < 0 else end + 1
        elif source.startswith("/*", pos):
            end = source.find("*/", pos + 2)
            if end < 0:
                raise ValueError("Unterminated comment")
            pos = end + 2
        else:
            m = _QUINT_TOKEN.match(source, pos)
            if not m or m[0] == '"':
                raise ValueError("Unterminated string")
            text = m[0]
            start = pos
            pos = m.end()
            if text.isspace():
                continue
            if text.startswith('"'):
                tokens.append(_Tok("literal", text, start))
            elif text[0].isalnum() or text[0] == "_":
                tokens.append(_Tok("word", text, start))
            else:
                tokens.append(_Tok("symbol", text, start))
    return tokens


def _extract_quint(source: str) -> Iterator[tuple[str, str, str]]:
    toks = _lex_quint(source)
    pairs = _strict_pairs(toks)

    def scan_end(start: int, limit: int) -> int:
        k = start
        while k < limit:
            w = toks[k].text
            if toks[k].kind != "literal" and w in _OPEN_SET:
                k = pairs[k] + 1
                continue
            if w in _QUINT_DECL_START or w == "}":
                break
            k += 1
        return k

    def walk_scope(start: int, end: int, module_name: str | None) -> Iterator[tuple[str, str, str]]:
        i = start
        previous = -1
        while i < end:
            if i <= previous:
                raise ValueError("scanner failed to advance")
            previous = i
            tok = toks[i]
            w = tok.text
            if tok.kind != "literal" and w in _OPEN_SET:
                i = pairs[i] + 1
                continue
            if w == "module" and i + 1 < end and toks[i + 1].kind == "word":
                mod = toks[i + 1].text
                sub_mod = f"{module_name}.{mod}" if module_name else mod
                j = i + 2
                while j < end and toks[j].text != "{":
                    j += 1
                if j < end and j in pairs:
                    yield from walk_scope(j + 1, pairs[j], sub_mod)
                    i = pairs[j] + 1
                    continue
                i = j
                continue

            if module_name is None:
                i += 1
                continue

            is_pure = w == "pure"
            decl_idx = i + 1 if is_pure else i
            decl = _at(toks, decl_idx)

            if decl in {"temporal", "assume", "val", "def"}:
                name_idx = decl_idx + 1
                if name_idx >= end or toks[name_idx].kind != "word":
                    i = decl_idx + 1
                    continue
                name = toks[name_idx].text
                stop = scan_end(name_idx + 1, end)

                # For `def` / `pure def`, lock 0-arg definitions (`def f = ...`, `def f: T = ...`,
                # `def f() = ...`, `def f(): T = ...`); skip parameterized helpers.
                if decl == "def":
                    after_name = name_idx + 1
                    if after_name < stop and toks[after_name].text == "(":
                        close_p = pairs[after_name]
                        if close_p != after_name + 1:
                            i = stop
                            continue

                qual = f"{module_name}.{name}"
                stmt = " ".join(t.text for t in toks[i:stop])
                yield qual, decl, stmt
                i = stop
                continue

            if decl in _QUINT_DECL_START:
                i = scan_end(decl_idx + 1, end)
                continue

            i += 1

    yield from walk_scope(0, len(toks), None)


# ---------------------------------------------------------------------------
# Lean 4 extraction
# ---------------------------------------------------------------------------

_LEAN_CHAR = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)|[^'\\\n])'")
_LEAN_STR = re.compile(r'"(?:\\.|[^"\\])*"', re.S)
_LEAN_FRENCH = re.compile(r"«[^»]*»")
_LEAN_IDENT = re.compile(r"(?!λ)[^\W\d](?:(?!λ)[\w\u2080-\u209f\x27])*")
_LEAN_NUM = re.compile(r"[0-9][0-9A-Za-z_]*")
_LEAN_OP = re.compile(r"\|\|\||<\|>|\|>\.|&&&|\|>|<\||\|\||&&|:=|=>|->|<-|<=|>=|!=|==|::")

_LEAN_MODS = frozenset(
    {"private", "protected", "noncomputable", "unsafe", "partial", "scoped", "local"}
)
_LEAN_DECL_START = frozenset(
    {
        "theorem",
        "lemma",
        "axiom",
        "def",
        "abbrev",
        "opaque",
        "inductive",
        "structure",
        "class",
        "instance",
        "example",
        "namespace",
        "section",
        "end",
        "open",
        "variable",
        "variables",
        "universe",
        "universes",
        "import",
        "export",
        "attribute",
        "deriving",
        "macro",
        "syntax",
        "elab",
        "notation",
        "infix",
        "infixl",
        "infixr",
        "prefix",
        "postfix",
        "set_option",
        "mutual",
    }
)
_LEAN_STOPS = _LEAN_DECL_START | _LEAN_MODS


def _lex_lean(source: str) -> list[_Tok]:
    """Tokenize Lean 4 source: nested `/- ... -/`, `--`, strings, chars, internal primes."""
    tokens: list[_Tok] = []
    pos = 0
    n = len(source)
    depth = 0
    previous = -1
    while pos < n:
        if pos <= previous:
            raise ValueError("scanner failed to advance")
        previous = pos
        if source.startswith("/-", pos):
            depth += 1
            pos += 2
        elif depth:
            if source.startswith("-/", pos):
                depth -= 1
                pos += 2
            else:
                pos += 1
        elif source.startswith("--", pos):
            end = source.find("\n", pos)
            pos = n if end < 0 else end + 1
        elif source[pos].isspace():
            pos += 1
        elif source[pos] == '"':
            m = _LEAN_STR.match(source, pos)
            if not m:
                raise ValueError("Unterminated string")
            tokens.append(_Tok("literal", m[0], pos))
            pos = m.end()
        elif source[pos] == "'":
            m = _LEAN_CHAR.match(source, pos)
            if m:
                tokens.append(_Tok("literal", m[0], pos))
                pos = m.end()
            else:
                tokens.append(_Tok("symbol", "'", pos))
                pos += 1
        elif source[pos] == "«":
            m = _LEAN_FRENCH.match(source, pos)
            if not m:
                raise ValueError("Unterminated quoted identifier")
            tokens.append(_Tok("word", m[0], pos))
            pos = m.end()
        elif m := _LEAN_OP.match(source, pos):
            tokens.append(_Tok("symbol", m[0], pos))
            pos = m.end()
        elif (m := _LEAN_NUM.match(source, pos)) or (m := _LEAN_IDENT.match(source, pos)):
            tokens.append(_Tok("word", m[0], pos))
            pos = m.end()
        else:
            tokens.append(_Tok("symbol", source[pos], pos))
            pos += 1
    if depth:
        raise ValueError("Unterminated comment")
    return tokens


def _fmt_lean(toks: list[_Tok], start: int, end: int) -> str:
    """Format Lean tokens preserving subscript vs application adjacency (`a[i]` vs `a [i]`)."""
    if start >= end:
        return ""
    parts = [toks[start].text]
    for k in range(start + 1, end):
        prev = toks[k - 1]
        curr = toks[k]
        adjacent = prev.offset + len(prev.text) == curr.offset
        if adjacent and curr.text == "[" and (prev.kind == "word" or prev.text in {")", "]", "@"}):
            parts.append("[")
        else:
            parts.append(" " + curr.text)
    return "".join(parts)


def _extract_lean(source: str) -> Iterator[tuple[str, str, str]]:
    toks = _lex_lean(source)
    pairs = _strict_pairs(toks)
    close_to_open = {v: k for k, v in pairs.items()}
    scopes: list[tuple[str, str | None]] = []

    def active_namespace() -> str:
        return ".".join(name for kind, name in scopes if kind == "namespace" and name)

    def read_dotted_name(idx: int) -> tuple[str, int]:
        if idx >= len(toks) or toks[idx].kind != "word":
            return "", idx
        parts = [toks[idx].text]
        j = idx + 1
        while j + 1 < len(toks) and toks[j].text == "." and toks[j + 1].kind == "word":
            parts.append(toks[j + 1].text)
            j += 2
        return ".".join(parts), j

    def is_field_access(idx: int) -> bool:
        if idx <= 0:
            return False
        prev, cur = toks[idx - 1], toks[idx]
        return prev.text == "|>." or (prev.text == "." and prev.offset + 1 == cur.offset)

    def walk_back_prefix(idx: int) -> int:
        r = idx
        while r > 0:
            prev = toks[r - 1]
            if prev.text in _LEAN_MODS and not is_field_access(r - 1):
                r -= 1
                continue
            if prev.text == "]" and (r - 1) in close_to_open:
                open_b = close_to_open[r - 1]
                if open_b > 0 and toks[open_b - 1].text == "@":
                    r = open_b - 1
                    continue
            break
        return r

    def is_attr_start(idx: int) -> bool:
        return toks[idx].text == "@" and _at(toks, idx + 1) == "["

    def declaration_stop(idx: int) -> bool:
        return (not is_field_access(idx) and toks[idx].text in _LEAN_STOPS) or is_attr_start(idx)

    def equation_arm(idx: int) -> bool:
        k = idx + 1
        while k < n:
            tok = toks[k]
            if tok.kind != "literal" and tok.text in _OPEN_SET:
                k = pairs[k] + 1
                continue
            if is_field_access(k):
                k += 1
                continue
            if tok.text in {
                "|",
                ":=",
                "where",
                "fun",
                "λ",
                "match",
                "let",
                "have",
                "do",
                "by",
            } or declaration_stop(k):
                return False
            if tok.text == "=>":
                return True
            k += 1
        return False

    i = 0
    n = len(toks)
    previous = -1
    while i < n:
        if i <= previous:
            raise ValueError("scanner failed to advance")
        previous = i
        tok = toks[i]
        w = tok.text
        if tok.kind != "literal" and w in _OPEN_SET:
            i = pairs[i] + 1
            continue

        if is_field_access(i):
            i += 1
            continue

        if w == "namespace":
            name, nxt_i = read_dotted_name(i + 1)
            if name:
                for part in name.split("."):
                    scopes.append(("namespace", part))
            i = nxt_i
            continue

        if w == "section":
            if i + 1 < n and toks[i + 1].kind == "word" and toks[i + 1].text not in _LEAN_STOPS:
                name, nxt_i = read_dotted_name(i + 1)
                scopes.append(("section", name or None))
                i = nxt_i
            else:
                scopes.append(("section", None))
                i += 1
            continue

        if w == "end":
            if i + 1 < n and toks[i + 1].kind == "word" and toks[i + 1].text not in _LEAN_STOPS:
                name, nxt_i = read_dotted_name(i + 1)
                parts = name.split(".")
                for part in reversed(parts):
                    if scopes and scopes[-1][1] == part:
                        scopes.pop()
                i = nxt_i
            else:
                if scopes:
                    scopes.pop()
                i += 1
            continue

        if w in {"variable", "variables", "universe", "universes"}:
            j = i + 1
            while j < n:
                if toks[j].kind != "literal" and toks[j].text in _OPEN_SET:
                    j = pairs[j] + 1
                    continue
                if declaration_stop(j):
                    break
                j += 1
            ns = active_namespace()
            kind = "variable" if w.startswith("variable") else "universe"
            yield ns or "<global>", kind, _fmt_lean(toks, i, j)
            i = j
            continue

        if w in {"theorem", "lemma", "axiom"}:
            start = walk_back_prefix(i)
            local_name, j = read_dotted_name(i + 1)
            if not local_name:
                raise ValueError(f"Missing {w} name")
            pending_let = 0
            expression_arms = False
            while j < n:
                cur = toks[j]
                if cur.kind != "literal" and cur.text in _OPEN_SET:
                    j = pairs[j] + 1
                    continue
                if is_field_access(j):
                    j += 1
                    continue
                cw = cur.text
                if cw in {"let", "have"}:
                    pending_let += 1
                    j += 1
                    continue
                if cw == ":=":
                    if pending_let > 0:
                        pending_let -= 1
                        j += 1
                        continue
                    break
                # Delimited expressions were skipped above. Bare match/with/fun
                # expressions own subsequent bars at statement depth.
                if cw in {"match", "with"} or (cw in {"fun", "λ"} and _at(toks, j + 1) == "|"):
                    expression_arms = True
                if (
                    cw == "where" or (cw == "|" and not expression_arms and equation_arm(j))
                ) and pending_let == 0:
                    break
                if declaration_stop(j):
                    break
                j += 1
            ns = active_namespace()
            qual = f"{ns}.{local_name}" if ns else local_name
            yield qual, w, _fmt_lean(toks, start, j)
            i = j
            continue

        i += 1


# ---------------------------------------------------------------------------
# Verus / Rust extraction
# ---------------------------------------------------------------------------

_RUST_RAW_STR_HEAD = re.compile(r'(?:br|cr|r)(#*)"')
_RUST_RAW_IDENT = re.compile(r"r#[A-Za-z_][A-Za-z0-9_]*")
_RUST_BYTE_STR = re.compile(r'[bc]"(?:\\.|[^"\\])*"', re.S)
_RUST_STR = re.compile(r'"(?:\\.|[^"\\])*"', re.S)
_RUST_BYTE_CHAR = re.compile(r"b'(?:\\(?:x[0-9a-fA-F]{2}|.)|[^'\\\n])'")
_RUST_CHAR = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'")
_RUST_LIFETIME = re.compile(r"'[A-Za-z_][A-Za-z0-9_]*")
_RUST_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RUST_NUM = re.compile(r"[0-9][0-9A-Za-z_]*")
_RUST_OP = re.compile(r"<==>|==>|<==|&&&|\|\|\||&&|\|\||::|=>|->|<=|>=|!=|==|\.\.=|\.\.")

_VERUS_CLAUSES = frozenset(
    {"requires", "ensures", "recommends", "decreases", "opens_invariants", "no_unwind"}
)
_VERUS_MODS = frozenset(
    {
        "pub",
        "open",
        "closed",
        "spec",
        "proof",
        "exec",
        "broadcast",
        "unsafe",
        "const",
        "async",
        "extern",
        "default",
    }
)
_VERUS_AFTER_EXPR_BRACE = (
    frozenset(
        {
            ",",
            "else",
            "{",
            "&&",
            "||",
            "&&&",
            "|||",
            "==>",
            "<==",
            "<==>",
            "==",
            "!=",
            "<",
            "<=",
            ">",
            ">=",
            "+",
            "-",
            "*",
            "/",
            "%",
            ".",
            "(",
            "[",
            "as",
            "is",
            "|",
            "&",
            "^",
            "?",
            "when",
        }
    )
    | _VERUS_CLAUSES
)


def _lex_verus(source: str) -> list[_Tok]:
    """Tokenize Rust/Verus source with raw strings, byte/char literals, lifetimes, nested comments."""
    tokens: list[_Tok] = []
    pos = 0
    n = len(source)
    depth = 0
    previous = -1
    while pos < n:
        if pos <= previous:
            raise ValueError("scanner failed to advance")
        previous = pos
        if source.startswith("/*", pos):
            depth += 1
            pos += 2
        elif depth:
            if source.startswith("*/", pos):
                depth -= 1
                pos += 2
            else:
                pos += 1
        elif source.startswith("//", pos):
            end = source.find("\n", pos)
            pos = n if end < 0 else end + 1
        elif source[pos].isspace():
            pos += 1
        elif m := _RUST_RAW_STR_HEAD.match(source, pos):
            hashes = m.group(1)
            closing = '"' + hashes
            end = source.find(closing, m.end())
            if end < 0:
                raise ValueError("Unterminated raw string")
            end += len(closing)
            tokens.append(_Tok("literal", source[pos:end], pos))
            pos = end
        elif m := _RUST_RAW_IDENT.match(source, pos):
            tokens.append(_Tok("word", m[0], pos))
            pos = m.end()
        elif (m := _RUST_BYTE_STR.match(source, pos)) or (m := _RUST_BYTE_CHAR.match(source, pos)):
            tokens.append(_Tok("literal", m[0], pos))
            pos = m.end()
        elif source[pos] == '"':
            m = _RUST_STR.match(source, pos)
            if not m:
                raise ValueError("Unterminated string")
            tokens.append(_Tok("literal", m[0], pos))
            pos = m.end()
        elif source[pos] == "'":
            if m := _RUST_CHAR.match(source, pos):
                tokens.append(_Tok("literal", m[0], pos))
                pos = m.end()
            elif m := _RUST_LIFETIME.match(source, pos):
                tokens.append(_Tok("word", m[0], pos))
                pos = m.end()
            else:
                raise ValueError("Unterminated character literal")
        elif m := _RUST_OP.match(source, pos):
            tokens.append(_Tok("symbol", m[0], pos))
            pos = m.end()
        elif (m := _RUST_NUM.match(source, pos)) or (m := _RUST_IDENT.match(source, pos)):
            tokens.append(_Tok("word", m[0], pos))
            pos = m.end()
        else:
            tokens.append(_Tok("symbol", source[pos], pos))
            pos += 1
    if depth:
        raise ValueError("Unterminated comment")
    return tokens


def _extract_verus(source: str) -> Iterator[tuple[str, str, str]]:
    toks = _lex_verus(source)
    pairs = _strict_pairs(toks)
    close_to_open = {v: k for k, v in pairs.items()}

    def skip_angles(idx: int, limit: int) -> int:
        depth = 0
        k = idx
        while k < limit:
            w = toks[k].text
            if w in {"struct", "enum", "trait", "mod"} or (w == "fn" and _at(toks, k + 1) != "("):
                break
            if w == "{" and toks[k - 1].text not in {"<", ",", "=", "const"}:
                break
            if toks[k].kind != "literal" and w in _OPEN_SET:
                k = pairs[k] + 1
                continue
            if w == "<":
                depth += 1
            elif w == ">":
                depth -= 1
                if depth == 0:
                    return k + 1
            elif w == ";":
                break
            k += 1
        raise ValueError("unclosed generic angle group")

    def walk_back_prefix(idx: int, floor: int) -> tuple[int, set[str]]:
        r = idx
        mods: set[str] = set()
        while r > floor:
            prev = toks[r - 1]
            if prev.text in _VERUS_MODS:
                mods.add(prev.text)
                r -= 1
                continue
            if prev.kind == "literal" and r - 2 >= floor and toks[r - 2].text == "extern":
                mods.add("extern")
                r -= 2
                continue
            if prev.text == ")" and (r - 1) in close_to_open:
                open_p = close_to_open[r - 1]
                if open_p > floor and toks[open_p - 1].text == "pub":
                    mods.add("pub")
                    r = open_p - 1
                    continue
            if prev.text == "]" and (r - 1) in close_to_open:
                open_b = close_to_open[r - 1]
                if open_b > floor and toks[open_b - 1].text == "#":
                    # Exclude inner attributes `#![...]`.
                    r = open_b - 1
                    continue
            break
        return r, mods

    def trait_scope_name(start: int, brace: int) -> str:
        header = toks[start:brace]
        if len(header) == 1 and header[0].kind == "word":
            return header[0].text
        return "trait " + " ".join(t.text for t in header)

    def impl_scope_name(start: int, brace: int) -> str:
        header = toks[start:brace]
        # Retain conventional names only for losslessly representable simple forms.
        if len(header) == 1 and header[0].kind == "word":
            return header[0].text
        if len(header) == 3 and header[1].text == "for" and all(t.kind == "word" for t in header):
            return f"{header[2].text}::{header[0].text}"
        return "impl " + " ".join(t.text for t in header)

    def walk_items(start: int, end: int, scope: tuple[str, ...]) -> Iterator[tuple[str, str, str]]:
        i = start
        previous = -1
        while i < end:
            if i <= previous:
                raise ValueError("scanner failed to advance")
            previous = i
            tok = toks[i]
            w = tok.text

            # Transparent `verus! { ... }` / `verus_! { ... }` macro blocks.
            if (
                tok.kind == "word"
                and w in {"verus", "verus_"}
                and _at(toks, i + 1) == "!"
                and _at(toks, i + 2) == "{"
                and (i + 2) in pairs
            ):
                yield from walk_items(i + 3, pairs[i + 2], scope)
                i = pairs[i + 2] + 1
                continue

            if w == "mod" and i + 1 < end and toks[i + 1].kind == "word":
                mod_name = toks[i + 1].text
                j = i + 2
                while j < end and toks[j].text not in {"{", ";"}:
                    j += 1
                if j < end and toks[j].text == "{" and j in pairs:
                    yield from walk_items(j + 1, pairs[j], (*scope, mod_name))
                    i = pairs[j] + 1
                else:
                    i = j + 1
                continue

            if w == "impl" or (w == "trait" and i + 1 < end and toks[i + 1].kind == "word"):
                j = i + 1
                while j < end and toks[j].text not in {"{", ";"}:
                    if toks[j].text == "<":
                        j = skip_angles(j, end)
                        continue
                    if toks[j].kind != "literal" and toks[j].text in _OPEN_SET:
                        j = pairs[j] + 1
                        continue
                    j += 1
                if j < end and toks[j].text == "{" and j in pairs:
                    scope_name = trait_scope_name if w == "trait" else impl_scope_name
                    yield from walk_items(j + 1, pairs[j], (*scope, scope_name(i + 1, j)))
                    i = pairs[j] + 1
                else:
                    i = j + 1
                continue

            if w == "fn" and _at(toks, i + 1) != "(":
                if i + 1 >= end or toks[i + 1].kind != "word":
                    raise ValueError("Missing callable name")
                prefix_start, mods = walk_back_prefix(i, start)
                local_name = toks[i + 1].text
                symbol = "::".join([*scope, local_name])

                # Scan signature up to first Verus clause keyword, `{`, or `;`.
                j = i + 2
                while j < end:
                    cw = toks[j].text
                    if toks[j].text == "<":
                        j = skip_angles(j, end)
                        continue
                    if toks[j].kind != "literal" and cw in {"(", "["}:
                        j = pairs[j] + 1
                        continue
                    if cw in _VERUS_CLAUSES or cw in {"{", ";"}:
                        break
                    j += 1

                sig_end = j
                signature = " ".join(t.text for t in toks[prefix_start:sig_end])

                # Scan specification clauses up to function body `{` or `;`.
                clause_spans: list[tuple[str, int, int]] = []
                cur_clause: str | None = None
                cur_start = -1
                k = sig_end
                body_end = sig_end
                while k < end:
                    cw = toks[k].text
                    if toks[k].kind != "literal" and cw in {"(", "["}:
                        k = pairs[k] + 1
                        continue
                    if cw == "<" and _at(toks, k - 1) == "::":
                        k = skip_angles(k, end)
                        continue
                    if cw == ";":
                        if cur_clause is not None:
                            clause_spans.append((cur_clause, cur_start, k))
                            cur_clause = None
                        body_end = k + 1
                        break
                    if cw == "{" and k in pairs:
                        close_b = pairs[k]
                        nxt = _at(toks, close_b + 1)
                        is_expr_brace = nxt in _VERUS_AFTER_EXPR_BRACE or (
                            nxt == ";" and cur_clause is not None
                        )
                        if is_expr_brace:
                            k = close_b + 1
                            continue
                        if cur_clause is not None:
                            clause_spans.append((cur_clause, cur_start, k))
                            cur_clause = None
                        body_end = close_b + 1
                        break
                    if cw in _VERUS_CLAUSES:
                        if cur_clause is not None:
                            clause_spans.append((cur_clause, cur_start, k))
                        cur_clause = cw
                        cur_start = k
                        k += 1
                        continue
                    k += 1
                else:
                    if cur_clause is not None:
                        clause_spans.append((cur_clause, cur_start, k))
                    body_end = k

                has_verifier_attr = any(toks[m].text == "verifier" for m in range(prefix_start, i))
                if clause_spans or "proof" in mods or has_verifier_attr:
                    yield symbol, "fn", signature
                    for ckind, cs, ce in clause_spans:
                        ctext = " ".join(t.text for t in toks[cs:ce])
                        yield symbol, ckind, f"{signature} {ctext}"

                i = body_end
                continue

            if tok.kind != "literal" and w in _OPEN_SET:
                i = pairs[i] + 1
                continue

            i += 1

    yield from walk_items(0, len(toks), ())


def extract_statements(
    source: str, language: str, require: bool = False
) -> list[tuple[str, str, str]]:
    """Extract normalized `(symbol, kind, statement)` tuples from a formal spec."""
    return list(_statements(source, language, require))


def _statements(source: str, language: str, require: bool) -> Iterator[tuple[str, str, str]]:
    if language == "dafny":
        yield from _extract_dafny(source, require)
    elif language == "quint":
        yield from _extract_quint(source)
    elif language == "lean":
        yield from _extract_lean(source)
    elif language == "verus":
        yield from _extract_verus(source)
    else:
        raise ValueError(f"Unsupported contract language: {language}")


# ---------------------------------------------------------------------------
# Repository walking, lockfile snapshot, and CLI runner
# ---------------------------------------------------------------------------


def _dir_could_match_pattern(rel_dir: str, pattern: str) -> bool:
    pat = pattern.strip().replace("\\", "/")
    while pat.startswith("./"):
        pat = pat[2:]
    pat = pat.lstrip("/")
    pat_parts = tuple(p for p in pat.split("/") if p)
    dir_parts = tuple(p for p in rel_dir.split("/") if p)
    for idx, part in enumerate(dir_parts):
        if idx >= len(pat_parts):
            return False
        if "**" in pat_parts[idx]:
            return True
        if not path_matches_any(part, (pat_parts[idx],)):
            return False
    return True


def _dir_could_match_policy(rel_dir: str, policy: Contracts) -> bool:
    all_patterns = (
        *policy.require_postcondition,
        *(p for lang in policy.languages for p in policy.globs[lang]),
    )
    return any(_dir_could_match_pattern(rel_dir, p) for p in all_patterns)


def _walk_repo_files(root: Path, policy: Contracts) -> Iterator[Path]:
    resolved_root = root.resolve()
    root_st = resolved_root.stat()

    def _walk(directory: Path, ancestors: frozenset[tuple[int, int]]) -> Iterator[Path]:
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            name = entry.name
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                try:
                    resolved = entry.resolve(strict=True)
                    st = resolved.stat()
                except OSError as exc:
                    if _dir_could_match_policy(rel, policy):
                        raise ValueError(f"Invalid contract source: {rel}") from exc
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if name in _SKIP_DIRS:
                        continue
                    if not resolved.is_relative_to(resolved_root):
                        if _dir_could_match_policy(rel, policy):
                            raise ValueError(f"Symlinked directory escapes repository: {rel}")
                        continue
                    dir_id = (st.st_dev, st.st_ino)
                    if dir_id in ancestors:
                        if _dir_could_match_policy(rel, policy):
                            raise ValueError(f"Symlink cycle in contract directory: {rel}")
                        continue
                    yield from _walk(entry, ancestors | {dir_id})
                else:
                    yield entry
            elif entry.is_dir():
                if name in _SKIP_DIRS:
                    continue
                st = entry.stat()
                yield from _walk(entry, ancestors | {(st.st_dev, st.st_ino)})
            else:
                yield entry

    yield from _walk(root, frozenset({(root_st.st_dev, root_st.st_ino)}))


def _policy_metadata(policy: Contracts) -> dict[str, Any]:
    return {
        "languages": sorted(policy.languages),
        "globs": {lang: list(policy.globs[lang]) for lang in sorted(policy.languages)},
        "require_postcondition": list(policy.require_postcondition),
    }


def _snapshot(root: Path, policy: Contracts) -> bytes:
    resolved_root = root.resolve()
    entries: list[dict[str, str]] = []
    lock = _lock_path(root, policy.lock_file)
    for path in _walk_repo_files(root, policy):
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        for lang in policy.languages:
            if suffix != "." + _SUFFIX[lang]:
                continue
            if not path_matches_any(rel, policy.globs[lang]):
                continue
            required = lang == "dafny" and path_matches_any(rel, policy.require_postcondition)
            if (
                path == lock
                or path.is_symlink()
                or not path.is_file()
                or not path.resolve().is_relative_to(resolved_root)
            ):
                raise ValueError(f"Invalid contract source: {rel}")
            try:
                source = path.read_text(encoding="utf-8")
                for symbol, kind, statement in _statements(source, lang, required):
                    entries.append(
                        dict(
                            path=rel,
                            language=lang,
                            symbol=symbol,
                            kind=kind,
                            statement=statement,
                            sha256=hashlib.sha256(statement.encode()).hexdigest(),
                        )
                    )
            except ValueError as exc:
                raise ValueError(f"{rel}: {exc}") from exc
    # Stable sorting retains clause order within each declaration (notably Dafny decreases).
    entries.sort(key=lambda row: (row["path"], row["language"], row["symbol"]))
    return (
        json.dumps(
            {
                "version": 1,
                "policy": _policy_metadata(policy),
                "contracts": entries,
            },
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
        )
        + "\n"
    ).encode("utf-8")


def run(args: argparse.Namespace, root: Path) -> int:
    cfg = load_config(root, Path(args.config) if args.config else None)
    for warning in cfg.warnings:
        sys.stderr.write(f"Warning: {warning}\n")
    try:
        policy: Contracts = cfg.sections["contracts"]
        data = _snapshot(root, policy)
        lock = _lock_path(root, policy.lock_file)
        if args.operation == "check":
            actual_bytes = lock.read_bytes()
            try:
                actual_text = actual_bytes.decode("utf-8").replace("\r\n", "\n")
            except UnicodeDecodeError as exc:
                raise ValueError(f"{policy.lock_file}: corrupt lock (invalid UTF-8)") from exc
            if actual_text != data.decode("utf-8"):
                raise ValueError(f"{policy.lock_file}: corrupt lock or changed contracts")
        else:
            lock.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=lock.parent, delete=False) as tmp:
                temp = Path(tmp.name)
                try:
                    tmp.write(data)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                    tmp.close()
                    os.chmod(temp, 0o644)
                    temp.replace(lock)
                finally:
                    temp.unlink(missing_ok=True)
        sys.stdout.write(f"contract {args.operation}: {policy.lock_file} OK\n")
        return 0
    except ConfigError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        sys.stderr.write(f"contract: {exc}\n")
        return 1
