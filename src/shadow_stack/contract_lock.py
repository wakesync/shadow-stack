"""Statement locks for formal specifications. These scanners are not proof checkers."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import ConfigError, load_config
from shadow_stack.dafny_vacuity import lex
from shadow_stack.patch_guard import path_matches_any

_SUFFIX = {"quint": "qnt", "dafny": "dfy", "lean": "lean", "verus": "rs"}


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
    path = root / name
    if (
        not path.resolve().is_relative_to(root)
        or ".git" in path.resolve().relative_to(root).parts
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
    globs = defaults.globs.copy()
    if "globs" in raw:
        custom = raw["globs"]
        if isinstance(custom, dict):
            mapping = cast(dict[str, Any], custom)
            if not mapping or mapping.keys() - _SUFFIX.keys():
                raise ConfigError("Invalid contracts.globs")
            globs.update({lang: _patterns(patterns) for lang, patterns in mapping.items()})
        else:
            common = _patterns(custom)
            globs = {lang: common for lang in languages}
    for pattern in (*post, *(p for patterns in globs.values() for p in patterns)):
        prefix = root
        for part in Path(pattern).parts:
            if "*" in part or "?" in part:
                break
            prefix = prefix / part
        if not prefix.resolve().is_relative_to(root):
            raise ConfigError("Contract glob escapes repository")
    return Contracts(name, languages, post, globs, isinstance(raw.get("globs"), list))


_TOKEN = re.compile(
    r'\s+|"(?:\\.|[^"\\])*"|[\w\u2080-\u209f]+\x27*|:=|==>|&&&|\|\|\||&&|\|\||=>|->|<=|>=|!=|==|.',
    re.S,
)


def _tokens(source: str, language: str) -> list[str]:
    if language == "dafny":
        tokens = lex(source)
        if any(t.kind == "malformed" for t in tokens):
            raise ValueError("Malformed Dafny token")
        return [t.text for t in tokens]
    line, opening, closing = ("--", "/-", "-/") if language == "lean" else ("//", "/*", "*/")
    words: list[str] = []
    pos = depth = 0
    while pos < len(source):
        if source.startswith(opening, pos):
            depth += 1
            pos += 2
        elif depth:
            if source.startswith(closing, pos):
                pos += 2
                depth -= 1
            else:
                pos += 1
        elif source.startswith(line, pos):
            end = source.find("\n", pos)
            pos = len(source) if end < 0 else end + 1
        else:
            match = _TOKEN.match(source, pos)
            if not match or match[0] == '"':
                raise ValueError("Unterminated string")
            pos = match.end()
            if not match[0].isspace():
                words.append(match[0])
    if depth:
        raise ValueError("Unterminated comment")
    return words


def _groups(words: list[str]) -> dict[int, int]:
    close = {"(": ")", "[": "]", "{": "}"}
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for i, w in enumerate(words):
        if w in close:
            stack.append(i)
        elif w in close.values():
            if not stack or close[words[start := stack.pop()]] != w:
                raise ValueError("Unbalanced delimiters")
            pairs[start] = i
    if stack:
        raise ValueError("Unclosed delimiter")
    return pairs


_DAFNY = {
    "method",
    "function",
    "lemma",
    "predicate",
    "constructor",
    "class",
    "module",
    "trait",
    "datatype",
}
_CLAUSES = {
    "requires",
    "ensures",
    "invariant",
    "decreases",
    "modifies",
    "reads",
    "recommends",
    "opens_invariants",
    "returns",
    "no_unwind",
}
_QUINT = {
    "val",
    "def",
    "temporal",
    "action",
    "run",
    "type",
    "var",
    "const",
    "assume",
    "import",
    "export",
    "pure",
    "module",
}
_LEAN = {
    "theorem",
    "axiom",
    "lemma",
    "def",
    "abbrev",
    "namespace",
    "end",
    "example",
    "open",
    "instance",
    "section",
    "variable",
    "import",
    "inductive",
    "structure",
}


def _statements(words: list[str], language: str, require: bool) -> Iterator[tuple[str, str, str]]:
    pairs = _groups(words)

    def end(start: int, stops: set[str]) -> int:
        i = start
        while i < len(words):
            if (
                words[i] == "{"
                and language == "dafny"
                and (
                    words[i + 1] == ":"
                    or words[i - 1]
                    in {"==", "!=", "in", "requires", "ensures", "invariant", "+", "-", "<="}
                )
            ):
                i = pairs[i] + 1
            elif words[i] in stops or words[i] in {";", "}"}:
                break
            else:
                i = pairs.get(i, i) + 1
        return i

    symbol = "<global>"
    for i, kind in enumerate(words):
        nxt = words[i + 1] if i + 1 < len(words) else ""
        if language == "lean" and kind in {"theorem", "axiom"}:
            stop = end(i + 2, _LEAN | {":=", "by", "where"})
            yield nxt, kind, " ".join(words[i:stop])
        elif language == "quint":
            if kind == "assert" and nxt == "(":
                yield "assert", kind, " ".join(words[i : pairs[i + 1] + 1])
            elif kind in {"temporal", "assume", "assert"} or (
                kind == "val" and nxt.lower().startswith("inv")
            ):
                yield nxt, kind, " ".join(words[i : end(i + 2, _QUINT)])
        elif language in {"dafny", "verus"}:
            declarations = _DAFNY if language == "dafny" else {"fn"}
            boundaries = declarations | {"{"}
            if language == "verus" and kind == "fn" and nxt == "(":
                continue
            if kind in declarations and kind in {"method", "function", "lemma", "fn", "predicate"}:
                if kind == "method" and i and words[i - 1] in {"function", "predicate", "by"}:
                    continue
                j = i + 1
                if nxt == "method":
                    j += 1
                while j in pairs and words[j] == "{":
                    j = pairs[j] + 1
                if j >= len(words):
                    raise ValueError("Missing callable name")
                symbol = words[j]
                stop = end(j + 1, boundaries)
                header = words[i:stop]
                if (
                    require
                    and kind != "predicate"
                    and ("ensures" not in header or header[-1] == "ensures")
                ):
                    raise ValueError(f"{symbol}: missing ensures")
                if kind == "lemma" or "requires" in header or "ensures" in header:
                    sig = end(j + 1, boundaries | (_CLAUSES - {"returns"}))
                    signature = " ".join(words[i:sig])
                    yield symbol, kind, signature
                    for k in range(j + 1, stop):
                        if words[k] in {"requires", "ensures"}:
                            yield (
                                symbol,
                                words[k],
                                signature
                                + " "
                                + " ".join(words[k : end(k + 1, boundaries | _CLAUSES)]),
                            )
            elif language == "dafny" and kind == "invariant":
                yield symbol, kind, " ".join(words[i : end(i + 1, boundaries | _CLAUSES)])


def _snapshot(root: Path, policy: Contracts) -> bytes:
    entries: list[dict[str, str]] = []
    lock = _lock_path(root, policy.lock_file)
    for directory, dirs, files in root.walk(on_error=_raise_io):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", ".runs", ".build"}]
        for filename in files:
            path = directory / filename
            rel = path.relative_to(root).as_posix()
            for lang in policy.languages:
                required = lang == "dafny" and path_matches_any(rel, policy.require_postcondition)
                if not required and policy.shared and path.suffix.lower() != "." + _SUFFIX[lang]:
                    continue
                if not required and not path_matches_any(rel, policy.globs[lang]):
                    continue
                if (
                    path == lock
                    or path.is_symlink()
                    or not path.is_file()
                    or not path.resolve().is_relative_to(root)
                ):
                    raise ValueError(f"Invalid contract source: {rel}")
                try:
                    words = _tokens(path.read_text(encoding="utf-8"), lang)
                    for symbol, kind, statement in _statements(words, lang, required):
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
    entries.sort(key=lambda row: tuple(row.values()))
    return (
        json.dumps(
            {"version": 1, "contracts": entries}, ensure_ascii=False, sort_keys=True, indent=2
        )
        + "\n"
    ).encode()


def _raise_io(error: OSError) -> None:
    raise error


def run(args: argparse.Namespace, root: Path) -> int:
    try:
        cfg = load_config(root, Path(args.config) if args.config else None)
        policy: Contracts = cfg.sections["contracts"]
        data = _snapshot(root, policy)
        lock = _lock_path(root, policy.lock_file)
        if args.operation == "check":
            if lock.read_bytes() != data:
                raise ValueError(f"{policy.lock_file}: corrupt lock or changed contracts")
        else:
            lock.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=lock.parent, delete=False) as tmp:
                temp = Path(tmp.name)
                try:
                    tmp.write(data)
                    tmp.close()
                    temp.replace(lock)
                finally:
                    temp.unlink(missing_ok=True)
        sys.stdout.write(f"contract {args.operation}: {policy.lock_file} OK\n")
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        sys.stderr.write(f"contract: {exc}\n")
        return 1
