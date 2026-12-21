"""Local Markdown links and entry-point coverage."""

import re
import string
from collections.abc import Iterator
from fnmatch import fnmatchcase
from functools import cache
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import unquote

from shadow_stack.config import ConfigError

type Table = dict[str, Any]
SKIP = {".git", ".venv", "node_modules", ".runs", ".flows", ".build", "__pycache__"}
SUFFIXES = {".md", ".markdown"}


def linked(path: Path, root: Path) -> bool:
    for part in path.relative_to(root).parts:
        root /= part
        if root.is_symlink():
            return True
    return False


def settings(raw: Table, root: Path) -> Table:
    defaults: Table = dict(
        docs_dir="docs",
        scan_paths=["README.md", "CONTRIBUTING.md", "docs"],
        indexes=["README.md", "CONTRIBUTING.md"],
        require_indexed=True,
        ignore_unindexed=[],
        fail_on_symlink=True,
    )
    if type(raw) is not dict or raw.keys() - defaults.keys():
        raise ConfigError("invalid docs settings")
    data = defaults | raw
    for key, value in data.items():
        if type(value) is not type(defaults[key]):
            raise ConfigError(f"invalid docs.{key}")
        if type(value) is bool:
            continue
        for name in [value] if key == "docs_dir" else value:
            if (
                not isinstance(name, str)
                or not name.strip()
                or "\0" in name
                or "\\" in name
                or PureWindowsPath(name).anchor
                or ".." in Path(name).parts
                or linked(root / name, root)
            ):
                raise ConfigError(f"unsafe docs.{key} path")
            path = root / name
            if key in raw and key != "ignore_unindexed" and not path.exists():
                raise ConfigError(f"missing docs.{key}: {name}")
            if key == "indexes" and (
                path.suffix.lower() not in SUFFIXES or (path.exists() and not path.is_file())
            ):
                raise ConfigError("expected Markdown index")
            if key == "docs_dir" and path.exists() and not path.is_dir():
                raise ConfigError("expected docs directory")
    return data


FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
LIST = re.compile(r"^ {0,3}(?:[-+*]|\d+[.)])[ \t]+")
REFERENCE = re.compile(r"^ {0,3}\[(?!\^)[^\[\]\n]+\]:[ \t]*(?:\n[ \t]*)?", re.M)
LABEL = r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\((?:\\.|[^()\\\n])*\))"""
REF_END = re.compile(rf"(?:[ \t]+{LABEL})?[ \t]*$", re.M)
TITLE = re.compile(rf"(?:\s+{LABEL})?\s*\)")
ESCAPE = re.compile(r"\\([" + re.escape(string.punctuation) + r"])")


def escaped(text: str, pos: int) -> bool:
    i = pos
    while i and text[i - 1] == "\\":
        i -= 1
    return (pos - i) % 2 == 1


def mask(text: str) -> str:
    lines: list[str] = []
    closing: re.Pattern[str] | None = None
    blank = True
    in_list = indented = False
    for line in text.split("\n"):
        if closing:
            if closing.fullmatch(line):
                closing = None
                blank = True
            lines.append("")
            continue
        if not line.strip():
            blank = True
            lines.append("")
            continue
        in_list = bool(LIST.match(line)) or (in_list and line[0].isspace())
        indented = (blank or indented) and not in_list and bool(re.match(r" {4}| {0,3}\t", line))
        blank = False
        fence = FENCE.match(line.lstrip(" \t") if in_list else line)
        if fence and (fence[1][0] == "~" or "`" not in fence[2]):
            indent = r"[ \t]*" if in_list else r" {0,3}"
            closing = re.compile(indent + fence[1][0] + f"{{{len(fence[1])},}}" + r"[ \t]*")
        lines.append("" if closing or indented else line)
    text = "\n".join(lines)

    # Precompute matching run ends, then consume spans left to right. Shorter
    # runs inside a longer span cannot steal its closing delimiter.
    tokens = list(re.finditer(r"<!--|`+|\n\n+", text))
    runs: dict[int, int] = {}
    ends: dict[int, int] = {}
    for token in reversed(tokens):
        if token[0].startswith("\n"):
            runs.clear()
        elif token[0].startswith("`"):
            size = len(token[0])
            if size in runs:
                ends[token.start()] = runs[size]
            runs[size] = token.end()
    chars = list(text)
    end = 0
    for token in tokens:
        start = token.start()
        if start < end:
            continue
        if token[0] == "<!--" and not escaped(text, start):
            close = text.find("-->", token.end())
            if close >= 0:
                end = close + 3
            else:
                blank_line = text.find("\n\n", token.end())
                end = len(text) if blank_line < 0 else blank_line
        elif start in ends and not escaped(text, start):
            end = ends[start]
        else:
            continue
        for i in range(start, end):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def matches(path: str, pattern: str) -> bool:
    """Match POSIX components with fnmatch's regex compiler, reserving ** for recursion."""
    parts, rules = path.split("/"), pattern.split("/")

    @cache
    def visit(i: int, j: int) -> bool:
        if j == len(rules):
            return i == len(parts)
        if rules[j] == "**":
            return visit(i, j + 1) or (i < len(parts) and visit(i + 1, j))
        return i < len(parts) and fnmatchcase(parts[i], rules[j]) and visit(i + 1, j + 1)

    return visit(0, 0)


def destination(text: str, start: int) -> tuple[str, int]:
    angle = text.startswith("<", start)
    start += int(angle)
    i = start
    depth = 0
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if angle:
            if c == ">":
                return text[start:i], i + 1
            if c == "\n":
                break
        elif c.isspace() or (c == ")" and not depth):
            break
        else:
            depth += int(c == "(") - int(c == ")")
        i += 1
    if angle:
        return "", i
    return text[start:i], i


def links(text: str) -> Iterator[tuple[int, str]]:
    text = mask(text.replace("\r\n", "\n").replace("\r", "\n"))
    skip_until = 0
    stack: list[int] = []
    for match in re.finditer(r"\[|\]|\n\n+", text):
        pos = match.start()
        if pos < skip_until:
            continue
        if match[0].startswith("\n"):
            stack.clear()
            continue
        if escaped(text, pos):
            continue
        if match[0] == "[":
            stack.append(pos)
            continue
        if not stack:
            continue
        start = stack.pop()
        if text.startswith("(", pos + 1):
            offset = pos + 2
            while offset < len(text) and text[offset].isspace():
                offset += 1
            dest, end = destination(text, offset)
            if not (title := TITLE.match(text, end)):
                continue
            skip_until = title.end()
        else:
            ref = REFERENCE.match(text, text.rfind("\n", 0, start) + 1)
            if not ref or ref.end() <= pos:
                continue
            dest, end = destination(text, ref.end())
            if not REF_END.match(text, end):
                continue
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:|^/", dest):
            continue
        local = re.split("[?#]", dest, maxsplit=1)[0]
        if local:
            yield text.count("\n", 0, start) + 1, unquote(ESCAPE.sub(r"\1", local))


def escapes(parent: Path, dest: str) -> bool:
    if dest.startswith("/") or PureWindowsPath(dest).anchor:
        return True
    parts = list(parent.parts)
    for part in dest.split("/"):
        if part == "..":
            if not parts:
                return True
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return False


def check(root: Path, raw: Table) -> list[str]:
    root = root.resolve()
    return check_configured(root, settings(raw, root))


def check_configured(root: Path, data: Table) -> list[str]:
    root = root.resolve()
    issues: set[str] = set()
    strict = data["fail_on_symlink"]

    def walk(path: Path) -> Iterator[Path]:
        if path.is_symlink():
            if strict:
                issues.add(f"{path.relative_to(root)}: symlink not allowed")
        elif path.is_dir():
            for child in path.iterdir():
                if child.name not in SKIP:
                    yield from walk(child)
        elif path.is_file() and path.suffix.lower() in SUFFIXES:
            yield path

    indexes = {root / name for name in data["indexes"]}
    pages = {p for name in data["scan_paths"] for p in walk(root / name)}
    indexed = set(indexes)
    for page in pages | indexes:
        if not page.exists():
            continue
        try:
            text = page.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            issues.add(f"{page.relative_to(root).as_posix()}: invalid UTF-8")
            continue
        for line, dest in links(text):
            try:
                path = page.parent / dest
                if "\0" in dest:
                    reason = "broken local link"
                elif escapes(page.parent.relative_to(root), dest) or not (
                    target := path.resolve()
                ).is_relative_to(root):
                    reason = "link escapes repository"
                elif strict and linked(path, root):
                    reason = "symlink in link"
                elif not path.exists():
                    reason = "broken local link"
                else:
                    if page in indexes:
                        indexed.add(target)
                    continue
            except (ValueError, OSError, RuntimeError):
                reason = "broken local link"
            issues.add(f"{page.relative_to(root)}:{line}: {reason}: {dest}")
    if data["require_indexed"]:
        for doc in set(walk(root / data["docs_dir"])) - indexed:
            rel = doc.relative_to(root)
            if not any(matches(rel.as_posix(), pattern) for pattern in data["ignore_unindexed"]):
                issues.add(f"{rel}: not linked from {', '.join(data['indexes']) or 'any index'}")
    return sorted(issues)
