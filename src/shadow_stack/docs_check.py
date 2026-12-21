"""Local Markdown links and entry-point coverage."""

import re
from collections.abc import Iterator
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
            if key == "indexes" and (path.suffix.lower() not in SUFFIXES or path.is_dir()):
                raise ConfigError("expected Markdown index")
            if key == "docs_dir" and path.exists() and not path.is_dir():
                raise ConfigError("expected docs directory")
    return data


MASK = re.compile(
    r"(?ms)^(?: {4}| {0,3}\t)[^\n]*|^ {0,3}(?P<f>`{3,}|~{3,})[^\n]*\n.*?(?:^ {0,3}(?P=f)[`~]*[ \t]*$|\Z)|<!--.*?(?:-->|\Z)|(?<!`)(`+)(?!`).*?(?<!`)\2(?!`)"
)
START = re.compile(r"(?<!\\)\[(?:\\.|[^\]\\\n])*\]\(\s*|^ {0,3}\[[^\]\n]+\]:\s*", re.M)
TITLE = re.compile(r"""(?:\s+(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\([^()]*\)))?\s*\)""")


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
    return text[start:i], i


def links(text: str) -> Iterator[tuple[int, str]]:
    text = MASK.sub(lambda m: " " + "\n" * m[0].count("\n"), text)
    for match in START.finditer(text):
        dest, end = destination(text, match.end())
        if match[0].rstrip().endswith("(") and not TITLE.match(text, end):
            continue
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:|^/", dest):
            continue
        local = re.split("[?#]", dest, maxsplit=1)[0]
        if local:
            yield (
                text.count("\n", 0, match.start()) + 1,
                unquote(re.sub(r"\\([ !-~])", r"\1", local)),
            )


def check(root: Path, raw: Table) -> list[str]:
    root = root.resolve()
    data = settings(raw, root)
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
        for line, dest in links(page.read_text(encoding="utf-8")):
            path = page.parent / dest
            target = path.resolve()
            if not target.is_relative_to(root):
                reason = "link escapes repository"
            elif strict and (not path.is_relative_to(root) or linked(path, root)):
                reason = "symlink in link"
            elif not path.exists():
                reason = "broken local link"
            else:
                if page in indexes:
                    indexed.add(target)
                continue
            issues.add(f"{page.relative_to(root)}:{line}: {reason}: {dest}")
    if data["require_indexed"]:
        for doc in set(walk(root / data["docs_dir"])) - indexed:
            rel = doc.relative_to(root)
            if not any(doc.match(str(root / pattern)) for pattern in data["ignore_unindexed"]):
                issues.add(f"{rel}: not linked from {', '.join(data['indexes']) or 'any index'}")
    return sorted(issues)
