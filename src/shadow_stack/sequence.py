"""Compare numbered files against the base tree and local development tips."""

import os
import re
from pathlib import Path
from typing import Any

from shadow_stack.patch_guard import path_matches_any
from shadow_stack.wave import git, resolve

DDL = re.compile(
    r"\b(?:drop\s+(?:table|column)|alter\s+column\s+[^;]+?\btype|truncate|rename\s+column)\b", re.I
)


def compatible(sql: str) -> bool:
    reviewed = False

    def token(match: re.Match[str]) -> str:
        nonlocal reviewed
        if re.match(r"-- shadow-stack: allow-destructive[ \t]+\S", match[0]):
            reviewed = True
        return " "

    stripped = re.sub(r"/\*.*?\*/|--[^\n]*|'(?:''|[^'])*'", token, sql, flags=re.S)
    return reviewed or not DDL.search(stripped)


def scan(
    root: Path,
    base: str,
    rule: dict[str, Any],
    renumber: bool = False,
    apply: bool = False,
    compat: bool = False,
) -> list[str]:
    pattern = re.compile(str(rule["pattern"]))
    scope = rule.get("scope", "branches")
    base = resolve(root, base)

    def files(names: str) -> dict[str, re.Match[str]]:
        result: dict[str, re.Match[str]] = {}
        for name in names.split("\0"):
            if not name or not path_matches_any(name, (rule["glob"],)):
                continue
            match = pattern.fullmatch(Path(name).name)
            if not match or not match[1] or not match[1].isdecimal():
                raise ValueError(f"invalid sequence: {name}")
            result[name] = match
        return result

    def tree(tip: str) -> dict[str, re.Match[str]]:
        return files(git(root, "ls-tree", "-rz", "--name-only", tip))

    original = tree(base)
    floor = max((int(m[1]) for m in original.values()), default=-1)
    highest = floor
    seen: dict[int, str] = {}
    local: dict[str, re.Match[str]] = {}

    def visit(label: str, entries: dict[str, re.Match[str]], directory: Path | None = None) -> None:
        nonlocal highest
        for name, m in entries.items():
            if directory and not (directory / name).exists():
                continue
            if name in original:
                continue
            number = int(m[1])
            highest = max(highest, number)
            if directory == root:
                local[name] = m
            if renumber:
                continue
            if number <= floor:
                raise ValueError(f"{name} not above base {floor}")
            if number in seen:
                raise ValueError(f"duplicate {number}: {seen[number]} and {label}:{name}")
            seen[number] = f"{label}:{name}"
            if compat or rule.get("check_expand_contract"):
                if directory:
                    source = directory / name
                    if not source.resolve().is_relative_to(directory):
                        raise ValueError("outside worktree")
                    sql = source.read_text()
                else:
                    sql = git(root, "show", label + ":" + name)
                if not compatible(sql):
                    raise ValueError(f"destructive migration: {name}")

    checked: set[str] = set()
    if scope != "branches" or renumber:
        for block in git(root, "worktree", "list", "--porcelain", "-z").split("\0\0"):
            if not block:
                continue
            fields = block.split("\0")
            directory = Path(fields[0].removeprefix("worktree ")).resolve()
            if "bare" in fields:
                continue
            checked.update(s[7:] for s in fields if s.startswith("branch "))
            visit(
                str(directory),
                files(
                    git(directory, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
                ),
                directory,
            )
    if scope != "worktrees" or renumber:
        for ref in git(root, "for-each-ref", "--format=%(refname)", "refs/heads").splitlines():
            if ref not in checked:
                tip = resolve(root, ref)
                visit(tip, tree(tip))
    moves: list[tuple[Path, Path]] = []
    plan: list[str] = []
    for name, m in sorted(local.items()) if renumber else []:
        highest += 1
        source = root / name
        start, end = m.span(1)
        target = source.with_name(
            source.name[:start] + str(highest).zfill(end - start) + source.name[end:]
        )
        if (
            not pattern.fullmatch(target.name)
            or target.exists()
            or source.is_symlink()
            or source.resolve() != source
            or not source.is_file()
        ):
            raise ValueError(f"unsafe rename: {target}")
        plan.append(f"{name} -> {target.relative_to(root)}")
        moves.append((source, target))
    if apply:
        for source, target in moves:
            os.link(source, target)
            source.unlink()
    return plan
