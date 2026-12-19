"""Compare numbered files against the base tree and local development tips."""

import os
import re
import subprocess
from pathlib import Path
from typing import Any

from shadow_stack.patch_guard import path_matches_any
from shadow_stack.wave import git, resolve

TOKEN = re.compile(r"--[^\r\n]*|/\*|[Ee]?'|\"|\$(?:[^\W\d]\w*)?\$|[\w][\w$]*|\s+|.")
DDL = re.compile(
    r"\b(?:drop (?:foreign table|extension|sequence|domain|owned|index|table|column|schema|view|materialized view|type)|drop\b[^;]*\bcascade|delete from|truncate)\b",
    re.I,
)
ALTER = re.compile(
    r"\balter (?:foreign table|table|materialized view|sequence|view|index)\b[^;]*?\b(?:set schema|drop (?!constraint\b|default\b)\w+|alter (?:column )?[\w$]+ (?:set data )?type|rename (?:(?:column )?[\w$]+ )?to)\b",
    re.I,
)


FK_ACTION = re.compile(r"\bon (?:delete|update) cascade\b", re.I)
SAFE_DROP = re.compile(r"\balter (?:column )?[\w$]+ drop (?:not null|identity|expression)\b", re.I)


def compatible(sql: str, *, nested: int = 0) -> bool:
    sql = sql.lstrip("\ufeff")
    if nested > 32:
        return False
    in_do = False
    do_seen_body = False
    reviewed = False
    unsafe_body = False
    tokens: list[str] = []
    i = 0
    while i < len(sql):
        match = TOKEN.match(sql, i)
        if not match:
            return False
        token = match[0]
        i = match.end()
        if token.isspace():
            continue
        if token.startswith("--"):
            if re.match(r"-- shadow-stack: allow-destructive[ \t]+\S", token):
                reviewed = True
            continue
        if token == "/*":
            depth = 1
            while depth and i < len(sql):
                if sql.startswith("/*", i):
                    depth += 1
                    i += 2
                elif sql.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth:
                return False
            continue
        # Look at the next significant token after DO, even across nested comments.
        if (
            tokens
            and tokens[-1].lower() == "do"
            and (
                token.endswith("'")
                or (token.startswith("$") and len(token) > 1)
                or token.lower() == "language"
                or sql.startswith(("U&'", "u&'"), match.start())
            )
        ):
            in_do = True
        if token[-1] in ("'", '"'):
            quote = token[-1]
            start = i
            while i < len(sql):
                if (len(token) == 2 and sql[i] == "\\") or sql.startswith(quote * 2, i):
                    i += 2
                elif sql[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            else:
                return False
            # LANGUAGE can itself be the unquoted language name.
            language_name = (
                len(token) == 1
                and len(tokens) >= 2
                and tokens[-1].lower() == "language"
                and (tokens[-2].lower() == "do" or tokens[-2] == "LITERAL")
            )
            if in_do and quote == "'" and not language_name:
                if do_seen_body or len(token) == 2 or tokens[-1:] == ["&"]:
                    unsafe_body = True
                else:
                    body = sql[start : i - 1].replace("''", "'")
                    if not compatible(body, nested=nested + 1):
                        unsafe_body = True
                do_seen_body = True
            tokens.append("IDENT" if quote == '"' else "LITERAL")
        elif token.startswith("$") and len(token) > 1:
            end = sql.find(token, i)
            if end < 0:
                return False
            if in_do:
                if do_seen_body or not compatible(sql[i:end], nested=nested + 1):
                    unsafe_body = True
                do_seen_body = True
            i = end + len(token)
            tokens.append("LITERAL")
        else:
            if token == ";":
                in_do = False
                do_seen_body = False
            elif nested and token.lower() == "execute":
                unsafe_body = True
            tokens.append(token)
    statements = " ".join(tokens).split(";")
    for index, statement in enumerate(statements):
        if re.search(r"\bdrop (?:trigger|policy|rule)\b", statement, re.I):
            continue
        if ref := re.search(r"\breferences\b", statement, re.I):
            # Replace every action after REFERENCES, including paired DELETE/UPDATE.
            statements[index] = statement[: ref.end()] + FK_ACTION.sub("FK", statement[ref.end() :])
    clean = SAFE_DROP.sub("SAFE", ";".join(statements))
    return (reviewed and not nested) or not (
        unsafe_body or DDL.search(clean) or ALTER.search(clean)
    )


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

    root = root.resolve()
    original = tree(base)
    blobs: set[tuple[str, str]] = set()
    collisions: set[int] = set()
    floor = max((int(m[1]) for m in original.values()), default=-1)
    highest = floor
    seen_path: dict[int, str] = {}
    seen: dict[int, str] = {}
    local: dict[str, re.Match[str]] = {}

    def visit(
        label: str,
        entries: dict[str, re.Match[str]],
        directory: Path | None = None,
        *,
        unborn: bool = False,
    ) -> None:
        nonlocal highest
        check_sql = not renumber and (compat or rule.get("check_expand_contract"))
        if check_sql:
            # The git wrapper loses exit status; a clean 1 requires complete history.
            ancestor_entries = {}
            if not unborn:
                result = subprocess.run(
                    ["git", "merge-base", base, "HEAD" if directory else label],
                    cwd=directory or root,
                    capture_output=True,
                )
                if result.returncode == 0:
                    ancestor = result.stdout.decode().strip()
                    ancestor_entries = original if ancestor == base else tree(ancestor)
                elif result.returncode != 1 or result.stderr:
                    raise ValueError(
                        result.stderr.decode(errors="replace") or "git merge-base failed"
                    )
                elif (
                    git(directory or root, "rev-parse", "--is-shallow-repository").strip() == "true"
                ):
                    raise ValueError("shallow history: cannot verify deletions")
            deleted = [
                name
                for name in ancestor_entries
                if name not in entries
                or (directory is not None and not (directory / name).exists())
            ]
            if deleted:
                raise ValueError(f"deleted migration: {label}:{deleted[0]}")
        for name, m in entries.items():
            if directory and not (directory / name).exists():
                continue
            if directory:
                source = directory / name
                if not source.resolve().is_relative_to(directory):
                    raise ValueError("outside worktree")
                blob = git(directory, "hash-object", "--", name).strip()
            else:
                blob = git(root, "rev-parse", label + ":" + name).strip()
            number = int(m[1])
            if directory == root and name not in original:
                local[name] = m
            if (name, blob) in blobs:
                continue
            blobs.add((name, blob))
            if name in original and git(root, "rev-parse", base + ":" + name).strip() == blob:
                continue
            if check_sql:
                sql = (
                    (directory / name).read_text()
                    if directory
                    else git(root, "show", label + ":" + name)
                )
                if not compatible(sql):
                    raise ValueError(f"destructive migration: {name}")
            if name in original:
                continue
            highest = max(highest, number)
            if not renumber and number <= floor:
                raise ValueError(f"{name} not above base {floor}")
            if number in seen and seen_path[number] != name:
                collisions.add(number)
                if not renumber:
                    raise ValueError(f"duplicate {number}: {seen[number]} and {label}:{name}")
            seen_path[number] = name
            seen[number] = f"{label}:{name}"

    checked: set[str] = set()
    if scope != "branches" or renumber:
        for block in git(root, "worktree", "list", "--porcelain", "-z").split("\0\0"):
            if not block:
                continue
            fields = block.split("\0")
            directory = Path(fields[0].removeprefix("worktree ")).resolve()
            if (
                "bare" in fields
                or not directory.is_dir()
                or any(f.startswith("prunable") for f in fields)
            ):
                continue
            checked.update(s[7:] for s in fields if s.startswith("branch "))
            visit(
                str(directory),
                files(
                    git(directory, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
                ),
                directory,
                unborn=any(re.fullmatch(r"HEAD 0+", field) for field in fields),
            )
    if scope != "worktrees" or renumber:
        for ref in git(root, "for-each-ref", "--format=%(refname)", "refs/heads").splitlines():
            if ref not in checked:
                tip = resolve(root, ref)
                visit(tip, tree(tip))
    moves: list[tuple[Path, Path]] = []
    plan: list[str] = []
    for name, m in (
        sorted(local.items(), key=lambda pair: (int(pair[1][1]), pair[0])) if renumber else []
    ):
        if int(m[1]) > floor and int(m[1]) not in collisions:
            continue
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
