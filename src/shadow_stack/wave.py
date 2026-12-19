"""Wave manifests: base, shared_allow and [[slice]] tables with id and optional head."""

import subprocess
import tomllib
import unicodedata
from graphlib import TopologicalSorter
from itertools import combinations, product
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import validate_git_ref
from shadow_stack.patch_guard import path_matches_any

type Table = dict[str, Any]


def git(root: Path, *args: str) -> str:
    p = subprocess.run(["git", *args], cwd=root, capture_output=True)
    if p.returncode:
        raise ValueError((p.stderr + p.stdout).decode(errors="replace") or f"git {args[0]} failed")
    return p.stdout.decode(errors="surrogateescape")


def resolve(root: Path, ref: str) -> str:
    validate_git_ref(ref, "ref")
    if any(c in ref for c in ":^~?*[\\") or ".." in ref or "@{" in ref:
        raise ValueError("invalid ref")
    return git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()


def norm(s: str) -> str:
    s = unicodedata.normalize("NFC", s.strip().replace("\\", "/")).casefold()
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def transitions(s: str) -> list[tuple[str, str]]:
    # Epsilon, any character, and non-slash are encoded by '', ** and *.
    if not s:
        return []
    if s == "/**":
        return [("", ""), ("/", "**")]
    if s.startswith("**/"):
        return [("", s[3:]), ("**", "\0" + s[3:]), ("/", s[3:])]
    if s.startswith("\0"):
        return [("**", s), ("/", s[1:])]
    if s.startswith("**"):
        return [("", s[2:]), ("**", s)]
    if s.startswith("*"):
        return [("", s[1:]), ("*", s)]
    return [("*" if s[0] == "?" else s[0], s[1:])]


def overlaps(a: str, b: str, shared: tuple[str, ...]) -> bool:
    # Product of glob automata and a trie of explicitly exempt paths.
    a, b = (norm(p) + ("**" if norm(p).endswith("/") else "") for p in (a, b))
    pending = [(a, b, tuple(map(norm, shared)))]
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    while pending:
        node = pending.pop()
        if node in seen:
            continue
        seen.add(node)
        x, y, allowed = node
        if not x and not y and "" not in allowed:
            return True
        left, right = transitions(x), transitions(y)
        pending.extend((u, y, allowed) for c, u in left if not c)
        pending.extend((x, v, allowed) for d, v in right if not d)
        for (c, u), (d, v) in product(left, right):
            if not c or not d:
                continue
            if c in ("*", "**"):
                c, d = d, c
            if c == d or d == "**" or (d == "*" and c != "/"):
                pending.append((u, v, tuple(t[1:] for t in allowed if t.startswith(c))))
    return False


def strings(row: Table, key: str) -> tuple[str, ...]:
    values: Any = row.get(key, [])
    if not isinstance(values, list) or any(
        not isinstance(x, str) or not x.strip() for x in cast(list[Any], values)
    ):
        raise ValueError(f"invalid {key}")
    return tuple(cast(list[str], values))


def validate(rows: dict[str, Table], shared: tuple[str, ...] = ()) -> None:
    graph = {k: set(strings(v, "depends_on")) for k, v in rows.items()}
    if not rows:
        raise ValueError("empty wave")
    for k in TopologicalSorter(graph).static_order():
        if k not in rows:
            raise ValueError(f"unknown dependency {k}")
        graph[k] = graph[k].union(*(graph[d] for d in graph[k]))
        if not strings(rows[k], "owned_paths"):
            raise ValueError(f"{k}: empty owned_paths")
        strings(rows[k], "exclusive_resources")
    for i, j in combinations(rows, 2):
        a, b = rows[i], rows[j]
        if a.get("wave") == b.get("wave") and any(
            overlaps(x, y, shared) for x, y in product(a["owned_paths"], b["owned_paths"])
        ):
            raise ValueError(f"overlapping ownership: {i}, {j}")
        if any(row.get("state") in ("done", "merged") for row in (a, b)):
            continue
        if ((i not in graph[j] and j not in graph[i]) or (a.get("head") and b.get("head"))) and set(
            a.get("exclusive_resources", [])
        ).intersection(b.get("exclusive_resources", [])):
            raise ValueError(f"exclusive resource collision: {i}, {j}")


def check(root: Path, base: str, head: str, allowed: tuple[str, ...]) -> None:
    for path in git(
        root,
        "diff",
        "--no-renames",
        "--name-only",
        "-z",
        resolve(root, base),
        resolve(root, head),
        "--",
    ).split("\0"):
        if path and not path_matches_any(path, allowed):
            raise ValueError(f"out of scope: {path}")


def merge_tree(root: Path, base: str, heads: list[str], inputs: tuple[str, ...]) -> str:
    current = resolve(root, base)
    tips = [resolve(root, h) for h in heads]
    for tip in tips:
        for path in git(
            root,
            "diff",
            "--no-renames",
            "--diff-filter=D",
            "--name-only",
            "-z",
            current + "..." + tip,
            "--",
        ).split("\0"):
            if path and path_matches_any(path, inputs):
                raise ValueError(f"adapter input removed by sibling: {path}")
    for tip in tips:
        try:
            tree = git(root, "merge-tree", "--write-tree", current, tip).strip()
        except ValueError as e:
            raise ValueError(
                f"merge conflict or unsupported git merge-tree --write-tree: {e}"
            ) from e
        current = git(
            root,
            "-c",
            "user.name=wave",
            "-c",
            "user.email=wave@example.org",
            "commit-tree",
            tree,
            "-p",
            current,
            "-p",
            tip,
            "-m",
            "wave preview",
        ).strip()
    return current


def run(
    root: Path,
    settings: Table,
    base: str,
    action: str,
    name: str,
    head: str,
    inputs: tuple[str, ...],
) -> str:
    path = (root / settings["manifest"]).resolve()
    if not path.is_relative_to(root):
        raise ValueError("manifest outside root")
    data = tomllib.loads(path.read_text())
    base = data.get("base", data.get("base_ref", base))
    items: Any = data.get("slice", data.get("slices", []))
    rows: dict[str, Table] = {}
    if isinstance(items, dict):
        rows = cast(dict[str, Table], items)
    else:
        for row in items:
            key = row.get("id", row.get("name"))
            if not key or key in rows:
                raise ValueError("missing or duplicate slice id")
            rows[key] = row
    shared = strings(data, "shared_allow")
    validate(rows, shared)
    active = [
        v["head"]
        for v in rows.values()
        if v.get("head") and v.get("state") not in ("done", "merged")
    ]
    if len(active) > settings["max_concurrent"]:
        raise ValueError("too many active slices")
    if action == "check":
        row = rows[name]
        base = resolve(root, base)
        if not row.get("head") and len(active) >= settings["max_concurrent"]:
            raise ValueError("no available wave slot")
        for dep in row.get("depends_on", []):
            dependency = resolve(root, rows[dep]["head"]) if rows[dep].get("head") else None
            if not dependency or git(root, "merge-base", dependency, base).strip() != dependency:
                raise ValueError(f"unmerged dependency {dep}")
        check(root, base, head, strings(row, "owned_paths") + shared)
    if action == "merge-tree":
        return merge_tree(root, base, active, inputs)
    return "ok"
