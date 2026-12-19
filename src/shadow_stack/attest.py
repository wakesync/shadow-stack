"""Validate runtime turn evidence, never inferring family from a label."""

import re
import subprocess
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, cast

FAMILIES = {
    "anthropic": ["anthropic", "claude"],
    "openai": ["openai", "codex"],
    "google": ["google", "gemini"],
    "xai": ["xai", "grok"],
}
COVER = ["**/auth/**", "**/migrations/**", "specs/**"]


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=root).decode("utf8").rstrip("\n")


def commit(root: Path, sha: str) -> str:
    if (
        not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", sha)
        or git(root, "rev-parse", "--verify", sha + "^{commit}") != sha
    ):
        raise ValueError("invalid head_sha")
    return sha


def text(data: dict[str, Any], key: str) -> str:
    v = data.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ValueError(key)
    return v


def rows(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    items = data.get(key)
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in cast(list[Any], items)):
        raise ValueError(key)
    return cast(list[dict[str, Any]], items)


def identity(
    data: dict[str, Any], families: dict[str, list[str]] = FAMILIES, *, builder: bool = False
) -> str:
    turns = rows(data, "turns")
    aliases = {p.lower(): f for f, providers in families.items() for p in providers}
    served = {(text(t, "model"), aliases.get(text(t, "provider").lower())) for t in turns}
    if (
        not served
        or any(not f or m.lower() in ("unknown", "fallback") for m, f in served)
        or any(t.get("fallback") for t in [data, *turns])
    ):
        raise ValueError("UNKNOWN_IDENTITY")
    if len(served) != 1:
        raise ValueError("MIXED_MODEL_REVIEW")
    model, family = served.pop()
    if model != text(data, "requested_model"):
        raise ValueError("builder_model_drift" if builder else "LABEL_MODEL_DRIFT")
    if not family:
        raise ValueError("UNKNOWN_IDENTITY")
    return family


def attest(
    root: Path,
    data: dict[str, Any],
    families: dict[str, list[str]] = FAMILIES,
    require_files_cover: list[str] = COVER,
    *,
    builder: bool = False,
) -> str:
    family = identity(data, families, builder=builder)
    head = commit(root, text(data, "head_sha"))
    base = git(root, "rev-parse", "--verify", "--end-of-options", text(data, "base") + "^{commit}")
    if data.get("scope_mode") not in ("FULL_DIFF", "SCOPED_DELTA", "FINAL_MERGE_GATE"):
        raise ValueError("scope_mode")
    files = data.get("files_reviewed")
    if not isinstance(files, list) or not all(
        isinstance(f, str) and f for f in cast(list[Any], files)
    ):
        raise ValueError("files_reviewed")
    changed = git(root, "diff", "--no-renames", "--name-only", "-z", base, head, "--").split("\0")
    for path in changed:
        if (
            path
            and path not in files
            and any(
                fnmatchcase(path, g) or fnmatchcase(path, g.removeprefix("**/"))
                for g in require_files_cover
            )
        ):
            raise ValueError("PARTIAL_SCOPE_REVIEW")
    text(data, "verdict")
    for finding in rows(data, "findings"):
        text(finding, "file")
        if finding.get("severity") not in ("P0", "P1", "P2", "P3") or not isinstance(
            finding.get("repro", ""), str
        ):
            raise ValueError("finding")
    return family
