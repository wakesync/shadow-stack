"""Validate runtime turn-log review receipts, never inferring family from a label.

Provenance boundary:
`attest()` verifies runtime turn-log receipt payloads (schema contract, model
and provider family mapping, git ancestry and diff scope coverage) and binds
each attested receipt by its canonical SHA-256 digest (`receipt_digest()`) into
the review ledger. Cryptographic external signature verification over receipts
is out of scope here and deferred to W4-D.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import sha256_hex
from shadow_stack.patch_guard import path_matches_any

FAMILIES: dict[str, list[str]] = {
    "anthropic": ["anthropic", "claude"],
    "openai": ["openai", "codex"],
    "google": ["google", "gemini"],
    "xai": ["xai", "grok"],
}
COVER: list[str] = ["**/auth/**", "**/migrations/**", "specs/**"]

SCOPE_MODES: frozenset[str] = frozenset({"FULL_DIFF", "SCOPED_DELTA", "FINAL_MERGE_GATE"})
SEVERITIES: frozenset[str] = frozenset({"P0", "P1", "P2", "P3"})

RECEIPT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "head_sha",
        "base",
        "scope_mode",
        "files_reviewed",
        "turns",
        "requested_model",
        "verdict",
        "findings",
    }
)
RECEIPT_OPTIONAL_STRING_KEYS: frozenset[str] = frozenset(
    {"id", "receipt_id", "scope", "label", "timestamp_utc"}
)
RECEIPT_ALLOWED_KEYS: frozenset[str] = (
    RECEIPT_REQUIRED_KEYS | RECEIPT_OPTIONAL_STRING_KEYS | frozenset({"fallback"})
)
TURN_ALLOWED_KEYS: frozenset[str] = frozenset({"model", "provider", "fallback"})
FINDING_ALLOWED_KEYS: frozenset[str] = frozenset({"file", "severity", "repro", "message", "line"})


def receipt_digest(data: dict[str, Any]) -> str:
    """Return the canonical SHA-256 hex digest of a receipt payload."""
    return sha256_hex(
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    )


def git(root: Path, *args: str) -> str:
    return (
        subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)
        .decode("utf8")
        .rstrip("\n")
    )


def resolve_commit(root: Path, ref: str, *, label: str = "base") -> str:
    if not ref.strip() or ref.startswith("-"):
        raise ValueError(f"invalid {label}")
    try:
        return git(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"invalid {label}") from exc


def commit(root: Path, sha: str, *, label: str = "head_sha") -> str:
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", sha):
        raise ValueError(f"invalid {label}")
    resolved = resolve_commit(root, sha, label=label)
    if resolved != sha:
        raise ValueError(f"invalid {label}")
    return sha


def verify_commit_range(root: Path, base_ref: str, head_sha: str) -> tuple[str, str, list[str]]:
    """Resolve and verify strict ancestry and non-empty diff for base..head."""
    head = commit(root, head_sha, label="head_sha")
    base = resolve_commit(root, base_ref, label="base")
    if base == head:
        raise ValueError("EMPTY_DIFF")
    ancestry = subprocess.run(
        ["git", "merge-base", "--is-ancestor", "--", base, head],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if ancestry.returncode != 0:
        raise ValueError("BASE_NOT_ANCESTOR")
    raw_changed = git(root, "diff", "--no-renames", "--name-only", "-z", f"{base}..{head}", "--")
    changed = [path for path in raw_changed.split("\0") if path]
    if not changed:
        raise ValueError("EMPTY_DIFF")
    return base, head, changed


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


def validate_receipt_schema(data: dict[str, Any]) -> None:
    """Validate receipt structure against review-receipt-v1.json (pure Python)."""
    unknown = sorted(set(data) - RECEIPT_ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"unknown receipt fields: {unknown}")
    missing = sorted(RECEIPT_REQUIRED_KEYS - set(data))
    if missing:
        raise ValueError(f"missing receipt fields: {missing}")
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", text(data, "head_sha")):
        raise ValueError("invalid head_sha")
    if text(data, "base").strip() != data["base"]:
        raise ValueError("base")
    for key in RECEIPT_OPTIONAL_STRING_KEYS:
        if key in data:
            text(data, key)
    if "fallback" in data and not isinstance(data["fallback"], bool):
        raise ValueError("fallback")
    if data.get("scope_mode") not in SCOPE_MODES:
        raise ValueError("scope_mode")
    files = data.get("files_reviewed")
    if not isinstance(files, list) or not all(
        isinstance(f, str) and f.strip() for f in cast(list[Any], files)
    ):
        raise ValueError("files_reviewed")
    turns = rows(data, "turns")
    if not turns:
        raise ValueError("turns")
    for turn in turns:
        turn_unknown = sorted(set(turn) - TURN_ALLOWED_KEYS)
        if turn_unknown:
            raise ValueError(f"unknown turn fields: {turn_unknown}")
        text(turn, "model")
        text(turn, "provider")
        if "fallback" in turn and not isinstance(turn["fallback"], bool):
            raise ValueError("turn fallback")
    text(data, "requested_model")
    text(data, "verdict")
    for finding in rows(data, "findings"):
        finding_unknown = sorted(set(finding) - FINDING_ALLOWED_KEYS)
        if finding_unknown:
            raise ValueError(f"unknown finding fields: {finding_unknown}")
        text(finding, "file")
        if finding.get("severity") not in SEVERITIES:
            raise ValueError("finding")
        if "repro" in finding and not isinstance(finding["repro"], str):
            raise ValueError("finding")
        if "message" in finding and not isinstance(finding["message"], str):
            raise ValueError("finding")
        if "line" in finding:
            line = finding["line"]
            if type(line) is not int or line < 1:
                raise ValueError("finding")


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
    expected_base: str | None = None,
) -> str:
    validate_receipt_schema(data)
    family = identity(data, families, builder=builder)
    base, _head, changed = verify_commit_range(root, text(data, "base"), text(data, "head_sha"))
    if expected_base is not None:
        pinned = resolve_commit(root, expected_base, label="base")
        if base != pinned:
            raise ValueError("BASE_MISMATCH")
    files = set(cast(list[str], data["files_reviewed"]))
    cover_globs = tuple(require_files_cover)
    if data["scope_mode"] == "FULL_DIFF":
        if any(path not in files for path in changed):
            raise ValueError("PARTIAL_SCOPE_REVIEW")
    else:
        for path in changed:
            if path not in files and path_matches_any(path, cover_globs):
                raise ValueError("PARTIAL_SCOPE_REVIEW")
    return family
