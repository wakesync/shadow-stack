"""Spec-to-code drift detector for formal specifications.

Each formal spec declares a metadata header in comments (or frontmatter):
  // covered_files: src/foo.py, src/bar.py
  // last_checked_sha: <git-sha>
or:
  // covered_files: src/foo.py, src/bar.py
  // last_checked_digest: <sha256-hex>

When any covered file changes after last_checked_sha (committed or uncommitted),
or its digest diverges from last_checked_digest, the spec is flagged as drifted.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import posixpath
import re
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from shadow_stack.cache import DEFAULT_SKIP_DIRS, expand_input_globs
from shadow_stack.config import ConfigError, ShadowStackConfig, SpecDriftConfig, validate_git_ref

COVERED_RE = re.compile(r"\bcovered_files\s*:\s*(.+)")
SHA_RE = re.compile(r"\blast_checked_sha\s*:\s*([0-9a-fA-F]{64}|[0-9a-fA-F]{7,40})\s*$")
FULL_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
DIGEST_RE = re.compile(r"\blast_checked_digest\s*:\s*([0-9a-fA-F]{64})\s*$")
_SHA_KEY_RE = re.compile(r"\blast_checked_sha\s*:")
_DIGEST_KEY_RE = re.compile(r"\blast_checked_digest\s*:")
_REGULAR_FILE_MODES = frozenset({b"100644", b"100755"})


@dataclass(frozen=True)
class SpecHeader:
    """Parsed drift-tracking metadata from a formal specification."""

    covered_patterns: tuple[str, ...]
    last_checked_sha: str | None = None
    last_checked_digest: str | None = None


@dataclass(frozen=True)
class DriftFinding:
    """Single spec-drift finding."""

    spec_path: str
    rule: str
    message: str
    changed_files: tuple[str, ...] = ()


def parse_spec_header(text: str, *, reject_duplicates: bool = False) -> SpecHeader | None:
    """Parse metadata, retaining first-value compatibility outside drift checks."""
    covered: list[str] = []
    sha: str | None = None
    digest: str | None = None

    seen: set[str] = set()
    block_end: str | None = None
    for line in text.splitlines()[:40]:
        if line.lstrip().startswith("/*"):
            block_end = "*/"
        elif line.lstrip().startswith("/-"):
            block_end = "-/"
        if block_end and block_end in line:
            line = line.rstrip().removesuffix(block_end)
            block_end = None
        keys = re.findall(r"\b(covered_files|last_checked_sha|last_checked_digest)\s*:", line)
        if reject_duplicates and len(keys) > 1:
            raise ValueError("multiple drift header keys on one line")
        for key in keys:
            if reject_duplicates and key in seen:
                raise ValueError(f"duplicate drift header key: {key}")
            seen.add(key)
        if not covered:
            m_cov = COVERED_RE.search(line)
            if m_cov:
                raw_items = m_cov.group(1).strip()
                if (
                    raw_items.startswith("[")
                    and raw_items.endswith("]")
                    and "]" not in raw_items[1:-1].split("[")[0]
                ):
                    raw_items = raw_items[1:-1]
                for part in raw_items.split(","):
                    cleaned = part.strip().strip("\"'")
                    if cleaned:
                        pattern = cleaned.replace("\\", "/")
                        if re.match(r"^[A-Za-z]:", pattern) or any(
                            part in {"", ".", ".."} for part in pattern.split("/")
                        ):
                            raise ConfigError(
                                f"invalid covered_files pattern: {cleaned!r}; expected a canonical relative path"
                            )
                        covered.append(cleaned)
        if sha is None:
            m_sha = SHA_RE.search(line)
            if m_sha:
                sha = m_sha.group(1).lower()
        if digest is None:
            m_dig = DIGEST_RE.search(line)
            if m_dig:
                digest = m_dig.group(1).lower()

    if not covered and sha is None and digest is None:
        return None
    return SpecHeader(
        covered_patterns=tuple(covered),
        last_checked_sha=sha,
        last_checked_digest=digest,
    )


def compute_covered_digest(root: Path, covered_files: tuple[str, ...]) -> str:
    """Compute a deterministic SHA-256 digest over matched covered files."""
    hasher = hashlib.sha256()
    for rel in sorted(covered_files):
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update((root / rel).read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()


def _git_changed_since(
    root: Path, base_sha: str, paths: tuple[str, ...]
) -> tuple[bool, list[str], str]:
    """Return (ok, changed_paths, error_message) for git diff against base_sha."""
    if not FULL_SHA_RE.fullmatch(base_sha):
        return (
            False,
            [],
            f"Git commit '{base_sha}' must be a full 40-char or 64-char hex commit SHA",
        )
    verify = subprocess.run(
        ["git", "cat-file", "-t", base_sha],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0 or verify.stdout.strip() != "commit":
        return False, [], f"Git commit '{base_sha}' not found in repository history"

    committed = subprocess.run(
        ["git", "diff", "--name-only", f"{base_sha}..HEAD", "--", *paths],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if committed.returncode != 0:
        return False, [], f"git diff failed: {committed.stderr.strip()}"

    working = subprocess.run(
        ["git", "diff", "--name-only", "--", *paths],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    staged = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--", *paths],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    changed = sorted(
        {
            line.strip()
            for block in (committed.stdout, working.stdout, staged.stdout)
            for line in block.splitlines()
            if line.strip()
        }
    )
    return True, changed, ""


def run_spec_drift_check(root: Path, cfg: SpecDriftConfig) -> list[DriftFinding]:
    """Verify every formal spec's covered_files anchor is current."""
    resolved_root = root.resolve()
    findings: list[DriftFinding] = []

    base = None
    if cfg.require_anchor_on_base:
        try:
            base = _commit(root, cfg.base_ref)
        except (OSError, ValueError) as exc:
            return [DriftFinding(".", "anchor-not-on-base", str(exc))]

    for spec_rel in expand_input_globs(resolved_root, cfg.spec_globs):
        text = (resolved_root / spec_rel).read_text(encoding="utf-8", errors="replace")
        header_block = "\n".join(text.splitlines()[:40])
        try:
            header = parse_spec_header(text, reject_duplicates=True)
        except ValueError as exc:
            findings.append(DriftFinding(spec_rel, "invalid-drift-header", str(exc)))
            continue
        if header is None or not header.covered_patterns:
            if cfg.strict:
                findings.append(
                    DriftFinding(
                        spec_path=spec_rel,
                        rule="missing-drift-header",
                        message="Spec is missing covered_files metadata header",
                    )
                )
            continue

        bad_sha = False
        bad_digest = False
        if header.last_checked_sha is None and _SHA_KEY_RE.search(header_block):
            bad_sha = True
            findings.append(
                DriftFinding(spec_rel, "invalid-drift-sha", "Malformed last_checked_sha")
            )
        elif header.last_checked_sha is not None and not FULL_SHA_RE.fullmatch(
            header.last_checked_sha
        ):
            bad_sha = True
            findings.append(
                DriftFinding(
                    spec_rel,
                    "invalid-drift-sha",
                    f"Abbreviated or invalid commit SHA '{header.last_checked_sha}'; "
                    "expected full 40-char or 64-char hex commit hash",
                )
            )

        if header.last_checked_digest is None and _DIGEST_KEY_RE.search(header_block):
            bad_digest = True
            findings.append(
                DriftFinding(spec_rel, "invalid-drift-digest", "Malformed last_checked_digest")
            )

        if base and header.last_checked_sha and not bad_sha:
            try:
                _ancestor(root, header.last_checked_sha, base)
            except (ValueError, OSError) as exc:
                findings.append(DriftFinding(spec_rel, "anchor-not-on-base", str(exc)))

        matched_files = expand_input_globs(resolved_root, header.covered_patterns)
        if not matched_files:
            findings.append(
                DriftFinding(
                    spec_path=spec_rel,
                    rule="empty-covered-files",
                    message=f"covered_files matched 0 files: {list(header.covered_patterns)}",
                )
            )
            continue

        if header.last_checked_digest is None and header.last_checked_sha is None:
            if cfg.strict and not bad_sha and not bad_digest:
                findings.append(
                    DriftFinding(
                        spec_path=spec_rel,
                        rule="missing-drift-anchor",
                        message="Spec must declare last_checked_sha or last_checked_digest",
                    )
                )
            continue

        if header.last_checked_digest is not None:
            actual = compute_covered_digest(resolved_root, matched_files)
            if actual != header.last_checked_digest:
                findings.append(
                    DriftFinding(
                        spec_path=spec_rel,
                        rule="spec-digest-drift",
                        message=(
                            f"Covered files changed: expected digest {header.last_checked_digest[:12]}, "
                            f"got {actual[:12]}. Re-verify spec and update last_checked_digest."
                        ),
                        changed_files=matched_files,
                    )
                )

        if header.last_checked_sha is not None and not bad_sha:
            ok, changed, err = _git_changed_since(
                resolved_root, header.last_checked_sha, matched_files
            )
            if not ok:
                findings.append(
                    DriftFinding(
                        spec_path=spec_rel,
                        rule="invalid-drift-sha",
                        message=err,
                    )
                )
            elif changed:
                findings.append(
                    DriftFinding(
                        spec_path=spec_rel,
                        rule="spec-sha-drift",
                        message=(
                            f"Covered files changed since {header.last_checked_sha}: "
                            f"{', '.join(changed)}. Re-verify spec and update last_checked_sha."
                        ),
                        changed_files=tuple(changed),
                    )
                )

    return findings


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(["git", *args], cwd=root, capture_output=True)
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or "Git check failed")
    return result.stdout


def _commit(root: Path, ref: str) -> str:
    validate_git_ref(ref, "commit")
    sha = _git(root, "rev-parse", "--verify", "--end-of-options", ref).decode().strip()
    if not FULL_SHA_RE.fullmatch(sha):
        raise ValueError(f"Invalid commit: {ref}")
    obj_type = _git(root, "cat-file", "-t", sha).decode().strip()
    if obj_type != "commit":
        raise ValueError(f"Expected commit object for '{ref}', got {obj_type}")
    return sha


def _ancestor(root: Path, anchor: str, base: str) -> str:
    if not FULL_SHA_RE.fullmatch(anchor):
        raise ValueError(
            f"invalid-drift-sha: '{anchor}' must be a full 40-char or 64-char commit SHA"
        )
    try:
        sha = _commit(root, anchor)
        _git(root, "merge-base", "--is-ancestor", sha, base)
        return sha
    except ValueError as exc:
        raise ValueError(f"anchor-not-on-base: {anchor} not reachable from {base}") from exc


def _normalize_tree_path(path: str) -> str:
    unified = unicodedata.normalize("NFC", path.replace("\\", "/"))
    collapsed = posixpath.normpath(unified) if unified else ""
    while collapsed.startswith("../"):
        collapsed = collapsed[3:]
    return collapsed.lstrip("/")


def _compile_tree_globs(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    """Compile globs with filesystem-aligned case sensitivity (matching expand_input_globs).

    Known parity limits: cache.expand_input_globs may prefer a literal [ab].py
    file over a character class and does not share tree Unicode normalization.
    """
    flags = re.DOTALL | (re.IGNORECASE if os.name == "nt" else 0)
    compiled: list[re.Pattern[str]] = []
    for raw in patterns:
        pat = unicodedata.normalize("NFC", raw.strip().replace("\\", "/"))
        if not pat:
            continue
        while pat.startswith("./"):
            pat = pat[2:]
        pat = pat.lstrip("/")
        if pat.endswith("/"):
            pat += "**"
        out: list[str] = []
        i = 0
        n = len(pat)
        while i < n:
            if pat.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
            elif pat.startswith("/**", i) and i + 3 == n:
                out.append("(?:/.*)?")
                i += 3
            elif pat.startswith("**", i):
                out.append(".*")
                i += 2
            elif pat[i] == "*":
                out.append("[^/]*")
                i += 1
            elif pat[i] == "[":
                # Path.glob uses fnmatch classes: ! negates, ^ is literal.
                j = i + 1
                if pat.startswith("!", j):
                    j += 1
                if pat.startswith("]", j):
                    j += 1
                close = pat.find("]", j)
                if close < 0 or "/" in pat[i:close]:
                    out.append(r"\[")
                    i += 1
                else:
                    # Remove fnmatch's end anchor (\Z or \z) for this single token.
                    out.append("(?!/)" + fnmatch.translate(pat[i : close + 1])[:-2])
                    i = close + 1
            elif pat[i] == "?":
                out.append("[^/]")
                i += 1
            else:
                out.append(re.escape(pat[i]))
                i += 1
        compiled.append(re.compile("".join(out) + r"\Z", flags))
    return tuple(compiled)


def _tree_path_matches(path: str, compiled: tuple[re.Pattern[str], ...]) -> bool:
    normalized = _normalize_tree_path(path)
    return any(regex.match(normalized) for regex in compiled)


def _tree(root: Path, sha: str, patterns: tuple[str, ...]) -> dict[str, str]:
    blobs: dict[str, str] = {}
    compiled = _compile_tree_globs(patterns)
    for record in _git(root, "ls-tree", "-rz", sha).split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if mode not in _REGULAR_FILE_MODES or kind != b"blob":
            continue
        path = name.decode("utf-8", errors="replace")
        if any(part in DEFAULT_SKIP_DIRS for part in Path(path).parts):
            continue
        if _tree_path_matches(path, compiled):
            blobs[path] = oid.decode("ascii")
    return blobs


def _tree_digest(root: Path, blobs: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for name, blob in sorted(blobs.items()):
        digest.update(name.encode("utf-8") + b"\0" + _git(root, "cat-file", "blob", blob) + b"\0")
    return digest.hexdigest()


def pr_range(cfg: ShadowStackConfig, args: argparse.Namespace) -> int:
    """Inspect the committed head tree, never the caller's working tree."""
    root, policy = cfg.root, cfg.spec_drift
    try:
        parts = re.split(r"(\.{2,3})", args.pr_range)
        if len(parts) != 3 or not parts[0] or not parts[2] or parts[1] not in {"..", "..."}:
            raise ValueError(
                f"Invalid --pr-range '{args.pr_range}': expected <base>..<head> or <base>...<head>"
            )
        left, sep, right = parts
        try:
            base = _commit(root, left)
        except ValueError as exc:
            raise ValueError(f"Invalid --pr-range base ref '{left}': {exc}") from exc
        try:
            head = _commit(root, right)
        except ValueError as exc:
            raise ValueError(f"Invalid --pr-range head ref '{right}': {exc}") from exc
        start = _git(root, "merge-base", base, head).decode().strip() if sep == "..." else base

        start_specs = _tree(root, start, policy.spec_globs)
        head_specs = _tree(root, head, policy.spec_globs)
        deleted_specs = sorted(start_specs.keys() - head_specs.keys())
        if deleted_specs:
            raise ValueError(f"spec-deleted: {', '.join(deleted_specs)}")

        for path, oid in sorted(head_specs.items()):
            text = _git(root, "cat-file", "blob", oid).decode("utf-8", errors="replace")
            header_block = "\n".join(text.splitlines()[:40])
            header = parse_spec_header(text, reject_duplicates=True)
            if not header or not header.covered_patterns:
                if policy.strict:
                    raise ValueError(f"{path}: missing-drift-header")
                continue
            if header.last_checked_digest is None and _DIGEST_KEY_RE.search(header_block):
                raise ValueError(f"{path}: invalid-drift-digest: malformed last_checked_digest")
            if header.last_checked_sha is None and _SHA_KEY_RE.search(header_block):
                raise ValueError(f"{path}: invalid-drift-sha: malformed last_checked_sha")
            if header.last_checked_sha is not None and not FULL_SHA_RE.fullmatch(
                header.last_checked_sha
            ):
                raise ValueError(
                    f"{path}: invalid-drift-sha: abbreviated or invalid SHA "
                    f"'{header.last_checked_sha}'"
                )

            patterns = header.covered_patterns
            current = _tree(root, head, patterns)
            if not current:
                raise ValueError(f"{path}: empty-covered-files")
            if header.last_checked_sha:
                anchor = _ancestor(root, header.last_checked_sha, base)
                previous = _tree(root, anchor, patterns)
                if previous != current:
                    affected = sorted(
                        p
                        for p in (previous.keys() | current.keys())
                        if previous.get(p) != current.get(p)
                    )
                    raise ValueError(f"{path}: spec-sha-drift since {anchor}: {affected}")
            elif policy.strict and not header.last_checked_digest:
                raise ValueError(f"{path}: missing or invalid drift anchor")
            if (
                header.last_checked_digest
                and _tree_digest(root, current) != header.last_checked_digest
            ):
                raise ValueError(f"{path}: spec-digest-drift")
        return 0
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"drift: {exc}\n")
        return 1


def _find_remap_commit(
    root: Path, base: str, patterns: tuple[str, ...], target: dict[str, str]
) -> str:
    """Walk the first-parent chain of `base` and return the unique span's earliest commit."""
    compiled = _compile_tree_globs(patterns)
    state = _tree(root, base, patterns)
    raw = _git(
        root,
        "log",
        "--first-parent",
        "-m",
        "--raw",
        "--no-renames",
        "--root",
        "--no-abbrev",
        "-z",
        "--format=%x1e%H",
        base,
    )
    parts = raw.split(b"\0")
    i = 0
    in_span = False
    span_count = 0
    earliest_match: str | None = None

    while i < len(parts):
        part = parts[i]
        if not part:
            i += 1
            continue
        if not part.startswith(b"\x1e"):
            raise ValueError("Unexpected git log output while remapping")
        sha = part[1:].decode("ascii")
        i += 1

        if state == target:
            if not in_span:
                in_span = True
                span_count += 1
            earliest_match = sha
        else:
            in_span = False

        while i < len(parts):
            meta = parts[i]
            if meta.startswith(b"\n:"):
                meta = meta[1:]
            if not meta.startswith(b":"):
                break
            if i + 1 >= len(parts):
                raise ValueError("Truncated git log diff entry while remapping")
            old_mode, _new_mode, old_oid, _new_oid, _status = meta[1:].split()
            path = parts[i + 1].decode("utf-8", errors="replace")
            i += 2
            if any(seg in DEFAULT_SKIP_DIRS for seg in Path(path).parts):
                continue
            if _tree_path_matches(path, compiled):
                if old_mode in _REGULAR_FILE_MODES:
                    state[path] = old_oid.decode("ascii")
                else:
                    state.pop(path, None)

    if span_count == 0 or earliest_match is None:
        raise ValueError("No matching commit on base")
    if span_count > 1:
        raise ValueError(
            f"Ambiguous remap: {span_count} disjoint matching spans on base; "
            "re-verify spec manually"
        )
    return earliest_match


def remap(cfg: ShadowStackConfig, args: argparse.Namespace) -> int:
    root = cfg.root.resolve()
    try:
        path = (root / args.spec).resolve(strict=True)
        if ".." in Path(args.spec).parts or not path.is_relative_to(root) or not path.is_file():
            raise ValueError("Invalid spec path")
        text = path.read_text(encoding="utf-8", errors="replace")
        header_block = "\n".join(text.splitlines()[:40])
        header = parse_spec_header(text, reject_duplicates=True)
        if not header or not header.last_checked_sha or not header.covered_patterns:
            raise ValueError("Expected covered_files and last_checked_sha")
        if not FULL_SHA_RE.fullmatch(header.last_checked_sha):
            raise ValueError(
                f"Abbreviated or invalid commit SHA '{header.last_checked_sha}'; "
                "expected full 40-char or 64-char hex commit hash"
            )
        if header.last_checked_digest is None and _DIGEST_KEY_RE.search(header_block):
            raise ValueError("Malformed last_checked_digest")
        base = _commit(root, args.base or cfg.spec_drift.base_ref)
        target = _tree(root, _commit(root, header.last_checked_sha), header.covered_patterns)
        if not target:
            raise ValueError("empty-covered-files")
        if header.last_checked_digest and _tree_digest(root, target) != header.last_checked_digest:
            raise ValueError("Anchor and digest disagree")
        suggested = _find_remap_commit(root, base, header.covered_patterns, target)
        sys.stdout.write(f"{args.spec}: suggested last_checked_sha: {suggested}\n")
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        sys.stderr.write(f"remap: {exc}\n")
        return 1
