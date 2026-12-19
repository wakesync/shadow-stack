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
import hashlib
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from shadow_stack.cache import expand_input_globs
from shadow_stack.config import ShadowStackConfig, SpecDriftConfig, validate_git_ref
from shadow_stack.patch_guard import path_matches_any

COVERED_RE = re.compile(r"covered_files\s*:\s*(.+)")
SHA_RE = re.compile(r"last_checked_sha\s*:\s*([0-9a-fA-F]{7,40})(?![\w-])")
DIGEST_RE = re.compile(r"last_checked_digest\s*:\s*([0-9a-fA-F]{64})")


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


def parse_spec_header(text: str) -> SpecHeader | None:
    """Parse covered_files and last_checked_{sha,digest} from spec header lines."""
    covered: list[str] = []
    sha: str | None = None
    digest: str | None = None

    for line in text.splitlines()[:40]:
        if not covered:
            m_cov = COVERED_RE.search(line)
            if m_cov:
                raw_items = m_cov.group(1).strip().strip("[]")
                for part in raw_items.split(","):
                    cleaned = part.strip().strip("\"'")
                    if cleaned:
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
    verify = subprocess.run(
        ["git", "cat-file", "-e", f"{base_sha}^{{commit}}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0:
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
        header = parse_spec_header(text)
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

        if base and header.last_checked_sha:
            try:
                _ancestor(root, header.last_checked_sha, base)
            except (ValueError, OSError) as exc:
                findings.append(DriftFinding(spec_rel, "anchor-not-on-base", str(exc)))
        if not header.last_checked_sha and re.search(
            r"last_checked_sha\s*:", "\n".join(text.splitlines()[:40])
        ):
            findings.append(DriftFinding(spec_rel, "invalid-drift-sha", "Malformed SHA"))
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
            if cfg.strict:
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

        if header.last_checked_sha is not None:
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
    sha = (
        _git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    )
    if not re.fullmatch("[a-f0-9]{40}|[a-f0-9]{64}", sha):
        raise ValueError(f"Invalid commit: {ref}")
    return sha


def _ancestor(root: Path, anchor: str, base: str) -> str:
    try:
        sha = _commit(root, anchor)
        _git(root, "merge-base", "--is-ancestor", sha, base)
        return sha
    except ValueError as exc:
        raise ValueError(f"anchor-not-on-base: {anchor} not reachable from {base}") from exc


def _tree(root: Path, sha: str, patterns: tuple[str, ...]) -> dict[str, str]:
    blobs: dict[str, str] = {}
    for record in _git(root, "ls-tree", "-rz", sha).split(b"\0"):
        if record:
            meta, name = record.split(b"\t", 1)
            _, kind, oid = meta.split()
            path = name.decode()
            if kind == b"blob" and path_matches_any(path, patterns):
                blobs[path] = oid.decode()
    return blobs


def _tree_digest(root: Path, blobs: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for name, blob in sorted(blobs.items()):
        digest.update(name.encode() + b"\0" + _git(root, "cat-file", "blob", blob) + b"\0")
    return digest.hexdigest()


def pr_range(cfg: ShadowStackConfig, args: argparse.Namespace) -> int:
    """Inspect the committed head tree, never the caller's working tree."""
    root, policy = cfg.root, cfg.spec_drift
    try:
        left, sep, right = re.split(r"(\.{2,3})", args.pr_range)
        base, head = _commit(root, left), _commit(root, right)
        start = _git(root, "merge-base", base, head).decode().strip() if sep == "..." else base
        changed = set(
            _git(root, "diff", "--no-renames", "--name-only", "-z", start, head, "--")
            .decode()
            .split("\0")
        )
        for path, oid in _tree(root, head, policy.spec_globs).items():
            text = _git(root, "cat-file", "blob", oid).decode()
            header = parse_spec_header(text)
            if not header or not header.covered_patterns:
                if policy.strict:
                    raise ValueError(f"{path}: missing-drift-header")
                continue
            patterns = header.covered_patterns
            current = _tree(root, head, patterns)
            if not current:
                raise ValueError(f"{path}: empty-covered-files")
            if header.last_checked_sha:
                anchor = _ancestor(root, header.last_checked_sha, base)
                previous = _tree(root, anchor, patterns)
                if previous != current:
                    affected = sorted(changed.intersection(previous.keys() | current.keys()))
                    raise ValueError(f"{path}: spec-sha-drift since {anchor}: {affected}")
            elif re.search(r"last_checked_sha\s*:", "\n".join(text.splitlines()[:40])) or (
                policy.strict and not header.last_checked_digest
            ):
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


def remap(cfg: ShadowStackConfig, args: argparse.Namespace) -> int:
    root = cfg.root.resolve()
    try:
        path = (root / args.spec).resolve(strict=True)
        if ".." in Path(args.spec).parts or not path.is_relative_to(root) or not path.is_file():
            raise ValueError("Invalid spec path")
        header = parse_spec_header(path.read_text(encoding="utf-8"))
        if not header or not header.last_checked_sha or not header.covered_patterns:
            raise ValueError("Expected covered_files and last_checked_sha")
        base = _commit(root, args.base or cfg.spec_drift.base_ref)
        target = _tree(root, _commit(root, header.last_checked_sha), header.covered_patterns)
        if not target:
            raise ValueError("empty-covered-files")
        if header.last_checked_digest and _tree_digest(root, target) != header.last_checked_digest:
            raise ValueError("Anchor and digest disagree")
        for sha in _git(root, "rev-list", base).decode().splitlines():
            if _tree(root, sha, header.covered_patterns) == target:
                sys.stdout.write(f"{args.spec}: suggested last_checked_sha: {sha}\n")
                return 0
        raise ValueError("No matching commit on base")
    except (ValueError, OSError, RuntimeError) as exc:
        sys.stderr.write(f"remap: {exc}\n")
        return 1
