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

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from shadow_stack.cache import expand_input_globs
from shadow_stack.config import SpecDriftConfig

COVERED_RE = re.compile(r"covered_files\s*:\s*(.+)")
SHA_RE = re.compile(r"last_checked_sha\s*:\s*([0-9a-fA-F]{7,40})")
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
