"""Public hygiene and anti-slop scanner.

Blocks secrets, private key headers, local machine home paths, em dashes, and
configurable denylist patterns without printing raw secret values in findings.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from shadow_stack.config import ConfigError, HygieneConfig

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "API key prefix",
        re.compile(
            r"sk"
            + r"-(?:ant-|proj-|[A-Za-z0-9]{20,})"
            + r"|gh"
            + r"[pousr]_[A-Za-z0-9]{16,}"
            + r"|github"
            + r"_pat_[A-Za-z0-9_]{20,}"
            + r"|xox"
            + r"[abprs]-[A-Za-z0-9-]{10,}"
            + r"|AI"
            + r"za[0-9A-Za-z_-]{20,}"
            + r"|AK"
            + r"IA[0-9A-Z]{16}"
        ),
    ),
    (
        "PEM private key header",
        re.compile(r"-----BEGIN " + r"(?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    ),
)

HOME_PATH_PATTERN = re.compile(r"(?<![\w.:/])/" + r"(?:home|Users)/[A-Za-z0-9._-]+/")

EM_DASH = "\u2014"


@dataclass(frozen=True)
class HygieneFinding:
    """Single hygiene violation without echoing sensitive payload text."""

    path: str
    line: int
    rule: str
    message: str


def _iter_files(root: Path, cfg: HygieneConfig) -> Iterator[Path]:
    exclude_set = set(cfg.exclude)
    seen: set[Path] = set()
    for rel_entry in cfg.paths:
        target = (root / rel_entry).resolve()
        if not target.exists():
            continue
        if target.is_file():
            if not target.is_symlink() and target not in seen:
                seen.add(target)
                yield target
            continue
        for directory, subdirs, files in target.walk():
            subdirs[:] = sorted(d for d in subdirs if d not in exclude_set)
            for fname in sorted(files):
                fpath = directory / fname
                if fpath.is_symlink() or fpath in seen:
                    continue
                if fname in exclude_set:
                    continue
                seen.add(fpath)
                yield fpath


def _is_binary(data: bytes) -> bool:
    return b"\0" in data[:8192]


def run_hygiene_check(root: Path, cfg: HygieneConfig) -> list[HygieneFinding]:
    """Scan configured paths and return all hygiene violations."""
    resolved_root = root.resolve()
    compiled_denylist: list[tuple[str, re.Pattern[str]]] = []
    for raw_pattern in cfg.denylist:
        try:
            compiled_denylist.append((raw_pattern, re.compile(raw_pattern)))
        except re.error as exc:
            raise ConfigError(
                f"hygiene.denylist entry {raw_pattern!r} is not a valid regular expression: {exc}"
            ) from exc

    findings: list[HygieneFinding] = []
    for fpath in _iter_files(resolved_root, cfg):
        try:
            rel = fpath.relative_to(resolved_root).as_posix()
        except ValueError:
            rel = str(fpath)
        try:
            raw_bytes = fpath.read_bytes()
        except OSError:
            continue
        if _is_binary(raw_bytes):
            continue
        text = raw_bytes.decode("utf-8", errors="replace")

        for lineno, line in enumerate(text.splitlines(), start=1):
            if cfg.forbid_secrets:
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        findings.append(
                            HygieneFinding(
                                path=rel,
                                line=lineno,
                                rule="secret",
                                message=f"Matched forbidden secret pattern ({label})",
                            )
                        )
            if cfg.forbid_home_paths and HOME_PATH_PATTERN.search(line):
                findings.append(
                    HygieneFinding(
                        path=rel,
                        line=lineno,
                        rule="home-path",
                        message="Matched absolute local home directory path",
                    )
                )
            if cfg.forbid_em_dash and EM_DASH in line:
                findings.append(
                    HygieneFinding(
                        path=rel,
                        line=lineno,
                        rule="em-dash",
                        message="Contains forbidden em dash character",
                    )
                )
            for raw_pat, compiled in compiled_denylist:
                if compiled.search(line):
                    findings.append(
                        HygieneFinding(
                            path=rel,
                            line=lineno,
                            rule="denylist",
                            message=f"Matched denylist pattern: {raw_pat}",
                        )
                    )
    return findings
