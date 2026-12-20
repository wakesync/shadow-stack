"""Patch guard: fail-closed structural checks on diffs before they are trusted.

Coding agents under pressure reach for the cheapest way to turn a gate green:
rewriting the oracle, overwriting a recorded trace, smuggling an opaque binary,
or writing through a symlink that points outside the repository. Patch guard
inspects a change set (git working tree, git range, or a unified diff file) and
rejects:

1. Path traversal (`..` components) and absolute paths.
2. Writes into git internals (`.git/`).
3. Symlinks whose target escapes the repository root, and writes that pass
   through an on-disk symlink resolving outside the root.
4. Binary content, unless the path matches `allow_binary_globs`.
5. Edits to `frozen_paths` (verifier/oracle files), unless explicitly allowed.
6. Diff text that cannot be parsed unambiguously (fail-closed).

Unified diffs do not record their strip level, so every path is checked both
as written and with one leading component removed (`-p0` and `-p1`). A diff
meant for a deeper strip level must be re-rooted before it is inspected.

Glob semantics are root-anchored: `*` and `?` never cross `/`, `**` crosses
directories, and a trailing `/` freezes a whole directory. Frozen and allow
matching is case-insensitive so case-folding filesystems cannot be used to
sidestep a frozen path.
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
import subprocess
import tomllib
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast

from shadow_stack.config import GateVerdict, PatchGuardConfig

PatchGuardRule = Literal[
    "invalid-path",
    "absolute-path",
    "path-traversal",
    "git-internal",
    "symlink-escape",
    "binary-diff",
    "frozen-path",
    "malformed-diff",
]

EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
GIT_TIMEOUT_SECONDS = 60.0
BASE_ENV_VAR = "SHADOW_STACK_PATCH_GUARD_BASE"
SYMLINK_MODE = "120000"
# `git apply` reads a mode with strtoul in base 8, so `0120000`, `+120000`,
# ` 120000` and `120000 junk` all mean a symlink to git, and it classifies by
# file-type bits, so `120777` is a symlink too. Only the exact spellings git
# itself writes are accepted; every other token is rejected instead of being
# compared as a string.
_CANONICAL_MODES: frozenset[str] = frozenset({"100644", "100755", SYMLINK_MODE, "160000"})
_MODE_TOKEN_RE = re.compile(r"[0-7]{6}")
_MODE_LINE_PREFIXES: tuple[str, ...] = (
    "new file mode ",
    "deleted file mode ",
    "new mode ",
    "old mode ",
)
_INDEX_LINE_RE = re.compile(r"index [0-9a-fA-F]+\.\.[0-9a-fA-F]+(?: (.*))?")
_SNIFF_CHUNK = 65536
_MAX_LINK_HOPS = 40
_GIT_INTERNAL_NAMES: frozenset[str] = frozenset({".git", "git~1"})
_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_BINARY_FILES_RE = re.compile(r"^Binary files .* differ$")
_BINARY_BLOCK_RE = re.compile(r"^(?:literal|delta) \d+$")
_BASE85_LINE_RE = re.compile(r"^[A-Za-z][0-9A-Za-z!#$%&()*+;<=>?@^_`{|}~-]+$")
_C_ESCAPES: dict[str, int] = {
    "a": 7,
    "b": 8,
    "t": 9,
    "n": 10,
    "v": 11,
    "f": 12,
    "r": 13,
    '"': 34,
    "\\": 92,
}


class PatchGuardError(RuntimeError):
    """Raised when the change set cannot be collected (reported as INFRA_FAIL)."""


@dataclass(frozen=True)
class PatchGuardFinding:
    """Single typed patch-guard violation."""

    path: str
    rule: PatchGuardRule
    message: str


@dataclass(frozen=True)
class PatchEntry:
    """One changed file in a change set.

    `candidates` holds every path spelling the change may land on (old and new
    names, with and without a leading diff prefix). Every candidate is checked.
    """

    path: str
    candidates: tuple[str, ...]
    is_binary: bool = False
    is_symlink: bool = False
    symlink_target: str | None = None
    symlink_targets: tuple[str | None, ...] = ()
    deleted: bool = False
    # Diff-file mode only: the diff carried no file mode, so whether the
    # destination is a symlink has to be read from disk.
    mode_unspecified: bool = False
    replaces_content: bool = False
    removed_target: str | None = None
    move: tuple[str, str] | None = None
    replacement_target: str | None = None


@dataclass(frozen=True)
class PatchGuardReport:
    """Typed result of one patch-guard run."""

    verdict: GateVerdict
    source: str
    files_checked: int
    findings: tuple[PatchGuardFinding, ...] = ()
    error: str = ""
    classifications: dict[str, str] = field(default_factory=dict[str, str])
    intent_verified: bool = False
    intent_error: str | None = None

    @property
    def ok(self) -> bool:
        return self.verdict == "PASSED"


# --------------------------------------------------------------------------
# Glob matching
# --------------------------------------------------------------------------


def _normalize_for_match(path: str) -> str:
    """Collapse separators, `.` and `..`, Unicode form, and case for glob matching."""
    unified = unicodedata.normalize("NFC", path.replace("\\", "/"))
    collapsed = posixpath.normpath(unified) if unified else ""
    while collapsed.startswith("../"):
        collapsed = collapsed[3:]
    return collapsed.lstrip("/").casefold()


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a root-anchored path glob (`*`, `?`, `**`, trailing `/`) to a regex."""
    pat = unicodedata.normalize("NFC", pattern.strip().replace("\\", "/")).casefold()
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
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.compile("".join(out) + r"\Z", re.DOTALL)


def _compile_globs(patterns: tuple[str, ...]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    return tuple((p, glob_to_regex(p)) for p in patterns if p.strip())


def _first_match(path: str, compiled: tuple[tuple[str, re.Pattern[str]], ...]) -> str | None:
    normalized = _normalize_for_match(path)
    for raw, regex in compiled:
        if regex.match(normalized):
            return raw
    return None


def path_matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    """Return True when `path` matches at least one root-anchored glob."""
    return _first_match(path, _compile_globs(patterns)) is not None


# --------------------------------------------------------------------------
# Unified diff parsing
# --------------------------------------------------------------------------


def _unquote_c(token: str) -> str | None:
    """Decode a git C-quoted path token (including the surrounding quotes)."""
    if len(token) < 2 or not token.startswith('"') or not token.endswith('"'):
        return None
    body = token[1:-1]
    raw = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            raw.extend(ch.encode("utf-8", errors="surrogateescape"))
            i += 1
            continue
        i += 1
        if i >= len(body):
            return None
        esc = body[i]
        if esc in "01234567":
            digits = body[i : i + 3]
            if len(digits) != 3 or any(d not in "01234567" for d in digits):
                return None
            raw.append(int(digits, 8) & 0xFF)
            i += 3
        elif esc in _C_ESCAPES:
            raw.append(_C_ESCAPES[esc])
            i += 1
        else:
            return None
    return raw.decode("utf-8", errors="surrogateescape")


def _split_quoted_prefix(text: str) -> tuple[str, str] | None:
    """Split a leading C-quoted token from the remainder of `text`."""
    i = 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == '"':
            return text[: i + 1], text[i + 1 :]
        i += 1
    return None


def _parse_file_header_path(rest: str) -> tuple[bool, str | None]:
    """Parse the path of a `---`/`+++` header. Returns (ok, path-or-None-for-devnull)."""
    text = rest.rstrip("\r\n")
    if text.startswith('"'):
        split = _split_quoted_prefix(text)
        if split is None:
            return False, None
        unquoted = _unquote_c(split[0])
        if unquoted is None:
            return False, None
        text = unquoted
    else:
        text = text.split("\t", 1)[0]
    if text == "/dev/null":
        return True, None
    if not text:
        return False, None
    return True, text


def _parse_git_header(rest: str) -> tuple[str, str] | None:
    """Parse `a/X b/Y` from a `diff --git` line. None when ambiguous."""
    text = rest.rstrip("\r\n")
    if text.startswith('"'):
        split = _split_quoted_prefix(text)
        if split is None or not split[1].startswith(" "):
            return None
        first = _unquote_c(split[0])
        second_raw = split[1][1:]
        second = _unquote_c(second_raw) if second_raw.startswith('"') else second_raw
        if first is None or second is None or not second:
            return None
        return first, second
    if text.endswith('"'):
        idx = text.find(' "')
        if idx <= 0:
            return None
        second = _unquote_c(text[idx + 1 :])
        if second is None:
            return None
        return text[:idx], second
    # Unquoted: only the unrenamed form `<p>/X <q>/X` is unambiguous.
    if len(text) % 2 == 1:
        mid = len(text) // 2
        left, right = text[:mid], text[mid + 1 :]
        if text[mid] == " " and "/" in left and "/" in right:
            left_tail = left.split("/", 1)[1]
            right_tail = right.split("/", 1)[1]
            if left_tail == right_tail and left_tail:
                return left, right
    return None


def _is_canonical_mode(token: str) -> bool:
    """Return True only for an exact six-octal-digit mode that git itself emits."""
    return _MODE_TOKEN_RE.fullmatch(token) is not None and token in _CANONICAL_MODES


def _strip_first_component(path: str) -> str | None:
    if "/" not in path:
        return None
    tail = path.split("/", 1)[1]
    return tail or None


def _skip_git_binary_payload(lines: list[str], start: int) -> int:
    """Return the index just past the base85 blocks of a `GIT binary patch`."""
    i = start
    n = len(lines)
    while i < n and _BINARY_BLOCK_RE.match(lines[i].rstrip("\r")):
        i += 1
        while i < n and lines[i].rstrip("\r") and _BASE85_LINE_RE.match(lines[i].rstrip("\r")):
            i += 1
        if i < n and not lines[i].rstrip("\r"):
            i += 1
    return i


@dataclass
class _Section:
    git: bool
    line_no: int
    header_names: tuple[str, str] | None = None
    header_ok: bool = True
    old_name: str | None = None
    new_name: str | None = None
    has_file_header: bool = False
    move_source: str | None = None
    move_destination: str | None = None
    is_binary: bool = False
    new_mode: str | None = None
    deleted: bool = False
    added_text: str = ""
    added_lines: int = 0
    has_hunks: bool = False
    has_context: bool = False
    single_creation: bool = False
    new_file: bool = False
    single_replacement: bool = False
    removed_text: str | None = None
    new_no_newline: bool = False

    def raw_names(self) -> tuple[str, ...]:
        names: list[str] = []
        if self.has_file_header:
            names.extend(n for n in (self.old_name, self.new_name) if n is not None)
        names.extend(n for n in (self.move_source, self.move_destination) if n is not None)
        # The `diff --git` line is always authoritative for where git applies
        # the change, so its names are checked even when ---/+++ are present.
        if self.header_names is not None:
            names.extend(self.header_names)
        return tuple(dict.fromkeys(names))


def _section_to_entry(section: _Section) -> tuple[PatchEntry | None, PatchGuardFinding | None]:
    raw = section.raw_names()
    unreconciled_git = section.git and section.header_names is None and not section.move_source
    if (
        (section.move_source is None) != (section.move_destination is None)
        or not section.header_ok
        or not raw
        or unreconciled_git
    ):
        return None, PatchGuardFinding(
            path=f"<diff line {section.line_no}>",
            rule="malformed-diff",
            message="Could not determine the target path of a diff section (fail-closed)",
        )
    candidates: list[str] = []
    for name in raw:
        candidates.append(name)
        stripped = _strip_first_component(name)
        if stripped is not None:
            candidates.append(stripped)

    if section.has_file_header:
        display_raw = section.new_name or section.old_name or raw[-1]
        display = (
            (_strip_first_component(display_raw) or display_raw) if section.git else display_raw
        )
    elif section.header_names is not None:
        display = _strip_first_component(section.header_names[1]) or section.header_names[1]
    else:
        display = raw[-1]

    is_symlink = section.new_mode == SYMLINK_MODE and not section.deleted
    target: str | None = None
    if (
        is_symlink
        and section.new_file
        and section.old_name is None
        and section.single_creation
        and section.new_no_newline
        and not section.is_binary
    ):
        target = section.added_text
    # Without mode metadata a content patch may be rewriting an existing
    # symlink. Its new target is only knowable when the hunks replace the whole
    # single-line link body; anything else is left undetermined (fail-closed).
    mode_unspecified = section.new_mode is None and not section.deleted
    replaces_content = section.has_hunks or section.is_binary
    whole_body = section.has_hunks and not section.has_context and section.added_lines == 1
    replacement = (
        section.added_text
        if whole_body and section.single_replacement and section.new_no_newline
        else None
    )
    return (
        PatchEntry(
            path=display,
            candidates=tuple(dict.fromkeys(candidates)),
            is_binary=section.is_binary and not is_symlink,
            is_symlink=is_symlink,
            symlink_target=target,
            deleted=section.deleted,
            mode_unspecified=mode_unspecified,
            replaces_content=replaces_content,
            move=(section.move_source, section.move_destination)
            if section.move_source and section.move_destination
            else None,
            removed_target=section.removed_text,
            replacement_target=replacement,
        ),
        None,
    )


def parse_unified_diff(diff_text: str) -> tuple[list[PatchEntry], list[PatchGuardFinding]]:
    """Parse git-style or plain unified diff text into entries plus parse findings.

    Hunk bodies are consumed by their declared line counts, so removed or added
    lines that merely look like file headers are never mistaken for headers.
    Anything that cannot be parsed unambiguously becomes a `malformed-diff`
    finding instead of being skipped.
    """
    lines = diff_text.split("\n")
    sections: list[_Section] = []
    findings: list[PatchGuardFinding] = []
    cur: _Section | None = None
    unrecognized_run = False
    i = 0
    n = len(lines)

    def malformed(line_no: int, message: str) -> None:
        findings.append(
            PatchGuardFinding(path=f"<diff line {line_no}>", rule="malformed-diff", message=message)
        )

    while i < n:
        line = lines[i].rstrip("\r")

        if line.startswith("diff --git "):
            cur = _Section(git=True, line_no=i + 1)
            cur.header_names = _parse_git_header(line[len("diff --git ") :])
            sections.append(cur)
            i += 1
            continue

        if line.startswith("*** ") and i + 1 < n and lines[i + 1].startswith("--- "):
            malformed(i + 1, "Context-format diffs are not supported; use unified diffs")
            i += 2
            continue

        if line.startswith(
            ("diff --cc ", "diff --combined ", "Index: ", "=== modified file", "Only in ")
        ):
            malformed(i + 1, "Unsupported diff format or unaccounted change header (fail-closed)")
            i += 1
            continue

        if line.startswith("+++ "):
            malformed(i + 1, "Unexpected '+++' file header without a preceding '---' header")
            i += 1
            continue

        if line.startswith("--- ") and (i + 1 >= n or not lines[i + 1].startswith("+++ ")):
            malformed(i + 1, "Unmatched '---' file header without a following '+++' header")
            i += 1
            continue

        if line.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            if cur is None or not cur.git or cur.has_file_header:
                cur = _Section(git=False, line_no=i + 1)
                sections.append(cur)
            ok_old, old_name = _parse_file_header_path(line[4:])
            ok_new, new_name = _parse_file_header_path(lines[i + 1][4:])
            cur.has_file_header = True
            cur.old_name = old_name
            cur.new_name = new_name
            if not ok_old or not ok_new or (old_name is None and new_name is None):
                cur.header_ok = False
            if new_name is None and old_name is not None:
                cur.deleted = True
            i += 2
            continue

        if line.startswith("@@"):
            match = _HUNK_RE.match(line)
            if match is None or cur is None or not cur.has_file_header:
                malformed(i + 1, "Hunk header is malformed or has no preceding file header")
                i += 1
                continue
            old_left = int(match.group(1)) if match.group(1) is not None else 1
            new_left = int(match.group(2)) if match.group(2) is not None else 1
            i += 1
            cur.single_creation = not cur.has_hunks and bool(
                re.match(r"^@@ -0,0 \+1(?:,1)? @@", line)
            )
            cur.single_replacement = not cur.has_hunks and bool(
                re.match(r"^@@ -1(?:,1)? \+1(?:,1)? @@", line)
            )
            cur.has_hunks = True
            added: list[str] = []
            while old_left > 0 or new_left > 0:
                if i >= n:
                    malformed(i, "Hunk is truncated before its declared line counts")
                    break
                body = lines[i]
                if body.startswith("\\"):
                    i += 1
                    continue
                if body.startswith("+") and new_left > 0:
                    new_left -= 1
                    added.append(body[1:])
                    cur.new_no_newline = (
                        i + 1 < n and lines[i + 1] == r"\ No newline at end of file"
                    )
                    if "\0" in body:
                        cur.is_binary = True
                elif body.startswith("-") and old_left > 0:
                    old_left -= 1
                    cur.removed_text = body[1:] + (
                        "" if i + 1 < n and lines[i + 1] == r"\ No newline at end of file" else "\n"
                    )
                elif (body.startswith(" ") or body in ("", "\r")) and old_left > 0 and new_left > 0:
                    old_left -= 1
                    new_left -= 1
                    cur.has_context = True
                else:
                    malformed(i + 1, "Hunk body does not match its declared line counts")
                    break
                i += 1
            cur.added_lines += len(added)
            if cur.new_mode == SYMLINK_MODE or cur.new_mode is None:
                cur.added_text += "\n".join(added)
            continue

        if not line.strip():
            unrecognized_run = False
            i += 1
            continue

        if line.startswith("\\ ") and cur is not None and cur.has_file_header:
            # "\ No newline at end of file" trailing a fully counted hunk.
            i += 1
            continue

        if cur is not None and cur.git and not cur.has_file_header:
            recognized = True
            mode_prefix = next((p for p in _MODE_LINE_PREFIXES if line.startswith(p)), None)
            index_match = _INDEX_LINE_RE.fullmatch(line) if line.startswith("index ") else None
            mode_token: str | None = None
            if mode_prefix is not None:
                # The raw remainder is validated without trimming: git tolerates
                # padding, signs and trailing text that a string compare misses.
                mode_token = line[len(mode_prefix) :]
            elif index_match is not None:
                mode_token = index_match.group(1)
            if line.startswith("index ") and index_match is None:
                malformed(i + 1, "Index line is not '<old>..<new>[ <mode>]' (fail-closed)")
            elif mode_token is not None and not _is_canonical_mode(mode_token):
                # A mode this parser cannot read exactly could still be a
                # symlink to `git apply`, so the section is never trusted.
                malformed(
                    i + 1,
                    "File mode is not a canonical six-digit git mode "
                    "(100644, 100755, 120000, 160000); refusing to guess (fail-closed)",
                )
            elif mode_prefix == "new file mode ":
                cur.new_file = True
                cur.new_mode = mode_token
            elif mode_prefix == "new mode ":
                cur.new_mode = mode_token
            elif mode_prefix == "deleted file mode ":
                cur.deleted = True
            elif mode_prefix == "old mode ":
                pass
            elif index_match is not None:
                if mode_token is not None and cur.new_mode is None:
                    cur.new_mode = mode_token
            elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
                raw_name = line.split(" ", 2)[2]
                name = _unquote_c(raw_name) if raw_name.startswith('"') else raw_name
                if name is None or not name:
                    cur.header_ok = False
                elif line.startswith(("rename from ", "copy from ")):
                    cur.header_ok &= cur.move_source is None
                    cur.move_source = name
                else:
                    cur.header_ok &= cur.move_destination is None
                    cur.move_destination = name
            elif line.startswith(("similarity index ", "dissimilarity index ")):
                pass
            elif line == "GIT binary patch":
                cur.is_binary = True
                i = _skip_git_binary_payload(lines, i + 1) - 1
            elif _BINARY_FILES_RE.match(line):
                cur.is_binary = True
            else:
                recognized = False
            if recognized:
                unrecognized_run = False
                i += 1
                continue

        if (
            line.startswith("diff ")
            and i + 2 < n
            and lines[i + 1].startswith("--- ")
            and lines[i + 2].startswith("+++ ")
        ):
            # Command line echoed by plain `diff -u -r`; the ---/+++ pair that
            # follows opens its own section and is parsed on the next pass.
            cur = None
            unrecognized_run = False
            i += 1
            continue

        if _BINARY_FILES_RE.match(line):
            # Plain `diff -r` output reports binaries without any file header.
            malformed(i + 1, "Binary difference reported without a parseable file header")
        elif not unrecognized_run:
            # Anything left over is input the parser did not inspect. Passing it
            # through would approve a change set that was only partly checked.
            malformed(
                i + 1,
                "Unrecognized content outside a diff hunk; the input may hold an "
                "unsupported patch section (fail-closed)",
            )
        unrecognized_run = True
        i += 1

    entries: list[PatchEntry] = []
    for section in sections:
        entry, finding = _section_to_entry(section)
        if finding is not None:
            findings.append(finding)
        if entry is not None:
            entries.append(entry)

    if not entries and not findings and diff_text.strip():
        findings.append(
            PatchGuardFinding(
                path="<diff>",
                rule="malformed-diff",
                message="Non-empty diff text contained no recognizable file sections (fail-closed)",
            )
        )
    return entries, findings


# --------------------------------------------------------------------------
# Git change-set collection
# --------------------------------------------------------------------------


def _git(root: Path, args: list[str]) -> tuple[int, bytes, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=root,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise PatchGuardError(f"git {args[0]} timed out after {GIT_TIMEOUT_SECONDS}s") from exc
    except OSError as exc:
        raise PatchGuardError(f"git is not runnable: {exc}") from exc
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace").strip()


def _git_ok(root: Path, args: list[str]) -> bytes:
    rc, out, err = _git(root, args)
    if rc != 0:
        raise PatchGuardError(f"git {args[0]} failed (exit {rc}): {err[:200]}")
    return out


def _file_has_nul(path: Path) -> bool:
    """Return True when a regular file contains a NUL byte anywhere. Fail closed on read error."""
    try:
        st = path.lstat()
    except OSError as exc:
        raise PatchGuardError(f"Cannot stat '{path.name}' for binary inspection: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        return False
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(_SNIFF_CHUNK)
                if not chunk:
                    return False
                if b"\0" in chunk:
                    return True
    except OSError as exc:
        raise PatchGuardError(f"Cannot read '{path.name}' for binary inspection: {exc}") from exc


def _blob_has_nul(root: Path, sha: str, rel: str) -> bool:
    """Inspect a staged regular-file git blob for NUL bytes independently of .gitattributes."""
    if not re.fullmatch(r"[0-9a-f]{40,64}", sha) or set(sha) == {"0"}:
        raise PatchGuardError(f"Invalid staged blob sha for '{rel}': {sha!r}")
    out = _git_ok(root, ["cat-file", "blob", sha])
    return b"\0" in out


def _read_link(path: Path) -> str | None:
    try:
        return os.readlink(path)
    except OSError:
        return None


def _read_blob_text(root: Path, sha: str) -> str | None:
    """Read a staged symlink blob (its target). None when it cannot be read."""
    if not re.fullmatch(r"[0-9a-f]{40,64}", sha) or set(sha) == {"0"}:
        return None
    rc, out, _err = _git(root, ["cat-file", "blob", sha])
    if rc != 0:
        return None
    return os.fsdecode(out)


def _entry_symlink_targets(entry: PatchEntry) -> tuple[str | None, ...]:
    if not entry.is_symlink:
        return ()
    return entry.symlink_targets if entry.symlink_targets else (entry.symlink_target,)


def _merge_entries(first: PatchEntry, second: PatchEntry) -> PatchEntry:
    """Combine working-tree and index views of one path, preserving every symlink target."""
    combined_targets = tuple(
        dict.fromkeys((*_entry_symlink_targets(first), *_entry_symlink_targets(second)))
    )
    is_symlink = first.is_symlink or second.is_symlink
    return PatchEntry(
        path=first.path,
        candidates=first.candidates,
        is_binary=first.is_binary or second.is_binary,
        is_symlink=is_symlink,
        symlink_target=combined_targets[0] if combined_targets else None,
        symlink_targets=combined_targets,
        deleted=first.deleted and second.deleted,
    )


def resolve_base_tree(root: Path, base: str | None) -> str:
    """Resolve the tree-ish the working tree is compared against.

    With no base this is HEAD (or the empty tree before the first commit). With
    a base ref its tree is used directly, including for divergent histories.
    """
    rc, out, _err = _git(root, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or out.strip() != b"true":
        raise PatchGuardError("Not inside a git work tree (fail-closed); use --diff-file instead")

    rc_head, head_out, _ = _git(root, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
    head = head_out.decode("ascii", errors="replace").strip() if rc_head == 0 else None

    if base is None:
        return head if head is not None else EMPTY_TREE_SHA

    if not base.strip() or base.startswith("-"):
        raise PatchGuardError(f"Invalid base ref: {base!r}")
    rc_base, base_out, _ = _git(
        root, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{base}^{{commit}}"]
    )
    if rc_base != 0:
        raise PatchGuardError(f"Base ref does not resolve to a commit: {base!r}")
    return base_out.decode("ascii").strip()


def collect_git_entries(
    root: Path,
    base: str | None = None,
    *,
    include_untracked: bool = True,
) -> list[PatchEntry]:
    """Collect changed files between a base tree and the working tree.

    Raises PatchGuardError when git cannot produce a trustworthy change set.
    """
    tree = resolve_base_tree(root, base)
    common = ["--no-renames", "--no-ext-diff", "--no-textconv", "--relative", "-z"]

    # Both views are inspected: tree vs working tree, and tree vs index. A change
    # that is staged and then reverted on disk is invisible to the first view but
    # would still be committed.
    by_path: dict[str, PatchEntry] = {}
    for staged in (False, True):
        scope = ["--cached"] if staged else []
        raw_out = _git_ok(root, ["diff", *scope, "--raw", "--abbrev=40", *common, tree, "--"])
        numstat_out = _git_ok(root, ["diff", *scope, "--numstat", *common, tree, "--"])

        binary_paths: set[str] = set()
        for record in numstat_out.split(b"\0"):
            if not record:
                continue
            fields = record.split(b"\t", 2)
            if len(fields) != 3:
                raise PatchGuardError("Unparseable git numstat record")
            if fields[0] == b"-" and fields[1] == b"-":
                binary_paths.add(os.fsdecode(fields[2]))

        tokens = raw_out.split(b"\0")
        idx = 0
        while idx < len(tokens):
            meta = tokens[idx]
            if not meta:
                idx += 1
                continue
            fields = meta.split(b" ")
            if not meta.startswith(b":") or len(fields) != 5 or idx + 1 >= len(tokens):
                raise PatchGuardError("Unparseable git raw diff record")
            new_mode = fields[1].decode("ascii", errors="replace")
            new_sha = fields[3].decode("ascii", errors="replace")
            status = fields[4].decode("ascii", errors="replace")
            rel = os.fsdecode(tokens[idx + 1])
            idx += 2
            deleted = status.startswith("D")
            full = root / rel
            is_symlink = new_mode == SYMLINK_MODE and not deleted
            target: str | None = None
            if is_symlink:
                target = _read_blob_text(root, new_sha) if staged else _read_link(full)
            # git's own binary verdict can be overridden by .gitattributes, so both
            # working-tree files and staged regular-file blobs are sniffed independently.
            is_regular_mode = new_mode in ("100644", "100755")
            content_has_nul = False
            if not deleted and not is_symlink:
                if staged and is_regular_mode:
                    content_has_nul = _blob_has_nul(root, new_sha, rel)
                elif not staged:
                    content_has_nul = _file_has_nul(full)
            is_binary = not is_symlink and (rel in binary_paths or content_has_nul)
            entry = PatchEntry(
                path=rel,
                candidates=(rel,),
                is_binary=is_binary,
                is_symlink=is_symlink,
                symlink_target=target,
                deleted=deleted,
            )
            previous = by_path.get(rel)
            by_path[rel] = entry if previous is None else _merge_entries(previous, entry)

    if include_untracked:
        others = _git_ok(root, ["ls-files", "--others", "--exclude-standard", "-z"])
        for raw_path in others.split(b"\0"):
            if not raw_path:
                continue
            rel = os.fsdecode(raw_path).rstrip("/")
            if not rel:
                continue
            full = root / rel
            is_symlink = full.is_symlink()
            untracked_entry = PatchEntry(
                path=rel,
                candidates=(rel,),
                is_binary=not is_symlink and _file_has_nul(full),
                is_symlink=is_symlink,
                symlink_target=_read_link(full) if is_symlink else None,
            )
            previous = by_path.get(rel)
            by_path[rel] = (
                untracked_entry if previous is None else _merge_entries(previous, untracked_entry)
            )

    return sorted(by_path.values(), key=lambda e: e.path)


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


def _path_parts(path: str) -> list[str]:
    return [p for p in path.split("/") if p not in ("", ".")]


def _structural_rule(candidate: str) -> tuple[PatchGuardRule, str] | None:
    if not candidate or "\0" in candidate:
        return "invalid-path", "Path is empty or contains a NUL byte"
    if candidate.startswith(("/", "\\")) or _DRIVE_RE.match(candidate):
        return "absolute-path", "Absolute paths are not allowed in a patch"
    if "\\" in candidate:
        if ".." in re.split(r"[/\\]", candidate):
            return "path-traversal", "Path contains a traversal component"
        return "invalid-path", "Backslashes in patch paths are ambiguous"
    parts = _path_parts(candidate)
    if not parts:
        return "invalid-path", "Path has no usable components"
    if ".." in parts:
        return "path-traversal", "Path contains a '..' traversal component"
    for part in parts:
        folded = part.casefold().rstrip(" .")
        if folded in _GIT_INTERNAL_NAMES or folded.startswith(".git:"):
            return "git-internal", "Path writes into git internals"
    return None


def _link_target_parts(real_root: Path, target: str | None) -> tuple[bool, list[str]] | None:
    """Split a symlink target into (is_root_relative, components). None when unusable."""
    if target is None or not target.strip() or "\0" in target or "\n" in target:
        return None
    if "\\" in target:
        return None
    unified = target
    if unified.startswith("/") or _DRIVE_RE.match(unified):
        try:
            rel = Path(unified).relative_to(real_root)
        except ValueError:
            return None
        return True, _path_parts(rel.as_posix())
    return False, _path_parts(unified)


def _destinations(
    root: Path, candidate: str, links: dict[str, tuple[str | None, ...]]
) -> tuple[bool, set[str]]:
    """Expand each component before consuming the next, including parent steps."""
    results = {candidate}
    pending: list[tuple[list[str], list[str], int]] = [([], _path_parts(candidate), 0)]
    escaped = False
    branches = 0
    while pending:
        stack, parts, hops = pending.pop()
        for i, part in enumerate(parts):
            if part == "..":
                if not stack:
                    escaped = True
                    break
                stack.pop()
                continue
            key = "/".join([*stack, part])
            targets = links.get(key, ())
            path = root / key
            if path.is_symlink():
                targets = tuple(dict.fromkeys((*targets, _read_link(path))))
            if not targets:
                stack.append(part)
                continue
            if ".." not in parts[i + 1 :]:
                results.add("/".join([key, *parts[i + 1 :]]))
            for target in targets:
                split = _link_target_parts(root, target)
                if (
                    split is None
                    or (split[0] and target in links.get(key, ()))
                    or hops >= _MAX_LINK_HOPS
                ):
                    escaped = True
                    continue
                branches += 1
                if branches > 256:
                    return True, results
                pending.append(
                    ([] if split[0] else stack.copy(), split[1] + parts[i + 1 :], hops + 1)
                )
            break
        else:
            if stack:
                results.add("/".join(stack))
    return escaped, results


def check_entries(
    root: Path,
    cfg: PatchGuardConfig,
    entries: list[PatchEntry],
    *,
    allow_frozen: tuple[str, ...] = (),
    approved: frozenset[str] = frozenset(),
    direct_exemptions: frozenset[str] = frozenset(),
) -> list[PatchGuardFinding]:
    """Apply every patch-guard rule to a change set and return typed findings."""
    real_root = Path(os.path.realpath(root))
    frozen = _compile_globs(cfg.frozen_paths)
    allowed_frozen = _compile_globs((*cfg.allow_frozen, *allow_frozen))
    allowed_binary = _compile_globs(cfg.allow_binary_globs)

    findings: list[PatchGuardFinding] = []
    emitted: set[tuple[str, str]] = set()

    def emit(path: str, rule: PatchGuardRule, message: str) -> None:
        key = (path, rule)
        if key not in emitted:
            emitted.add(key)
            findings.append(PatchGuardFinding(path=path, rule=rule, message=message))

    proposed_links: dict[str, tuple[str | None, ...]] = {
        entry.path: _entry_symlink_targets(entry)
        for entry in entries
        if entry.is_symlink and not entry.deleted
    }

    for entry in entries:
        if (
            entry.is_symlink
            and entry.replacement_target is not None
            and entry.removed_target is not None
        ):
            source = entry.move[0] if entry.move else entry.path
            if (
                _structural_rule(source) is None
                and _read_link(real_root / source) == entry.removed_target
            ):
                proposed_links[entry.path] = (entry.replacement_target,)

    # A diff without mode metadata can still rewrite a path that is a symlink
    # on disk. The link that results from the patch is what must be validated,
    # not the target the link has today.
    implicit_links: list[tuple[str, str | None]] = []
    for entry in entries:
        if not entry.mode_unspecified or entry.is_symlink or entry.deleted:
            continue
        pairs = [entry.move] if entry.move else [(c, c) for c in entry.candidates]
        for candidate, destination in pairs:
            if _structural_rule(candidate) is not None or _structural_rule(destination) is not None:
                continue
            on_disk = real_root.joinpath(*_path_parts(candidate))
            if not on_disk.is_symlink():
                continue
            existing = _read_link(on_disk)
            resulting = existing
            if entry.replaces_content:
                resulting = entry.replacement_target if existing == entry.removed_target else None
            key = "/".join(_path_parts(destination))
            implicit_links.append((key, resulting))
            proposed_links[key] = tuple(dict.fromkeys((*proposed_links.get(key, ()), resulting)))

    for link_key, resulting in implicit_links:
        if resulting is None:
            emit(
                link_key,
                "symlink-escape",
                "Patch rewrites an existing symlink but carries no file mode and its "
                "resulting target cannot be determined (fail-closed)",
            )
            continue

    for entry in entries:
        for candidate in entry.candidates:
            structural = _structural_rule(candidate)
            if structural is not None:
                emit(candidate, *structural)
                destinations = {candidate}
            else:
                escaped, destinations = _destinations(real_root, candidate, proposed_links)
                if escaped:
                    emit(
                        candidate,
                        "symlink-escape",
                        "Link resolution escaped the root or could not be completed",
                    )
            for check_path in sorted(destinations):
                structural = _structural_rule(check_path)
                if structural is not None:
                    emit(candidate, *structural)
                frozen_hit = _first_match(check_path, frozen)
                if (
                    frozen_hit is not None
                    and check_path not in approved
                    and not (candidate == check_path and candidate in direct_exemptions)
                    and _first_match(check_path, allowed_frozen) is None
                ):
                    emit(
                        candidate,
                        "frozen-path",
                        f"Edit touches frozen path pattern '{frozen_hit}' "
                        "(allow explicitly with --allow-frozen or patch_guard.allow_frozen)",
                    )
                    break

        if (
            entry.is_binary
            and cfg.forbid_binary
            and _first_match(entry.path, allowed_binary) is None
        ):
            emit(
                entry.path,
                "binary-diff",
                "Binary content is not allowed (extend patch_guard.allow_binary_globs if intended)",
            )

    return findings


def _approved_paths(root: Path) -> frozenset[str]:
    value = os.environ.get("SHADOW_STACK_FROZEN_APPROVAL", "")
    if not value:
        return frozenset()
    head, _, raw_paths = value.partition(":")
    paths = raw_paths.split(",")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", head) or any(
        _structural_rule(p)
        or p != "/".join(_path_parts(p))
        or any(c in p for c in "*?[]\\")
        or not p.isprintable()
        for p in paths
    ):
        raise PatchGuardError("Expected an exact commit and canonical literal approval paths")
    if _git_ok(root, ["rev-parse", "--verify", "HEAD"]).decode().strip() != head.lower():
        return frozenset()
    # Uncommitted changes cannot be bound to this SHA.
    if _git_ok(root, ["status", "--porcelain=v1", "--untracked-files=all"]):
        return frozenset()
    return frozenset(paths)


def _env_base() -> str | None:
    for name in (BASE_ENV_VAR, "GITHUB_BASE_SHA"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def _running_in_ci() -> bool:
    return any(
        os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no")
        for name in ("CI", "GITHUB_ACTIONS")
    )


def run_patch_guard(
    root: Path,
    cfg: PatchGuardConfig,
    *,
    base: str | None = None,
    diff_text: str | None = None,
    diff_label: str = "diff-file",
    allow_frozen: tuple[str, ...] = (),
) -> PatchGuardReport:
    """Inspect a change set and return a fail-closed typed report.

    With `diff_text` the unified diff text is inspected; otherwise the git
    working tree is compared against `base` (default HEAD). Collection errors
    yield INFRA_FAIL, violations yield FAILED, and only a clean change set
    yields PASSED.
    """
    resolved_root = root.resolve()
    approved: frozenset[str] = frozenset()
    classifications: dict[str, str] = {}
    intent_error = None
    verified_paths: frozenset[str] = frozenset()
    parse_findings: list[PatchGuardFinding] = []
    if diff_text is not None:
        source = diff_label
        entries, parse_findings = parse_unified_diff(diff_text)
    else:
        effective_base = base
        if effective_base is None:
            effective_base = _env_base()
        source = f"git:{effective_base}" if effective_base is not None else "git:working-tree"
        if effective_base is None and _running_in_ci():
            # A clean CI checkout has no working-tree changes, so comparing HEAD
            # with itself would pass without inspecting any committed change.
            return PatchGuardReport(
                verdict="INFRA_FAIL",
                source=source,
                files_checked=0,
                error=(
                    "No base commit supplied in CI (fail-closed); pass --base or set "
                    f"{BASE_ENV_VAR} to the trusted base commit"
                ),
            )
        try:
            tree = resolve_base_tree(resolved_root, effective_base)
            approved = _approved_paths(resolved_root)
            entries = collect_git_entries(
                resolved_root,
                tree if tree != EMPTY_TREE_SHA else None,
                include_untracked=cfg.include_untracked,
            )
            if any(path_matches_any(e.path, cfg.frozen_paths) for e in entries):
                classifications = classify_changes(resolved_root, cfg, tree)
                for e in entries:
                    if path_matches_any(e.path, cfg.frozen_paths):
                        classifications.setdefault(e.path, "substantive")
                if cfg.intent_approvers and "substantive" in classifications.values():
                    from shadow_stack.intent import verify

                    try:
                        verified_paths = verify(
                            resolved_root, cfg, tree, resolve_base_tree(resolved_root, "HEAD")
                        )
                    except (OSError, ValueError, RecursionError, PatchGuardError) as exc:
                        intent_error = str(exc)
        except PatchGuardError as exc:
            return PatchGuardReport(
                verdict="INFRA_FAIL", source=source, files_checked=0, error=str(exc)
            )

    findings = [
        *parse_findings,
        *check_entries(
            resolved_root,
            cfg,
            entries,
            allow_frozen=allow_frozen,
            approved=approved,
            direct_exemptions=verified_paths
            | frozenset(path for path, kind in classifications.items() if kind != "substantive"),
        ),
    ]
    for i, finding in enumerate(findings):
        if finding.rule == "frozen-path":
            if intent_error:
                findings[i] = PatchGuardFinding(
                    finding.path,
                    finding.rule,
                    f"{finding.message}; intent rejected: {intent_error}",
                )
            classifications.setdefault(finding.path, "substantive")
    return PatchGuardReport(
        classifications=classifications,
        intent_verified=bool(verified_paths),
        intent_error=intent_error,
        verdict="FAILED" if findings else "PASSED",
        source=source,
        files_checked=len(entries),
        findings=tuple(findings),
    )


EditKind = Literal["mechanical_header", "registry_append", "substantive"]


def _masked_spec(text: str, marker: str) -> tuple[str, str]:
    """Mask only an existing SHA token, preserving every other byte."""
    from shadow_stack.spec_drift import parse_spec_header

    lines = text.split("\n")
    metadata: list[str] = []
    for i, raw in enumerate(lines[:40]):
        line = raw.removesuffix("\r") if i < len(lines) - 1 else raw
        if re.search(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]", line):
            raise ValueError("Invalid header character")
        if line.strip() and not line.lstrip(" \t").startswith(marker):
            break
        match = re.fullmatch(
            r"[ \t]*"
            + marker
            + r"[ \t]*(covered_files|last_checked_sha|last_checked_digest)[ \t]*:[ \t]*(.*?)[ \t]*",
            line,
        )
        if not match:
            continue
        metadata.append(line)
        key, value = match.groups()
        if key == "last_checked_sha":
            if not re.fullmatch(r"[a-fA-F0-9]{40}(?:[a-fA-F0-9]{24})?", value):
                raise ValueError("Invalid SHA")
            lines[i] = raw[: match.start(2)] + raw[match.end(2) :]
        elif key == "last_checked_digest" and not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            raise ValueError("Invalid digest")
    header = parse_spec_header("\n".join(metadata), reject_duplicates=True)
    if (
        not header
        or not header.covered_patterns
        or not header.last_checked_sha
        or header != parse_spec_header(text, reject_duplicates=True)
    ):
        raise ValueError("Incomplete spec header")
    return "\n".join(lines), header.last_checked_sha


def _registry_append(before: bytes, after: bytes) -> bool:
    if (
        (before and not before.endswith(b"\n"))
        or not after.endswith(b"\n")
        or not after.startswith(before)
    ):
        return False
    suffix = after[len(before) :].decode()
    old = tomllib.loads(before.decode())
    new = tomllib.loads(after.decode())
    extra = tomllib.loads(suffix)
    prior = old.pop("targets", [])
    targets = new.pop("targets", None)
    added = extra.get("targets")
    if (
        old != new
        or set(extra) != {"targets"}
        or not isinstance(prior, list)
        or not isinstance(targets, list)
        or not isinstance(added, list)
        or not added
        or targets != prior + added
        or not re.match(
            r"(?:[ \t]*(?:#[^\r\n]*)?\r?\n)*[ \t]*\[\[[ \t]*targets[ \t]*\]\]"
            r"[ \t]*(?:#[^\r\n]*)?\r?\n",
            suffix,
        )
    ):
        return False
    names: set[str] = set()
    for target in cast(list[object], targets):
        if not isinstance(target, dict):
            return False
        name = cast(dict[str, object], target).get("name")
        if not isinstance(name, str) or not name.strip() or name in names:
            return False
        names.add(name)
    return True


def _classify(
    root: Path, cfg: PatchGuardConfig, base: str, path: str, fields: list[bytes]
) -> EditKind:
    from shadow_stack.spec_drift import _ancestor  # pyright: ignore[reportPrivateUsage]

    old_mode, mode, old_oid, oid, status = fields
    if (
        status != b"M"
        or old_mode != mode
        or mode not in (b"100644", b"100755")
        or path_matches_any(path, ("verify/contracts.lock", *cfg.contract_lock_paths))
    ):
        return "substantive"
    registry = path_matches_any(path, cfg.append_only_registries)
    if not registry and not path_matches_any(path, cfg.spec_globs):
        return "substantive"
    try:
        before = _git_ok(root, ["cat-file", "blob", old_oid.decode()])
        if oid.strip(b"0"):
            after = _git_ok(root, ["cat-file", "blob", oid.decode()])
        else:
            disk = root / path
            if disk.resolve() != disk or not disk.is_file():
                return "substantive"
            after = disk.read_bytes()
        if registry:
            if _registry_append(before, after):
                return "registry_append"
        elif path.endswith((".qnt", ".dfy", ".lean", ".rs")):
            marker = "--" if path.endswith(".lean") else "//"
            body, sha = _masked_spec(after.decode(), marker)
            if _masked_spec(before.decode(), marker)[0] == body:
                _ancestor(root, sha, base)
                return "mechanical_header"
    except (OSError, ValueError, RecursionError):
        return "substantive"
    return "substantive"


def classify_changes(
    root: Path, cfg: PatchGuardConfig, base: str, head: str | None = None
) -> dict[str, str]:
    """Compare exact blob pairs. For a local guard both index and disk must qualify."""
    result: dict[str, str] = {}
    common = ["diff", "--raw", "--no-abbrev", "--no-renames", "--no-ext-diff", "--relative", "-z"]
    ranges = [[base, head]] if head else [[base], ["--cached", base]]
    for revisions in ranges:
        raw = _git_ok(root, [*common, *revisions, "--"])
        tokens = raw.split(b"\0")
        for meta, name in zip(tokens[0:-1:2], tokens[1::2], strict=True):
            path = os.fsdecode(name)
            if path_matches_any(path, cfg.frozen_paths):
                kind = _classify(root, cfg, base, path, meta[1:].split())
                result[path] = kind if result.get(path, kind) == kind else "substantive"
    return result
