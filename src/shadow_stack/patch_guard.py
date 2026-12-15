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
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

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
    if is_symlink:
        target = section.added_text
    # Without mode metadata a content patch may be rewriting an existing
    # symlink. Its new target is only knowable when the hunks replace the whole
    # single-line link body; anything else is left undetermined (fail-closed).
    mode_unspecified = section.new_mode is None and not section.deleted
    replaces_content = section.has_hunks or section.is_binary
    whole_body = section.has_hunks and not section.has_context and section.added_lines == 1
    replacement = section.added_text if (mode_unspecified and whole_body) else None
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
                    added.append(body[1:].rstrip("\r"))
                    if "\0" in body:
                        cur.is_binary = True
                elif body.startswith("-") and old_left > 0:
                    old_left -= 1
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
            if line.startswith("new file mode "):
                cur.new_mode = line[len("new file mode ") :].strip()
            elif line.startswith("new mode "):
                cur.new_mode = line[len("new mode ") :].strip()
            elif line.startswith("deleted file mode "):
                cur.deleted = True
            elif line.startswith("index "):
                parts = line.split(" ")
                if len(parts) == 3 and cur.new_mode is None:
                    cur.new_mode = parts[2].strip()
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
            elif line.startswith(("old mode ", "similarity index ", "dissimilarity index ")):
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
    a base ref it is the merge-base of that ref and HEAD, so only the changes
    introduced on the current line of work are inspected.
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
    base_sha = base_out.decode("ascii", errors="replace").strip()
    if head is None:
        return base_sha
    rc_mb, mb_out, _ = _git(root, ["merge-base", base_sha, head])
    merge_base = mb_out.decode("ascii", errors="replace").strip()
    return merge_base if rc_mb == 0 and merge_base else base_sha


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
    return [p for p in path.replace("\\", "/").split("/") if p not in ("", ".")]


def _structural_rule(candidate: str) -> tuple[PatchGuardRule, str] | None:
    if not candidate or "\0" in candidate:
        return "invalid-path", "Path is empty or contains a NUL byte"
    if candidate.startswith(("/", "\\")) or _DRIVE_RE.match(candidate):
        return "absolute-path", "Absolute paths are not allowed in a patch"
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


def _expand_proposed_destinations(
    candidate: str,
    proposed_links: dict[str, tuple[str | None, ...]],
    *,
    _depth: int = 0,
) -> tuple[bool, list[str]]:
    """Expand `candidate` through any symlinks introduced in the same change set.

    Returns (escapes_or_cycle, expanded_relative_paths).
    """
    if _depth > 16:
        return True, []
    parts = _path_parts(candidate)
    if not parts or not proposed_links:
        return False, []
    prefix: list[str] = []
    for idx, part in enumerate(parts):
        prefix.append(part)
        key = "/".join(prefix)
        if key in proposed_links:
            rest = "/".join(parts[idx + 1 :])
            escaped = False
            expanded: list[str] = []
            parent = posixpath.dirname(key)
            for target in proposed_links[key]:
                if target is None or not target.strip() or "\0" in target or "\n" in target:
                    escaped = True
                    continue
                unified = target.replace("\\", "/")
                if unified.startswith("/") or _DRIVE_RE.match(unified):
                    escaped = True
                    continue
                joined = posixpath.normpath(
                    posixpath.join(parent, unified, rest)
                    if rest
                    else posixpath.join(parent, unified)
                )
                if joined == ".." or joined.startswith("../"):
                    escaped = True
                    continue
                if joined not in ("", "."):
                    expanded.append(joined)
                    sub_esc, sub_paths = _expand_proposed_destinations(
                        joined, proposed_links, _depth=_depth + 1
                    )
                    escaped = escaped or sub_esc
                    expanded.extend(sub_paths)
            return escaped, list(dict.fromkeys(expanded))
    return False, []


def _link_target_parts(real_root: Path, target: str | None) -> tuple[bool, list[str]] | None:
    """Split a symlink target into (is_root_relative, components). None when unusable."""
    if target is None or not target.strip() or "\0" in target or "\n" in target:
        return None
    unified = target.replace("\\", "/")
    if unified.startswith("/") or _DRIVE_RE.match(unified):
        try:
            rel = Path(unified).relative_to(real_root)
        except ValueError:
            return None
        return True, _path_parts(rel.as_posix())
    return False, _path_parts(unified)


def _resolve_fs_order(real_root: Path, parts: list[str]) -> list[str] | None:
    """Fully resolve root-relative components the way the filesystem does.

    Each symlink is expanded where it is met, before any later `..` is applied,
    so `link/..` names the parent of the link's destination rather than the
    directory holding the link. Returns None when resolution leaves the root,
    meets an unusable target, or exceeds the hop budget (loop protection).
    """
    pending = list(reversed(parts))
    stack: list[str] = []
    hops = 0
    while pending:
        part = pending.pop()
        if part == "..":
            if not stack:
                return None
            stack.pop()
            continue
        nxt = real_root.joinpath(*stack, part)
        if not nxt.is_symlink():
            stack.append(part)
            continue
        hops += 1
        if hops > _MAX_LINK_HOPS:
            return None
        split = _link_target_parts(real_root, _read_link(nxt))
        if split is None:
            return None
        if split[0]:
            stack = []
        pending.extend(reversed(split[1]))
    return stack


def _resolve_disk_destination(
    real_root: Path,
    candidate: str,
    proposed_links: dict[str, tuple[str | None, ...]] | None = None,
) -> tuple[bool, str | None]:
    """Resolve at most one on-disk symlink hop along `candidate`.

    Single-hop resolution lets the caller interleave proposed link replacements
    at every intermediate component instead of skipping them with realpath().
    Components after the hop are applied in filesystem order: a `..` is taken
    relative to the fully resolved location of what precedes it, never
    collapsed lexically against a component that may itself be a symlink.
    Returns (escapes_root, next_rel_posix_or_None).
    """
    parts = _path_parts(candidate)
    if not parts:
        return False, None
    current = real_root
    for idx, part in enumerate(parts):
        nxt = current / part
        if nxt.is_symlink():
            split = _link_target_parts(real_root, _read_link(nxt))
            if split is None:
                return True, None
            stack: list[str] = [] if split[0] else list(parts[:idx])
            for item in (*split[1], *parts[idx + 1 :]):
                if item != "..":
                    stack.append(item)
                    continue
                if proposed_links and any(
                    "/".join(stack[: end + 1]) in proposed_links for end in range(len(stack))
                ):
                    # A link changed by this same change set sits under the
                    # `..`; its final parent cannot be pinned down safely.
                    return True, None
                resolved = _resolve_fs_order(real_root, stack)
                if not resolved:
                    return True, None
                stack = resolved[:-1]
            joined = "/".join(stack)
            return False, (joined or None)
        if not os.path.lexists(nxt):
            return False, None
        current = nxt
    return False, None


def _symlink_target_escapes(
    link_path: str,
    target: str | None,
    *,
    real_root: Path | None = None,
    proposed_links: dict[str, tuple[str | None, ...]] | None = None,
    _depth: int = 0,
) -> str | None:
    """Return a reason when a symlink's target leaves the repository root."""
    if _depth > 16:
        return "Symlink chain exceeded maximum resolution depth (fail-closed)"
    if target is None or not target.strip() or "\0" in target or "\n" in target:
        return "Symlink target is unreadable or malformed (fail-closed)"
    unified = target.replace("\\", "/")
    if unified.startswith("/") or _DRIVE_RE.match(unified):
        return "Symlink target is an absolute path"
    parent = posixpath.dirname(link_path.replace("\\", "/"))
    joined = posixpath.normpath(posixpath.join(parent, unified))
    if joined == ".." or joined.startswith("../"):
        return "Symlink target resolves outside the repository root"
    if proposed_links:
        raw_parts = [p for p in posixpath.join(parent, unified).split("/") if p not in ("", ".")]
        prefix_parts: list[str] = []
        for idx, part in enumerate(raw_parts):
            if part == "..":
                if not prefix_parts:
                    return "Symlink target resolves outside the repository root"
                prefix_parts.pop()
                continue
            prefix_parts.append(part)
            prefix_key = "/".join(prefix_parts)
            if prefix_key in proposed_links:
                rest = "/".join(raw_parts[idx + 1 :])
                for hop in proposed_links[prefix_key]:
                    hop_target = posixpath.join(hop, rest) if (hop and rest) else hop
                    err = _symlink_target_escapes(
                        prefix_key,
                        hop_target,
                        real_root=real_root,
                        proposed_links=proposed_links,
                        _depth=_depth + 1,
                    )
                    if err is not None:
                        return err
    if real_root is not None:
        # Resolve components in filesystem order before collapsing '..' so an
        # intermediate symlink followed by '..' cannot leave the repository.
        raw_parts = [p for p in posixpath.join(parent, unified).split("/") if p not in ("", ".")]
        current = real_root
        for part in raw_parts:
            if part == "..":
                current = current.parent
            else:
                nxt = current / part
                current = Path(os.path.realpath(nxt)) if os.path.lexists(nxt) else nxt
            if current != real_root and not current.is_relative_to(real_root):
                return "Symlink target resolves through an existing symlink outside the repository root"
    return None


def check_entries(
    root: Path,
    cfg: PatchGuardConfig,
    entries: list[PatchEntry],
    *,
    allow_frozen: tuple[str, ...] = (),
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
        entry.path.replace("\\", "/"): _entry_symlink_targets(entry)
        for entry in entries
        if entry.is_symlink and not entry.deleted
    }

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
            resulting = entry.replacement_target if entry.replaces_content else _read_link(on_disk)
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
        reason = _symlink_target_escapes(
            link_key, resulting, real_root=real_root, proposed_links=proposed_links
        )
        if reason is not None:
            emit(link_key, "symlink-escape", reason)

    for entry in entries:
        for candidate in entry.candidates:
            # Fixed-point resolution alternating on-disk and proposed symlinks with cycle cap.
            destinations: list[str] = [candidate]
            seen_dests: set[str] = {candidate}
            queue: list[str] = [candidate]
            steps = 0
            while queue:
                if steps >= 32:
                    emit(
                        candidate,
                        "symlink-escape",
                        "Symlink chain exceeded maximum resolution depth (fail-closed)",
                    )
                    break
                steps += 1
                cur_path = queue.pop(0)
                cur_struct = _structural_rule(cur_path)
                if cur_struct is not None:
                    emit(candidate, cur_struct[0], cur_struct[1])
                    continue
                disk_esc, disk_rel = _resolve_disk_destination(real_root, cur_path, proposed_links)
                if disk_esc:
                    emit(
                        candidate,
                        "symlink-escape",
                        "Path resolves through a symlink to a location outside the repository root",
                    )
                elif disk_rel is not None and disk_rel not in seen_dests:
                    seen_dests.add(disk_rel)
                    destinations.append(disk_rel)
                    queue.append(disk_rel)
                prop_esc, prop_dests = _expand_proposed_destinations(cur_path, proposed_links)
                if prop_esc:
                    emit(
                        candidate,
                        "symlink-escape",
                        "Path resolves through a proposed symlink to a location outside the repository root",
                    )
                for p_dest in prop_dests:
                    if p_dest not in seen_dests:
                        seen_dests.add(p_dest)
                        destinations.append(p_dest)
                        queue.append(p_dest)
            for check_path in destinations:
                frozen_hit = _first_match(check_path, frozen)
                if frozen_hit is not None and _first_match(check_path, allowed_frozen) is None:
                    emit(
                        candidate,
                        "frozen-path",
                        f"Edit touches frozen path pattern '{frozen_hit}' "
                        "(allow explicitly with --allow-frozen or patch_guard.allow_frozen)",
                    )
                    break

        if entry.is_symlink and not entry.deleted:
            for target in _entry_symlink_targets(entry):
                reason = _symlink_target_escapes(
                    entry.path,
                    target,
                    real_root=real_root,
                    proposed_links=proposed_links,
                )
                if reason is not None:
                    emit(entry.path, "symlink-escape", reason)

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
            entries = collect_git_entries(
                resolved_root, effective_base, include_untracked=cfg.include_untracked
            )
        except PatchGuardError as exc:
            return PatchGuardReport(
                verdict="INFRA_FAIL", source=source, files_checked=0, error=str(exc)
            )

    findings = [
        *parse_findings,
        *check_entries(resolved_root, cfg, entries, allow_frozen=allow_frozen),
    ]
    return PatchGuardReport(
        verdict="FAILED" if findings else "PASSED",
        source=source,
        files_checked=len(entries),
        findings=tuple(findings),
    )
