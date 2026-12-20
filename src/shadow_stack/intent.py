"""HEAD-bound receipts. Identity must be independently present on every verification."""

import json
import os
import re
import stat
from collections.abc import Generator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import PatchGuardConfig, sha256_hex
from shadow_stack.patch_guard import _git_ok, classify_changes, resolve_base_tree  # pyright: ignore[reportPrivateUsage]


def artifact_path(root: Path, cfg: PatchGuardConfig, head: str) -> Path:
    if not re.fullmatch("[0-9a-f]{40}(?:[0-9a-f]{24})?", head):
        raise ValueError("Invalid head SHA")
    path = root.resolve()
    for part in [*cfg.intent_dir.split("/"), head + ".json"]:
        if part.casefold() in ("", ".", "..", ".git") or ":" in part or chr(92) in part:
            raise ValueError("Invalid intent path")
        path /= part
        if path.is_symlink():
            raise ValueError("Symlink in intent path")
    return path


@contextmanager
def _parent(root: Path, path: Path, *, create: bool = False) -> Generator[int, None, None]:
    """Pin directories to prevent redirection through concurrent symlink swaps."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    current = os.open(root.resolve(), flags)
    try:
        for name in path.parent.relative_to(root.resolve()).parts:
            if create:
                with suppress(FileExistsError):
                    os.mkdir(name, mode=0o700, dir_fd=current)
            child = os.open(name, flags, dir_fd=current)
            os.close(current)
            current = child
        yield current
    finally:
        os.close(current)


def _identity(root: Path, cfg: PatchGuardConfig, head: str, source: str) -> str:
    if source == "env":
        principal = os.environ.get(cfg.approver_env_var, "")
    elif source == "git-signer":
        # Include conditional includes and linked-worktree config, not just .git/config.
        fields = _git_ok(
            root, ["config", "--includes", "--show-scope", "--show-origin", "-z", "--list"]
        ).split(b"\0")
        checkouts = (Path(os.path.abspath(root)), root.resolve())

        def outside(path: Path) -> bool:
            return not any(path.is_relative_to(base) for base in checkouts)

        def trusted_file(raw: bytes, *, expand: bool = False) -> bool:
            path = Path(os.fsdecode(raw))
            try:
                if expand and path.parts[:1] == ("~",):
                    path = path.expanduser()
                if not path.is_absolute() or not outside(Path(os.path.abspath(path))):
                    return False
                # Inspect every component before following it, including links
                # that enter the checkout and immediately redirect back out.
                current = Path("/")
                pending = list(reversed(path.parts[1:]))
                hops = 0
                while pending:
                    part = pending.pop()
                    current = current.parent if part == ".." else current / part
                    if not outside(current):
                        return False
                    if current.is_symlink():
                        hops += 1
                        if hops > 40:
                            return False
                        target = current.readlink()
                        current = current.parent
                        pending.extend(reversed(target.parts))
                return outside(path.resolve())
            except (OSError, RuntimeError, ValueError):
                return False

        for scope, origin, entry in zip(fields[:-1:3], fields[1::3], fields[2::3], strict=True):
            key, _, value = entry.partition(b"\n")
            key = key.lower()
            if not key.startswith(b"gpg."):
                continue
            if (
                scope not in (b"global", b"system")
                or not origin.startswith(b"file:")
                or not trusted_file(origin[5:])
            ):
                raise ValueError("Repository-local or untrusted signing configuration")
            if key in (
                b"gpg.ssh.allowedsignersfile",
                b"gpg.ssh.revocationfile",
            ) and not trusted_file(value, expand=True):
                raise ValueError("Untrusted SSH signing file path")
            if (
                key
                in (b"gpg.program", b"gpg.ssh.program", b"gpg.openpgp.program", b"gpg.x509.program")
                and (b"/" in value or b"\\" in value or value.startswith(b"~"))
                and not trusted_file(value, expand=True)
            ):
                raise ValueError("Untrusted signing program path")
        signature = (
            _git_ok(root, ["log", "-1", "--no-show-signature", "--format=%G?%n%GS", head, "--"])
            .decode()
            .splitlines()
        )
        if len(signature) != 2 or signature[0] != "G":
            raise ValueError("Missing trusted commit signature")
        principal = signature[1]
    else:
        raise ValueError("Unknown approver source")
    if not principal or principal not in cfg.intent_approvers:
        raise ValueError("Unauthorized intent approver")
    return principal


def _digests(root: Path, cfg: PatchGuardConfig, base: str, head: str) -> dict[str, str]:
    root = root.resolve()
    if resolve_base_tree(root, "HEAD") != head:
        raise ValueError("Intent requires current HEAD")
    paths = classify_changes(root, cfg, base, head)
    files: dict[str, str] = {}
    for path, kind in paths.items():
        if kind != "substantive":
            continue
        literal = ":(literal)" + path
        if _git_ok(root, ["status", "--porcelain", "--untracked-files=all", "--", literal]):
            raise ValueError("Uncommitted frozen edit")
        entry = _git_ok(root, ["ls-tree", "-z", head, "--", literal])
        if not entry:
            files[path] = "deleted"
            continue
        meta, _, name = entry.partition(b"\t")
        mode, kind, oid = meta.split()
        if (
            mode not in (b"100644", b"100755")
            or kind != b"blob"
            or name != os.fsencode(path) + b"\0"
        ):
            raise ValueError("Expected a regular frozen blob")
        files[path] = sha256_hex(_git_ok(root, ["cat-file", "blob", oid.decode("ascii")]))
    if not files:
        raise ValueError("No substantive frozen edits")
    return files


def create(
    root: Path, cfg: PatchGuardConfig, base: str, head: str, reason: str, selected: list[str] | None
) -> Path:
    path = artifact_path(root, cfg, head)
    files = _digests(root, cfg, base, head)
    if not reason.strip() or (selected and set(selected) != set(files)):
        raise ValueError("Require reason and exact substantive file set")
    source = "env" if os.environ.get(cfg.approver_env_var) else "git-signer"
    data = {
        "schema_version": 1,
        "head_sha": head,
        "files": files,
        "approver": _identity(root, cfg, head, source),
        "approver_source": source,
        "reason": reason,
        "created_at": datetime.now(UTC).isoformat(),
    }
    with _parent(root, path, create=True) as parent:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(path.name, flags, 0o600, dir_fd=parent)
        with os.fdopen(fd, "w") as stream:
            json.dump(data, stream, sort_keys=True)
    return path


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate key")
    return result


def verify(root: Path, cfg: PatchGuardConfig, base: str, head: str) -> frozenset[str]:
    path = artifact_path(root, cfg, head)
    with _parent(root, path) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd) as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Not a regular receipt")
            raw = json.load(stream, object_pairs_hook=_unique)
    if not isinstance(raw, dict):
        raise ValueError("Expected intent object")
    data = cast(dict[str, Any], raw)
    if (
        set(data)
        != {
            "schema_version",
            "head_sha",
            "files",
            "approver",
            "approver_source",
            "reason",
            "created_at",
        }
        or type(data["schema_version"]) is not int
        or data["schema_version"] != 1
        or data["head_sha"] != head
        or not all(
            isinstance(data[k], str)
            for k in ("approver", "approver_source", "reason", "created_at")
        )
        or not data["reason"].strip()
    ):
        raise ValueError("Invalid intent schema")
    stamp = data["created_at"]
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)", stamp):
        raise ValueError("Expected UTC timestamp")
    datetime.fromisoformat(stamp)
    files = _digests(root, cfg, base, head)
    if data["files"] != files or data["approver"] != _identity(
        root, cfg, head, data["approver_source"]
    ):
        raise ValueError("Intent binding mismatch")
    return frozenset(files)
