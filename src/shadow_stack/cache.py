"""Content-addressed SQLite step cache and narrowed read-set digester.

Inspired by Smithers (@smthrs/step-cache) dual-table head + immutable ledger
design and Vibestack narrowed input read-sets:
- Only PASSED verdicts on a clean watched tree may be written to the cache.
- FAILED and INFRA_FAIL verdicts are strictly rejected by put().
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from shadow_stack.config import GateSpec, canonical_json, sha256_hex

CACHE_SCHEMA_VERSION = "shadow-stack-step-cache-v1"
DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        ".build",
        ".runs",
        ".flows",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
    }
)


@dataclass(frozen=True)
class ReadSetDigest:
    """Content-addressed digest of a gate's narrowed input read-set."""

    digest: str
    file_count: int
    declared: bool
    files: tuple[str, ...]


def expand_input_globs(
    root: Path,
    patterns: tuple[str, ...],
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS,
) -> tuple[str, ...]:
    """Expand workspace-relative globs into sorted POSIX file paths."""
    matched: set[str] = set()
    for pattern in patterns:
        if Path(pattern).is_absolute() or ".." in Path(pattern).parts:
            raise ValueError(f"Unsafe input glob: {pattern}")
        direct = root / pattern
        if not any(c in pattern for c in "*?[") and not direct.resolve().is_relative_to(
            root.resolve()
        ):
            raise ValueError(f"Unsafe input glob: {pattern}")
        if not any(c in pattern for c in "*?[") and not direct.is_symlink() and direct.is_file():
            rel = direct.relative_to(root).as_posix()
            if not any(part in skip_dirs for part in direct.relative_to(root).parts):
                matched.add(rel)
            continue
        for candidate in root.glob(pattern):
            if any(part in skip_dirs for part in candidate.relative_to(root).parts):
                continue
            if (
                candidate.is_symlink()
                or not candidate.resolve().is_relative_to(root.resolve())
                or not candidate.is_file()
            ):
                continue
            matched.add(candidate.relative_to(root).as_posix())
    return tuple(sorted(matched))


def compute_gate_input_digest(
    root: Path,
    gate: GateSpec,
    toolchain_fingerprint: str = "",
) -> ReadSetDigest:
    """Compute a deterministic SHA-256 cache key for a single gate target."""
    if not gate.inputs:
        undeclared_payload = {
            "schema": CACHE_SCHEMA_VERSION,
            "gate": gate.name,
            "declared": False,
            "commands": [list(cmd) for cmd in gate.commands],
        }
        return ReadSetDigest(
            digest=sha256_hex(canonical_json(undeclared_payload)),
            file_count=0,
            declared=False,
            files=(),
        )

    files = expand_input_globs(root, gate.inputs)
    file_digests: list[dict[str, str]] = []
    for rel in files:
        full = root / rel
        h = hashlib.sha256(full.read_bytes()).hexdigest()
        file_digests.append({"path": rel, "sha256": h})

    payload = {
        "schema": CACHE_SCHEMA_VERSION,
        "gate": gate.name,
        "commands": [list(cmd) for cmd in gate.commands],
        "env": dict(sorted(gate.env.items())),
        "toolchain": toolchain_fingerprint,
        "files": file_digests,
    }
    return ReadSetDigest(
        digest=sha256_hex(canonical_json(payload)),
        file_count=len(files),
        declared=True,
        files=files,
    )


def digest(value: Any) -> str:
    return sha256_hex(canonical_json(value))


def fingerprint(
    root: Path,
    spec: GateSpec,
    env: dict[str, str],
    versions: dict[str, str],
    deps: dict[str, str],
    policy: str,
) -> tuple[ReadSetDigest, dict[str, str]]:
    import platform
    from dataclasses import replace

    read = compute_gate_input_digest(root, replace(spec, env={}))
    locks = expand_input_globs(
        root,
        (
            "uv.lock",
            "package-lock.json",
            "pnpm-lock.yaml",
            "Cargo.lock",
            "poetry.lock",
            "verify/contracts.lock",
            "yarn.lock",
            "go.sum",
        ),
    )
    components = {
        "inputs": read.digest,
        "tool_version": digest(
            [versions, platform.system(), platform.machine(), platform.python_version()]
        ),
        "env": digest(
            {k: env.get(k) for k in (set(spec.env_allow or ()) | set(spec.env)) - {"TERM"}}
        ),
        "exclusive_resources": digest(spec.exclusive_resources),
        "lockfile": digest(
            {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in locks}
        ),
        "dep_output": digest(list(deps.items())),
        "policy": policy,
    }
    return replace(read, digest=digest(components)), components


class StepCache:
    """SQLite content-addressed step cache with head + immutable ledger rows."""

    def __init__(self, db_path: Path, *, readonly: bool = False) -> None:
        self._db_path = db_path
        self.readonly = readonly
        if readonly:
            return
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        if self.readonly:
            return sqlite3.connect(self.db_path.as_uri() + "?mode=ro", uri=True)
        conn = sqlite3.connect(str(self._db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache_head (
                    gate_name TEXT NOT NULL,
                    input_digest TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    recorded_at_utc TEXT NOT NULL,
                    PRIMARY KEY (gate_name, input_digest)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache_ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    gate_name TEXT NOT NULL,
                    input_digest TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    recorded_at_utc TEXT NOT NULL
                )
                """
            )

    def get(self, gate_name: str, input_digest: str) -> dict[str, Any] | None:
        """Return a cached passing gate receipt if present, else None."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT receipt_json FROM cache_head
                WHERE gate_name = ? AND input_digest = ?
                """,
                (gate_name, input_digest),
            ).fetchone()
        if row is None:
            return None
        try:
            parsed: Any = json.loads(str(row[0]))
        except json.JSONDecodeError:
            return None
        if not isinstance(parsed, dict):
            return None
        parsed_dict = cast(dict[str, Any], parsed)
        if parsed_dict.get("verdict") != "PASSED" or parsed_dict.get("ok") is not True:
            return None
        if parsed_dict.get("tree_clean") is not True:
            return None
        if parsed_dict.get("waivers") or parsed_dict.get("status", "PASSED") != "PASSED":
            return None
        return parsed_dict

    def put(
        self,
        *,
        run_id: str,
        gate_name: str,
        input_digest: str,
        receipt: dict[str, Any],
    ) -> None:
        """Persist a verified PASSED gate receipt to head and immutable ledger.

        Raises ValueError if the receipt is not PASSED or left a dirty tree.
        """
        if receipt.get("verdict") != "PASSED" or receipt.get("ok") is not True:
            raise ValueError(
                f"Refusing to cache non-passing verdict for gate '{gate_name}': "
                f"{receipt.get('verdict')}"
            )
        if receipt.get("waivers") or receipt.get("status", "PASSED") != "PASSED":
            raise ValueError("Cannot cache waiver")
        if receipt.get("tree_clean") is not True:
            raise ValueError(f"Refusing to cache dirty-tree execution for gate '{gate_name}'")

        payload = canonical_json(receipt)
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cache_head (gate_name, input_digest, run_id, receipt_json, recorded_at_utc)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(gate_name, input_digest) DO UPDATE SET
                    run_id = excluded.run_id,
                    receipt_json = excluded.receipt_json,
                    recorded_at_utc = excluded.recorded_at_utc
                """,
                (gate_name, input_digest, run_id, payload, now),
            )
            conn.execute(
                """
                INSERT INTO cache_ledger (run_id, gate_name, input_digest, receipt_json, recorded_at_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, gate_name, input_digest, payload, now),
            )

    def reasons(self, name: str, components: dict[str, str]) -> list[str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT receipt_json FROM cache_ledger WHERE gate_name=? ORDER BY seq DESC LIMIT 1",
                (name,),
            ).fetchone()
        if not row:
            return ["cache_missing"]
        previous = json.loads(row[0]).get("fingerprint", {})
        return [
            key + "_changed" for key, value in components.items() if previous.get(key) != value
        ] or ["cache_missing"]

    def ledger_count(self) -> int:
        """Return total immutable ledger entries recorded."""
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM cache_ledger").fetchone()
        return int(row[0]) if row else 0
