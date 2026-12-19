#!/usr/bin/env python3
"""ITF trace replay adapter for specs/step_cache.qnt.

Replays every trace step against the real StepCache and the real
fingerprint on a real temporary workspace:

- `write` creates, rewrites, or deletes a workspace file.
- `put` offers a receipt with the recorded verdict / ok / tree_clean fields and
  must be accepted or refused exactly as the model says.
- `get` must hit or miss exactly as the model says, returning the receipt of
  the run the model expects.

After every step the SQLite head and ledger tables are read back and compared
row by row with the model, and the real SHA-256 input digest is required to be
a bijection of the model's abstract key (gate, content of each input file).

With REPLAY_MUTANT=1 every mutant in MUTANTS is applied to the source of
shadow_stack.cache in memory and the trace must expose each one.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, cast

import shadow_stack.cache as real_cache
from replay_support import (
    Mutant,
    ReplayMismatch,
    check,
    load_mutant_module,
    load_states,
    run_adapter_main,
)
from shadow_stack.cache import ReadSetDigest, StepCache
from shadow_stack.config import GateSpec

# Constants of specs/step_cache.qnt (pure vals are not part of ITF states).
ABSENT = "ABSENT"
NO_RUN = -1
INPUT_PATHS = ("src/a.py", "src/b.py")
UNWATCHED_PATHS = ("README.md",)
ALLOWED_PATHS = frozenset((*INPUT_PATHS, *UNWATCHED_PATHS))
GATE_NAMES = ("lint", "test")
TOOLCHAIN = "replay-toolchain-1"

REQUIRED_VARS = (
    "ctx",
    "lastWaived",
    "lastStatus",
    "files",
    "headRows",
    "ledger",
    "nextRun",
    "lastOp",
    "lastPath",
    "lastGate",
    "lastVerdict",
    "lastOk",
    "lastTreeClean",
    "lastAccepted",
    "lastHit",
    "lastHitRun",
)

# Both gates declare the same commands and input globs, so only the gate name
# separates their cache keys, exactly as in the model's (gate, a, b) key.
GATES: dict[str, GateSpec] = {
    name: GateSpec(name=name, commands=(("true",),), inputs=("src/**/*.py",), env_allow=("MODE",))
    for name in GATE_NAMES
}

_MODULE = "shadow_stack.cache"
_PUT_VERDICT_CHECK = (
    'if receipt.get("verdict") != "PASSED" or receipt.get("ok") is not True:\n            raise'
)
MUTANTS: tuple[Mutant, ...] = (
    Mutant(
        name="always-miss",
        description="get() discards matching receipts",
        module=_MODULE,
        replacements=(("return parsed_dict", "return None", 1),),
    ),
    Mutant(
        name="caches-non-passing-verdict",
        description="put() accepts FAILED / INFRA_FAIL receipts that claim ok",
        module=_MODULE,
        replacements=(
            (_PUT_VERDICT_CHECK, 'if receipt.get("ok") is not True:\n            raise', 1),
        ),
    ),
    Mutant(
        name="caches-not-ok-receipt",
        description="put() accepts a PASSED verdict whose ok flag is not true",
        module=_MODULE,
        replacements=(
            (_PUT_VERDICT_CHECK, 'if receipt.get("verdict") != "PASSED":\n            raise', 1),
        ),
    ),
    Mutant(
        name="caches-dirty-tree",
        description="put() accepts receipts from a run that left the tree dirty",
        module=_MODULE,
        replacements=(
            (
                'if receipt.get("tree_clean") is not True:\n            raise ValueError',
                "if False:\n            raise ValueError",
                1,
            ),
        ),
    ),
    Mutant(
        name="digest-ignores-file-content",
        description="input digest does not depend on file bytes",
        module=_MODULE,
        replacements=(
            (
                "h = hashlib.sha256(full.read_bytes()).hexdigest()",
                'h = hashlib.sha256(b"").hexdigest()',
                1,
            ),
        ),
    ),
    Mutant(
        name="digest-ignores-file-set",
        description="input digest does not depend on which files exist",
        module=_MODULE,
        replacements=(('        "files": file_digests,\n', '        "files": [],\n', 1),),
    ),
    Mutant(
        name="digest-ignores-gate-name",
        description="two gates with the same inputs share one cache key",
        module=_MODULE,
        replacements=(
            (
                '        "gate": gate.name,\n        "commands": [list(cmd) for cmd in gate.commands],\n'
                '        "env"',
                '        "commands": [list(cmd) for cmd in gate.commands],\n        "env"',
                1,
            ),
        ),
    ),
    Mutant(
        name="ledger-rewrites-history",
        description="each put overwrites ledger row 1 instead of appending",
        module=_MODULE,
        replacements=(
            (
                "INSERT INTO cache_ledger (run_id, gate_name, input_digest, receipt_json, "
                "recorded_at_utc)\n                VALUES (?, ?, ?, ?, ?)",
                "INSERT OR REPLACE INTO cache_ledger (seq, run_id, gate_name, input_digest, "
                "receipt_json, recorded_at_utc)\n                VALUES (1, ?, ?, ?, ?, ?)",
                1,
            ),
        ),
    ),
    Mutant(
        name="head-keeps-stale-run",
        description="a newer passing run for the same key does not replace the head row",
        module=_MODULE,
        replacements=(
            (
                "ON CONFLICT(gate_name, input_digest) DO UPDATE SET\n"
                "                    run_id = excluded.run_id,\n"
                "                    receipt_json = excluded.receipt_json,\n"
                "                    recorded_at_utc = excluded.recorded_at_utc",
                "ON CONFLICT(gate_name, input_digest) DO NOTHING",
                1,
            ),
        ),
    ),
)


CONTEXT_MUTANTS = (
    *tuple(
        Mutant(
            "drop-" + part,
            "omit " + part,
            _MODULE,
            (
                (
                    "return replace(read, digest=digest(components))",
                    f"components.pop({part!r})\n    return replace(read, digest=digest(components))",
                    1,
                ),
            ),
        )
        for part in ("tool_version", "env", "lockfile")
    ),
    Mutant(
        "cache-waived",
        "accept waived receipt",
        _MODULE,
        (
            (
                'if receipt.get("waivers") or receipt.get("status", "PASSED") != "PASSED":',
                "if False:",
                1,
            ),
        ),
    ),
)


def _write_file(root: Path, rel: str, content: str) -> None:
    check(rel in ALLOWED_PATHS, f"unexpected model path {rel!r}")
    target = root / rel
    if content == ABSENT:
        target.unlink(missing_ok=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"# content {content}\nVALUE = '{content}'\n", encoding="utf-8")


def _run_label(run: int) -> str:
    return f"run-{run}"


def _read_rows(db_path: Path, table: str, order_by: str) -> list[tuple[Any, ...]]:
    columns = "seq, run_id, gate_name, input_digest" if table == "cache_ledger" else order_by
    conn = sqlite3.connect(str(db_path))
    try:
        cursor = conn.execute(f"SELECT {columns} FROM {table} ORDER BY {order_by}")
        return [tuple(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def replay_trace(trace_path: Path, mutant_module: types.ModuleType | None = None) -> None:
    """Replay one ITF trace against StepCache (real or mutated)."""
    states = load_states(trace_path, REQUIRED_VARS)
    module = mutant_module if mutant_module is not None else real_cache
    cache_cls = cast(type[StepCache], module.StepCache)
    compute_digest = module.fingerprint

    first = states[0]
    check(first["lastOp"] == "init", "state 0 is not the initial state")
    check(first["ledger"] == [] and first["headRows"] == {}, "state 0 cache is not empty")

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        root = tmp / "workspace"
        root.mkdir()
        cache = cache_cls(tmp / "flows" / "step-cache.sqlite")
        key_digests: dict[Any, str] = {}

        def digest_for(gate: str, files: dict[str, str], idx: int) -> str:
            """Real digest for `gate` now, checked to be a bijection of the model key."""
            ctx = int(states[idx]["ctx"])
            read_set = cast(
                ReadSetDigest,
                compute_digest(
                    root,
                    GATES[gate],
                    {"MODE": str(ctx == 2)},
                    {"true": str(ctx == 1)},
                    {},
                    "policy",
                )[0],
            )
            present = tuple(p for p in INPUT_PATHS if files[p] != ABSENT)
            check(
                read_set.declared and read_set.files == present,
                f"state {idx}: read-set {read_set.files} differs from model inputs {present}",
            )
            key = (gate, *(files[p] for p in INPUT_PATHS), ctx)
            known = key_digests.get(key)
            check(
                known is None or known == read_set.digest,
                f"state {idx}: digest for {key} is not stable",
            )
            for other, other_digest in key_digests.items():
                check(
                    other == key or other_digest != read_set.digest,
                    f"state {idx}: keys {other} and {key} collide on one digest",
                )
            key_digests[key] = read_set.digest
            return read_set.digest

        previous = {p: "v1" if p == "src/a.py" else ABSENT for p in ALLOWED_PATHS}
        _write_file(root, "src/a.py", "v1")
        hits = misses = 0
        for idx, state in enumerate(states):
            files = cast(dict[str, str], state["files"])
            op = str(state["lastOp"])
            check(files.keys() == ALLOWED_PATHS, f"state {idx}: invalid workspace paths")
            changed = {p for p in ALLOWED_PATHS if files[p] != previous[p]}
            if op == "write":
                path = str(state["lastPath"])
                check(changed == {path}, f"state {idx}: changed paths do not match lastPath")
                _write_file(root, path, files[path])
            else:
                check(not changed, f"state {idx}: unexpected workspace change during {op}")
            previous = files
            (root / "uv.lock").write_text(str(state["ctx"] == 3))
            current = {gate: digest_for(gate, files, idx) for gate in GATE_NAMES}

            if op == "put":
                gate = str(state["lastGate"])
                run = int(state["nextRun"]) - 1
                receipt: dict[str, Any] = {
                    "gate": gate,
                    "verdict": str(state["lastVerdict"]),
                    "ok": bool(state["lastOk"]),
                    "tree_clean": bool(state["lastTreeClean"]),
                    "run": run,
                    "run_id": _run_label(run),
                    "outputs_digest": "a" * 64,
                    "exit": 0,
                    "commands": [
                        dict(cmd=["true"], stdout="", stderr="", returncode=0, timed_out=False)
                    ],
                    "waivers": [gate] if state["lastWaived"] else [],
                    "status": state["lastStatus"],
                }
                accepted = True
                try:
                    cache.put(
                        run_id=_run_label(run),
                        gate_name=gate,
                        input_digest=current[gate],
                        receipt=receipt,
                    )
                except ValueError:
                    accepted = False
                check(
                    accepted == bool(state["lastAccepted"]),
                    f"state {idx}: put({receipt['verdict']}, ok={receipt['ok']}, "
                    f"tree_clean={receipt['tree_clean']}) accepted={accepted}, "
                    f"model {state['lastAccepted']}",
                )
            elif op == "get":
                gate = str(state["lastGate"])
                found = cache.get(gate, current[gate])
                check(
                    (found is not None) == bool(state["lastHit"]),
                    f"state {idx}: get({gate}) hit={found is not None}, model {state['lastHit']}",
                )
                if found is not None:
                    hits += 1
                    check(
                        found.get("run") == state["lastHitRun"] and found.get("gate") == gate,
                        f"state {idx}: get({gate}) returned run {found.get('run')}, "
                        f"model {state['lastHitRun']}",
                    )
                    check(
                        found.get("verdict") == "PASSED"
                        and found.get("ok") is True
                        and found.get("tree_clean") is True,
                        f"state {idx}: get({gate}) served a non-passing receipt",
                    )
                else:
                    misses += 1
                    check(state["lastHitRun"] == NO_RUN, f"state {idx}: model run on a miss")
            else:
                check(op in ("init", "write", "context"), f"state {idx}: unknown lastOp {op!r}")

            # Full cache contents versus the model, read straight from SQLite.
            model_ledger = cast(list[dict[str, Any]], state["ledger"])
            expected_ledger: list[tuple[Any, ...]] = []
            for row in model_ledger:
                key = tuple(row["key"])
                check(key in key_digests, f"state {idx}: ledger key {key} was never digested")
                expected_ledger.append(
                    (int(row["seq"]), _run_label(int(row["runId"])), key[0], key_digests[key])
                )
            actual_ledger = _read_rows(cache.db_path, "cache_ledger", "seq")
            check(
                actual_ledger == expected_ledger,
                f"state {idx}: ledger rows {actual_ledger} differ from model {expected_ledger}",
            )
            check(
                cache.ledger_count() == len(model_ledger),
                f"state {idx}: ledger_count {cache.ledger_count()}, model {len(model_ledger)}",
            )

            model_head = cast(dict[tuple[str, str, str, int], int], state["headRows"])
            expected_head = sorted(
                (key[0], key_digests[key], _run_label(int(run))) for key, run in model_head.items()
            )
            actual_head = sorted(
                _read_rows(cache.db_path, "cache_head", "gate_name, input_digest, run_id")
            )
            check(
                actual_head == expected_head,
                f"state {idx}: head rows {actual_head} differ from model {expected_head}",
            )

        check(hits >= 1 and misses >= 1, "trace must witness both a cache hit and a miss")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    mode = os.getenv("REPLAY_MUTANT", "")
    if mode not in ("", "0", "1"):
        record: dict[str, Any] = dict(
            ss_verdict=1,
            phase="setup",
            mutant=mode,
            trace=args[1],
            step=0,
            timed_out=False,
            killed_by=None,
        )
        try:
            replay_trace(Path(args[1]))
            mutant = next(m for m in MUTANTS + CONTEXT_MUTANTS if m.name == mode)
            module = load_mutant_module(mutant)
            try:
                replay_trace(Path(args[1]), module)
            except ReplayMismatch as exc:
                match = re.match(r"state (\d+): (.*)", str(exc))
                if not match:
                    raise
                invariant = {
                    "keys": "keyFaithfulInv",
                    "put": "neverCachesBadInv",
                    "get": "invalidationInv",
                    "ledger": "appendOnlyInv",
                    "head": "headMatchesLedgerInv",
                }[re.split(r"[ (]", match[2])[0]]
                record.update(step=int(match[1]), killed_by=invariant)
            record.update(phase="verdict")
        except Exception as exc:
            print(exc, file=sys.stderr)
        print(json.dumps(record))
        return 2 if record["phase"] == "setup" else int(record["killed_by"] is not None)
    # Preserve the v1 aggregate suite for callers using REPLAY_MUTANT=1.
    return run_adapter_main(
        sys.argv if argv is None else argv,
        script="replay_step_cache_adapter.py",
        replay=replay_trace,
        mutants=MUTANTS,
    )


if __name__ == "__main__":
    raise SystemExit(main())
