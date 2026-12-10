"""Fail-closed DAG gate runner with tamper-evident receipts and step cache.

Guarantees:
1. Explicit expected_targets manifest on every run and receipt.
2. Typed verdicts: PASSED | FAILED | INFRA_FAIL.
3. Missing target, empty command list, duplicate target, watched-tree mutation,
   forbidden cache artifacts, missing executable, or wall-clock timeout -> INFRA_FAIL.
4. Content-addressed SQLite step cache serves only verified PASSED results;
   FAILED and INFRA_FAIL verdicts are never cached.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from shadow_stack.cache import StepCache, compute_gate_input_digest
from shadow_stack.config import (
    VALID_VERDICTS,
    GateSpec,
    GateVerdict,
    ShadowStackConfig,
    canonical_json,
    resolve_execution_order,
)
from shadow_stack.vacuity import check_test_output_vacuity

MAX_STREAM_CHARS = 65_536


@dataclass(frozen=True)
class RunSummary:
    """Overall result of a gate runner invocation."""

    run_id: str
    verdict: GateVerdict
    ok: bool
    expected_targets: tuple[str, ...]
    gates: tuple[dict[str, Any], ...]
    receipt_path: Path


def _truncate(text: str, limit: int = MAX_STREAM_CHARS) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n...[truncated]"


def is_bytecode_forbidden(forbidden_artifacts: tuple[str, ...]) -> bool:
    """Return True when Python bytecode artifacts are configured as forbidden."""
    return any(a in ("__pycache__", ".pyc", "*.pyc") for a in forbidden_artifacts)


def is_forbidden_artifact(
    name: str,
    suffix: str,
    forbidden_set: set[str],
    *,
    forbid_pyc: bool,
) -> bool:
    """Shared predicate for reporting and cleaning forbidden cache artifacts."""
    return name in forbidden_set or (forbid_pyc and suffix == ".pyc")


def resolve_safe_watched_path(root: Path, entry: str) -> Path | None:
    """Validate a watched path stays inside root with no symlink traversal."""
    resolved_root = root.resolve()
    entry_path = Path(entry)
    if entry_path.is_absolute():
        return None
    current = resolved_root
    for part in entry_path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        current = current / part
        if current.is_symlink() or not current.exists():
            return None
    try:
        current.resolve().relative_to(resolved_root)
    except ValueError:
        return None
    return current


def compute_watched_tree_digest(
    root: Path,
    watched_paths: tuple[str, ...],
    forbidden_artifacts: tuple[str, ...],
) -> tuple[str, list[str]]:
    """Hash watched source trees and detect forbidden artifacts left inside them."""
    resolved_root = root.resolve()
    forbidden_set = set(forbidden_artifacts)
    forbid_pyc = is_bytecode_forbidden(forbidden_artifacts)
    violations: set[str] = set()
    entries: list[Path] = []

    for entry in watched_paths:
        target = resolve_safe_watched_path(resolved_root, entry)
        if target is None:
            continue
        target_rel = target.relative_to(resolved_root)
        if any(part in forbidden_set for part in target_rel.parts):
            violations.add(target_rel.as_posix())
            continue
        if target.is_file():
            if is_forbidden_artifact(
                target.name, target.suffix, forbidden_set, forbid_pyc=forbid_pyc
            ):
                violations.add(target_rel.as_posix())
            else:
                entries.append(target)
            continue
        for dirpath_str, dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
            dirpath = Path(dirpath_str)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = dirpath / dname
                if dpath.is_symlink():
                    continue
                rel = dpath.relative_to(resolved_root)
                if dname in forbidden_set:
                    violations.add(rel.as_posix())
                else:
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = dirpath / fname
                if fpath.is_symlink():
                    continue
                rel = fpath.relative_to(resolved_root)
                if is_forbidden_artifact(fname, fpath.suffix, forbidden_set, forbid_pyc=forbid_pyc):
                    violations.add(rel.as_posix())
                    continue
                if fpath.is_file():
                    entries.append(fpath)

    hasher = hashlib.sha256()
    for fpath in sorted(set(entries), key=lambda p: p.relative_to(resolved_root).as_posix()):
        rel_str = fpath.relative_to(resolved_root).as_posix()
        hasher.update(rel_str.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(fpath.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest(), sorted(violations)


def _toolchain_fingerprint() -> str:
    return f"py:{platform.python_version()}|os:{platform.system()}"


def _build_gate_env(cfg: ShadowStackConfig, spec: GateSpec) -> dict[str, str]:
    """Build subprocess environment for a gate, enforcing bytecode suppression when configured."""
    env = os.environ.copy()
    env["RUFF_CACHE_DIR"] = str(cfg.root / ".build" / "ruff")
    env["UV_CACHE_DIR"] = str(cfg.root / ".build" / "uv")
    env.update(spec.env)
    # Enforce bytecode suppression after spec.env so gate overrides cannot silently defeat it.
    if is_bytecode_forbidden(cfg.forbidden_artifacts):
        env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _execute_single_gate(
    cfg: ShadowStackConfig,
    spec: GateSpec,
    *,
    run_id: str,
    cache: StepCache | None,
    use_cache: bool,
) -> dict[str, Any]:
    now_iso = datetime.now(UTC).isoformat()
    before_sha, before_violations = compute_watched_tree_digest(
        cfg.root, cfg.watched_paths, cfg.forbidden_artifacts
    )
    if before_violations:
        return {
            "gate": spec.name,
            "verdict": "INFRA_FAIL",
            "ok": False,
            "cache_hit": False,
            "input_digest": "",
            "read_set_file_count": 0,
            "error": (
                f"Forbidden cache artifacts present before run: {before_violations[:5]} "
                "(run 'shadow-stack doctor --fix' to clean)"
            ),
            "duration_seconds": 0.0,
            "before_sha256": before_sha,
            "after_sha256": before_sha,
            "tree_clean": False,
            "artifact_violations": before_violations,
            "commands": [],
            "timestamp_utc": now_iso,
        }

    if not spec.commands:
        return {
            "gate": spec.name,
            "verdict": "INFRA_FAIL",
            "ok": False,
            "cache_hit": False,
            "input_digest": "",
            "read_set_file_count": 0,
            "error": "Gate has no commands declared (fail-closed)",
            "duration_seconds": 0.0,
            "before_sha256": before_sha,
            "after_sha256": before_sha,
            "tree_clean": True,
            "artifact_violations": [],
            "commands": [],
            "timestamp_utc": now_iso,
        }

    read_set = compute_gate_input_digest(cfg.root, spec, _toolchain_fingerprint())
    can_cache = use_cache and spec.allow_cache and read_set.declared and cache is not None
    if can_cache and cache is not None:
        cached = cache.get(spec.name, read_set.digest)
        if cached is not None:
            hit = dict(cached)
            hit["cache_hit"] = True
            hit["duration_seconds"] = 0.0
            hit["before_sha256"] = before_sha
            hit["after_sha256"] = before_sha
            hit["timestamp_utc"] = now_iso
            return hit

    env = _build_gate_env(cfg, spec)

    t0 = time.monotonic()
    deadline = t0 + spec.timeout_seconds
    cmd_results: list[dict[str, Any]] = []
    verdict: GateVerdict = "PASSED"
    error_msg = ""

    for cmd in spec.commands:
        remaining = max(0.05, deadline - time.monotonic())
        try:
            proc = subprocess.run(
                list(cmd),
                cwd=cfg.root,
                env=env,
                capture_output=True,
                text=True,
                timeout=remaining,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            out_text = exc.stdout if isinstance(exc.stdout, str) else ""
            err_text = exc.stderr if isinstance(exc.stderr, str) else ""
            cmd_results.append(
                {
                    "cmd": list(cmd),
                    "returncode": 124,
                    "timed_out": True,
                    "stdout": _truncate(out_text),
                    "stderr": _truncate(err_text),
                }
            )
            verdict = "INFRA_FAIL"
            error_msg = f"Gate exceeded hard wall-clock cap ({spec.timeout_seconds}s)"
            break
        except OSError as exc:
            cmd_results.append(
                {
                    "cmd": list(cmd),
                    "returncode": 127,
                    "timed_out": False,
                    "stdout": "",
                    "stderr": str(exc),
                }
            )
            verdict = "INFRA_FAIL"
            error_msg = f"Failed to execute command '{cmd[0]}': {exc}"
            break

        cmd_results.append(
            {
                "cmd": list(cmd),
                "returncode": proc.returncode,
                "timed_out": False,
                "stdout": _truncate(proc.stdout),
                "stderr": _truncate(proc.stderr),
            }
        )
        if proc.returncode != 0:
            verdict = "FAILED"
            break

        # Enforce zero-test / skipped-everything anti-vacuity on test-like outputs.
        if cfg.vacuity.forbid_zero_tests:
            combined_out = f"{proc.stdout}\n{proc.stderr}"
            vacuity_hits = check_test_output_vacuity(spec.name, combined_out)
            if vacuity_hits:
                verdict = "FAILED"
                error_msg = vacuity_hits[0].message
                break

    duration = round(time.monotonic() - t0, 3)
    after_sha, after_violations = compute_watched_tree_digest(
        cfg.root, cfg.watched_paths, cfg.forbidden_artifacts
    )
    tree_clean = before_sha == after_sha and not after_violations
    if not tree_clean and verdict != "INFRA_FAIL":
        verdict = "INFRA_FAIL"
        if after_violations:
            error_msg = f"Forbidden cache artifacts left behind: {after_violations[:5]}"
        else:
            error_msg = "Gate mutated watched source tree during execution"

    result: dict[str, Any] = {
        "gate": spec.name,
        "verdict": verdict,
        "ok": verdict == "PASSED",
        "cache_hit": False,
        "input_digest": read_set.digest,
        "read_set_file_count": read_set.file_count,
        "duration_seconds": duration,
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "tree_clean": tree_clean,
        "artifact_violations": after_violations,
        "commands": cmd_results,
        "timestamp_utc": datetime.now(UTC).isoformat(),
    }
    if error_msg:
        result["error"] = error_msg

    if can_cache and cache is not None and verdict == "PASSED" and tree_clean:
        cache.put(
            run_id=run_id,
            gate_name=spec.name,
            input_digest=read_set.digest,
            receipt=result,
        )
    return result


def verify_receipt(
    receipt_data: dict[str, Any],
    *,
    required_targets: list[str] | None = None,
) -> tuple[bool, list[str]]:
    """Fail-closed validation of a serialized gate receipt."""
    errors: list[str] = []
    expected_raw = receipt_data.get("expected_targets")
    if not isinstance(expected_raw, list) or not expected_raw:
        return False, ["Receipt missing non-empty expected_targets list"]
    expected_items = cast(list[Any], expected_raw)
    if not all(isinstance(x, str) for x in expected_items):
        return False, ["Receipt missing non-empty expected_targets list"]
    expected = cast(list[str], expected_items)
    if len(set(expected)) != len(expected):
        errors.append("Receipt expected_targets contains duplicate entries")

    if required_targets is not None:
        missing_req = [t for t in required_targets if t not in expected]
        if missing_req:
            errors.append(f"Receipt missing required targets: {missing_req}")

    raw_gates = receipt_data.get("gates")
    if not isinstance(raw_gates, list):
        return False, [*errors, "Receipt missing gates list"]

    seen: list[str] = []
    verdicts: list[str] = []
    for idx, raw_entry in enumerate(cast(list[Any], raw_gates)):
        if not isinstance(raw_entry, dict):
            errors.append(f"Gate entry {idx} is not an object")
            continue
        entry = cast(dict[str, Any], raw_entry)
        name = entry.get("gate")
        verdict = entry.get("verdict")
        ok = entry.get("ok")
        if not isinstance(name, str) or not name:
            errors.append(f"Gate entry {idx} missing gate name")
            continue
        if name in seen:
            errors.append(f"Duplicate gate result for '{name}'")
        seen.append(name)
        if verdict not in VALID_VERDICTS:
            errors.append(f"Invalid verdict for '{name}': {verdict!r}")
        if (verdict == "PASSED") != (ok is True):
            errors.append(f"Mismatched verdict/ok fields for '{name}'")
        if verdict == "PASSED" and entry.get("tree_clean") is not True:
            errors.append(f"Gate '{name}' marked PASSED with tree_clean != True")
        verdicts.append(str(verdict))

    missing = [t for t in expected if t not in seen]
    extra = [s for s in seen if s not in expected]
    if missing:
        errors.append(f"Missing expected gate results: {missing}")
    if extra:
        errors.append(f"Unexpected gate results not in manifest: {extra}")

    top_verdict = receipt_data.get("verdict")
    top_ok = receipt_data.get("ok")
    if top_verdict not in VALID_VERDICTS:
        errors.append(f"Invalid top-level verdict: {top_verdict!r}")
    all_passed = (
        bool(verdicts) and all(v == "PASSED" for v in verdicts) and not missing and not extra
    )
    if all_passed and (top_verdict != "PASSED" or top_ok is not True):
        errors.append("Top-level verdict disagrees with gate results")
    if not all_passed and (top_verdict == "PASSED" or top_ok is True):
        errors.append("Receipt claims PASSED despite failing/missing gates")

    return len(errors) == 0, errors


def run_gates(
    cfg: ShadowStackConfig,
    targets: list[str] | None = None,
    *,
    use_cache: bool = True,
) -> RunSummary:
    """Execute requested gate targets in topological DAG order and write a receipt."""
    run_id = uuid.uuid4().hex[:12]
    receipt_dir = cfg.root / cfg.receipts_dir
    receipt_dir.mkdir(parents=True, exist_ok=True)

    requested = (
        [name for name, spec in cfg.gates.items() if spec.required]
        if not targets or targets == ["all"]
        else list(targets)
    )

    if not requested:
        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        receipt_path = receipt_dir / f"receipt-{ts}-empty.json"
        empty_payload: dict[str, Any] = {
            "run_id": run_id,
            "project": cfg.project_name,
            "verdict": "INFRA_FAIL",
            "ok": False,
            "error": "No gate targets configured or requested (fail-closed)",
            "expected_targets": [],
            "gates": [],
            "timestamp_utc": datetime.now(UTC).isoformat(),
        }
        receipt_path.write_text(json.dumps(empty_payload, indent=2) + "\n", encoding="utf-8")
        return RunSummary(
            run_id=run_id,
            verdict="INFRA_FAIL",
            ok=False,
            expected_targets=(),
            gates=(),
            receipt_path=receipt_path,
        )

    ordered_names = resolve_execution_order(cfg.gates, requested)
    cache = StepCache(cfg.root / cfg.cache_dir / "step-cache.sqlite") if use_cache else None

    results: list[dict[str, Any]] = []
    verdicts_by_name: dict[str, GateVerdict] = {}

    for name in ordered_names:
        spec = cfg.gates[name]
        failed_deps = [dep for dep in spec.depends_on if verdicts_by_name.get(dep) != "PASSED"]
        if failed_deps:
            blocked_res: dict[str, Any] = {
                "gate": name,
                "verdict": "INFRA_FAIL",
                "ok": False,
                "cache_hit": False,
                "input_digest": "",
                "read_set_file_count": 0,
                "error": f"Blocked by upstream dependency failure: {failed_deps}",
                "duration_seconds": 0.0,
                "before_sha256": "",
                "after_sha256": "",
                "tree_clean": True,
                "artifact_violations": [],
                "commands": [],
                "timestamp_utc": datetime.now(UTC).isoformat(),
            }
            results.append(blocked_res)
            verdicts_by_name[name] = "INFRA_FAIL"
            continue

        res = _execute_single_gate(cfg, spec, run_id=run_id, cache=cache, use_cache=use_cache)
        results.append(res)
        verdicts_by_name[name] = res["verdict"]

    if any(r["verdict"] == "INFRA_FAIL" for r in results):
        overall: GateVerdict = "INFRA_FAIL"
    elif any(r["verdict"] == "FAILED" for r in results):
        overall = "FAILED"
    else:
        overall = "PASSED"

    receipt_payload: dict[str, Any] = {
        "run_id": run_id,
        "project": cfg.project_name,
        "verdict": overall,
        "ok": overall == "PASSED",
        "expected_targets": ordered_names,
        "gates": results,
        "timestamp_utc": datetime.now(UTC).isoformat(),
    }

    # Self-verify receipt integrity before returning.
    valid, validation_errors = verify_receipt(receipt_payload, required_targets=ordered_names)
    if not valid:
        receipt_payload["verdict"] = "INFRA_FAIL"
        receipt_payload["ok"] = False
        receipt_payload["error"] = f"Receipt self-verification failed: {validation_errors}"
        overall = "INFRA_FAIL"

    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    scope = "all" if not targets or targets == ["all"] else "-".join(targets[:3])
    receipt_path = receipt_dir / f"receipt-{ts}-{scope}-{run_id[:6]}.json"
    receipt_path.write_text(json.dumps(receipt_payload, indent=2) + "\n", encoding="utf-8")

    # Also write a stable latest pointer atomically for downstream tooling.
    latest_path = receipt_dir / "latest.json"
    tmp_latest = receipt_dir / f"latest.{run_id}.tmp"
    tmp_latest.write_text(canonical_json(receipt_payload) + "\n", encoding="utf-8")
    tmp_latest.replace(latest_path)

    return RunSummary(
        run_id=run_id,
        verdict=overall,
        ok=overall == "PASSED",
        expected_targets=tuple(ordered_names),
        gates=tuple(results),
        receipt_path=receipt_path,
    )
