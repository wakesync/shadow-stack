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

import fcntl
import hashlib
import os
import sqlite3
import subprocess
import sys
import time
import tomllib
import uuid
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from shadow_stack import receipts
from shadow_stack.cache import ReadSetDigest, StepCache, digest, fingerprint
from shadow_stack.config import (
    VALID_VERDICTS,
    ConfigError,
    GateSpec,
    GateVerdict,
    ShadowStackConfig,
    resolve_execution_order,
    select_gate_targets,
)
from shadow_stack.toolchain import capture, gate_env, preflight, redact
from shadow_stack.vacuity import check_test_output_vacuity


@dataclass(frozen=True)
class RunSummary:
    """Overall result of a gate runner invocation."""

    run_id: str
    verdict: GateVerdict
    ok: bool
    expected_targets: tuple[str, ...]
    gates: tuple[dict[str, Any], ...]
    receipt_path: Path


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


def policy_digest(cfg: ShadowStackConfig) -> str:
    import json

    raw = tomllib.loads(cfg.config_path.read_text()) if cfg.config_path.exists() else {}
    return digest(json.dumps(raw, sort_keys=True, default=str, separators=(",", ":")))


@dataclass
class Lookup:
    env: dict[str, str]
    versions: dict[str, str]
    read: ReadSetDigest
    components: dict[str, str]
    hit: dict[str, Any] | None


def lookup(
    cfg: ShadowStackConfig,
    spec: GateSpec,
    cache: StepCache | None,
    deps: dict[str, str],
    policy: str,
    *,
    planning: bool = False,
) -> Lookup:
    env = gate_env(cfg, spec, create=not planning)
    versions = preflight(cfg, spec, env)
    read, parts = fingerprint(cfg.root, spec, env, versions, deps, policy)
    hit = (
        cache.get(spec.name, read.digest) if cache and spec.allow_cache and read.declared else None
    )
    return Lookup(env, versions, read, parts, hit)


def _safe_path(root: Path, target: Path) -> Path:
    current = root
    if not target.is_relative_to(root) or ".." in target.parts:
        raise ConfigError(f"unsafe path: {target}")
    for part in target.relative_to(root).parts:
        current /= part
        if current.is_symlink():
            raise ConfigError(f"unsafe symlink: {current}")
    if not target.resolve().is_relative_to(root.resolve()):
        raise ConfigError(f"unsafe path: {target}")
    return target


def explain_cache(cfg: ShadowStackConfig, plan: dict[str, Any]) -> None:
    _safe_path(cfg.root, cfg.root / cfg.receipts_dir)
    _safe_path(cfg.root, cfg.root / ".runs" / "waivers")
    _safe_path(cfg.root, cfg.root / ".build" / "locks")
    db = _safe_path(cfg.root, cfg.root / cfg.cache_dir / "step-cache.sqlite")
    cache = StepCache(db, readonly=True) if db.is_file() else None
    outputs: dict[str, str] = {}
    policy = policy_digest(cfg)
    for item in plan["gates"]:
        name = item["name"]
        spec = cfg.gates[name]
        deps = {n: v for n, v in outputs.items() if n in spec.depends_on}
        reasons: list[str] = []
        try:
            waiver = receipts.read_waiver(cfg.root, name)
            if waiver:
                reasons = ["expired_waiver" if receipts.expired(waiver) else "waived"]
            elif len(deps) != len(spec.depends_on):
                reasons = ["dep_not_cached"]
            else:
                check = lookup(cfg, spec, cache, deps, policy, planning=True)
                if not spec.allow_cache:
                    reasons = ["cache_disabled"]
                elif not check.components:
                    reasons = ["preflight_failed"]
                elif not check.read.declared:
                    reasons = ["undeclared"]
                elif check.hit:
                    outputs[name] = check.hit["outputs_digest"]
                else:
                    reasons = cache.reasons(name, check.components) if cache else ["cache_missing"]
        except sqlite3.Error:
            reasons = ["cache_corrupt"]
        except FileNotFoundError:
            reasons = ["tool_missing"]
        except ConfigError:
            raise
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            reasons = [
                "tool_version_mismatch" if "wrong version" in str(exc) else "preflight_failed"
            ]
        item.update(cache_status="MISS" if reasons else "HIT", cache_reasons=reasons)


def _execute_single_gate(
    cfg: ShadowStackConfig,
    spec: GateSpec,
    *,
    run_id: str,
    cache: StepCache | None,
    deps: dict[str, str],
    policy: str,
    versions: dict[str, str],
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

    try:
        check = lookup(cfg, spec, cache, deps, policy)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return dict(
            gate=spec.name,
            verdict="INFRA_FAIL",
            ok=False,
            exit=124 if isinstance(exc, subprocess.TimeoutExpired) else 127,
            cache_hit=False,
            commands=[
                dict(cmd=["preflight"], returncode=127, timed_out=False, stdout="", stderr=str(exc))
            ]
            if isinstance(exc, FileNotFoundError)
            else [],
            duration_seconds=0.0,
            error=str(exc),
            tree_clean=False,
        )
    versions.update(check.versions)
    read_set = check.read
    can_cache = spec.allow_cache and read_set.declared and cache is not None
    if can_cache and cache is not None:
        cached = check.hit
        if cached is not None:
            hit = dict(cached)
            hit["cache_hit"] = True
            hit["cached_from_run"] = cached["run_id"]
            hit["duration_seconds"] = 0.0
            hit["before_sha256"] = before_sha
            hit["after_sha256"] = before_sha
            hit["timestamp_utc"] = now_iso
            return hit

    env = check.env

    t0 = time.monotonic()
    deadline = t0 + spec.timeout_seconds
    cmd_results: list[dict[str, Any]] = []
    verdict: GateVerdict = "PASSED"
    error_msg = ""

    for cmd in spec.commands:
        remaining = max(0.05, deadline - time.monotonic())
        try:
            proc = capture(cmd, cfg.root, env, remaining)
        except subprocess.TimeoutExpired as exc:
            out_text = (exc.stdout or b"").decode()
            err_text = (exc.stderr or b"").decode()
            cmd_results.append(
                {
                    "cmd": list(cmd),
                    "returncode": 124,
                    "timed_out": True,
                    "stdout": out_text,
                    "stderr": err_text,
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
                "stdout": redact(proc.stdout, env),
                "stderr": redact(proc.stderr, env),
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
    for command in cmd_results:
        command["cmd"] = [redact(arg, env) for arg in command["cmd"]]
    result.update(fingerprint=check.components, run_id=run_id, outputs_digest=digest(cmd_results))
    if error_msg:
        result["error"] = redact(error_msg, env)

    if can_cache and cache is not None and verdict == "PASSED" and tree_clean:
        cache.put(
            run_id=run_id,
            gate_name=spec.name,
            input_digest=read_set.digest,
            receipt=dict(result, status="PASSED", exit=0),
        )
    return result


def verify_receipt(
    receipt_data: dict[str, Any] | Path | str,
    *,
    required_targets: list[str] | tuple[()] | None = (),
    require_full: bool | None = None,
    require_clean: bool | None = None,
) -> tuple[bool, list[str]]:
    """Verify a full clean pass by default. Explicit targets permit targeted runs.

    Anonymous legacy dicts support manifest inspection only, never bound run evidence.
    The legacy require_clean flag no longer permits dirty passes.
    """
    selected = required_targets if isinstance(required_targets, list) else None
    full = require_full if require_full is not None else not selected
    return receipts.verify_receipt(receipt_data, full, required_targets=selected)


def inspect_manifest(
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
    receipt_dir = _safe_path(cfg.root, cfg.root / cfg.receipts_dir)
    _safe_path(cfg.root, cfg.root / ".runs" / "waivers")
    db = _safe_path(cfg.root, cfg.root / cfg.cache_dir / "step-cache.sqlite")
    lock_dir = _safe_path(cfg.root, cfg.root / ".build" / "locks")

    requested = select_gate_targets(cfg, targets)
    subject = receipts.subject(cfg)
    policy = policy_digest(cfg)
    versions: dict[str, str] = {}
    waivers: list[dict[str, Any]] = []
    targeted = bool(targets and targets != ["all"])

    ordered_names = resolve_execution_order(cfg.gates, requested) if requested else []
    for name in ordered_names:
        receipts.waiver_path(cfg.root, name)
    receipt_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    scope = (
        "all"
        if not targets or targets == ["all"]
        else "-".join(receipts.safe_name(t) for t in targets[:3])
    )
    receipt_path = receipt_dir / (
        f"receipt-{ts}-{scope}-{run_id}.json"
        if ordered_names
        else f"receipt-{ts}-{run_id}-empty.json"
    )
    if receipt_path.resolve() != receipt_path.absolute() or (receipt_dir / "latest.json").is_dir():
        raise ConfigError("unsafe receipt path")
    cache: StepCache | None = None

    results: list[dict[str, Any]] = []
    verdicts_by_name: dict[str, GateVerdict] = {}

    for name in ordered_names:
        spec = cfg.gates[name]
        failed_deps = [dep for dep in spec.depends_on if verdicts_by_name.get(dep) != "PASSED"]
        try:
            waiver = receipts.read_waiver(cfg.root, name)
        except (ValueError, OSError, RecursionError, OverflowError):
            waiver = None
            error = "invalid waiver"
        else:
            error = "expired waiver" if waiver and receipts.expired(waiver) else ""
        if waiver or error:
            if waiver:
                waivers.append(waiver)
                label = "EXPIRED" if error else "WAIVED"
                sys.stdout.write(
                    f"{label} {name}: {waiver['reason']} expires {waiver['expires']}\n"
                )
            results.append(
                dict(
                    gate=name,
                    verdict="FAILED",
                    status="FAILED" if error else "WAIVED",
                    ok=False,
                    error=error or "WAIVED",
                    cache_hit=False,
                    tree_clean=True,
                    commands=[],
                    duration_seconds=0.0,
                    outputs_digest=digest(waiver),
                )
            )
            verdicts_by_name[name] = "FAILED" if error else "PASSED"
            continue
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

        deps = {r["gate"]: r["outputs_digest"] for r in results if r["gate"] in spec.depends_on}
        with ExitStack() as stack:
            for resource in sorted(set(spec.exclusive_resources)):
                lock_path = _safe_path(cfg.root, lock_dir / digest(resource))
                lock_dir.mkdir(parents=True, exist_ok=True)
                lock = stack.enter_context(lock_path.open("a"))
                fcntl.flock(lock, fcntl.LOCK_EX)
            res: dict[str, Any]
            try:
                if use_cache and cache is None:
                    cache = StepCache(db)
                res = _execute_single_gate(
                    cfg,
                    spec,
                    run_id=run_id,
                    cache=cache,
                    deps=deps,
                    policy=policy,
                    versions=versions,
                )
            except sqlite3.Error as exc:
                res = dict(
                    gate=name,
                    verdict="INFRA_FAIL",
                    ok=False,
                    cache_hit=False,
                    commands=[],
                    tree_clean=False,
                    duration_seconds=0.0,
                    error=f"step cache database error: {exc}",
                )
        results.append(res)
        verdicts_by_name[name] = res["verdict"]

    if not results or any(r["verdict"] == "INFRA_FAIL" for r in results):
        overall: GateVerdict = "INFRA_FAIL"
    elif any(r["verdict"] == "FAILED" for r in results):
        overall = "FAILED"
    else:
        overall = "PASSED"

    gates: list[dict[str, Any]] = []
    for result in results:
        cmds = result["commands"]
        total = len(cfg.gates[result["gate"]].commands)
        executed = 0 if result["cache_hit"] or "exit" in result else len(cmds)
        result.setdefault("exit", (cmds[-1]["returncode"] if cmds else 0) or int(not result["ok"]))
        result.setdefault("status", result["verdict"])
        result.setdefault("outputs_digest", digest(cmds))
        result.update(
            duration=result["duration_seconds"],
            executed_counts=dict(discovered=total, executed=executed, skipped=total - executed),
        )
        gates.append(
            {k: v for k, v in result.items() if k in receipts.SCHEMA["$defs"]["gate"]["properties"]}
        )
    if subject != receipts.subject(cfg):
        subject["dirty"] = True
    receipt_payload: dict[str, Any] = {
        "schema_version": 2,
        "subject": subject,
        "targeted": targeted,
        "requested_targets": targets if targeted else [],
        "policy_digest": policy,
        "plan_digest": digest([policy, ordered_names]),
        "toolchain": versions,
        "waivers": waivers,
        "run_id": run_id,
        "project": cfg.project_name,
        "verdict": overall,
        "ok": overall == "PASSED",
        "expected_targets": ordered_names,
        "gates": gates,
        "timestamp_utc": datetime.now(UTC).isoformat(),
    }

    # Self-verify receipt integrity before returning.
    valid, validation_errors = inspect_manifest(receipt_payload, required_targets=ordered_names)
    if not results:
        receipt_payload["error"] = "No gate targets configured or requested (fail-closed)"
    elif not valid:
        receipt_payload["verdict"] = "INFRA_FAIL"
        receipt_payload["ok"] = False
        receipt_payload["error"] = f"Receipt self-verification failed: {validation_errors}"
        overall = "INFRA_FAIL"

    receipts.write_receipt(receipt_path, receipt_payload)

    return RunSummary(
        run_id=run_id,
        verdict=overall,
        ok=overall == "PASSED",
        expected_targets=tuple(ordered_names),
        gates=tuple(results),
        receipt_path=receipt_path,
    )
