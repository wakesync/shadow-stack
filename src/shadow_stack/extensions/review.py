"""Review ledger. check-spawn previews by default; --apply records a transition."""

from __future__ import annotations

import argparse
import fcntl
import json
import re
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, cast

from shadow_stack import registry
from shadow_stack.attest import (
    COVER,
    FAMILIES,
    attest,
    commit,
    git,
    receipt_digest,
    resolve_commit,
    text,
    verify_commit_range,
)
from shadow_stack.config import load_config
from shadow_stack.review_fsm import CircuitOpen, Limits, State, advance
from shadow_stack.runner import verify_receipt

Data = dict[str, Any]
CLEAN_VERDICTS: frozenset[str] = frozenset({"PASS", "APPROVE", "APPROVED", "CLEAN", "CLEAR"})


def review(raw: Data, root: Path) -> Data:
    cfg: Data = {"families": FAMILIES, "require_files_cover": COVER, "require_attestation": True}
    if raw.keys() - cfg.keys() or raw.get("require_attestation", True) is not True:
        raise ValueError("review requires attestation")
    cfg.update(raw)
    groups: dict[str, list[str]] = cfg["families"]
    if not isinstance(cfg["families"], dict) or not groups:
        raise ValueError("families")
    for values in [*groups.values(), cfg["require_files_cover"]]:
        if not isinstance(values, list) or not all(
            isinstance(v, str) and v.strip() for v in cast(list[Any], values)
        ):
            raise ValueError("expected string array")
    aliases = [v.lower() for group in groups.values() for v in group]
    if (
        len(set(aliases)) != len(aliases)
        or {"unknown", "fallback"} & set(aliases)
        or not all(k.strip() and groups[k] for k in groups)
    ):
        raise ValueError("invalid family aliases")
    return cfg


def loop(raw: Data, root: Path) -> Limits:
    limits = Limits(**raw)
    values = asdict(limits)
    text(values, "state_file")
    if not (root / limits.state_file).resolve().is_relative_to(root):
        raise ValueError("state_file outside root")
    del values["state_file"]
    caps = values.pop("p2_fix_cap")
    if not isinstance(caps, dict) or set(limits.p2_fix_cap) != {"product", "tooling_or_test"}:
        raise ValueError("p2_fix_cap")
    if any(type(v) is not int or v < 1 for v in [*values.values(), *limits.p2_fix_cap.values()]):
        raise ValueError("expected positive limits")
    return limits


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _closed(value: Any, fields: str, optional: str = "") -> Data:
    required = set(fields.split())
    if not isinstance(value, dict):
        raise ValueError("expected receipt object")
    obj = cast(Data, value)
    if not required <= obj.keys() <= required.union(optional.split()):
        raise ValueError(f"invalid receipt fields: {fields}")
    return obj


def _hash(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _validate_gate(raw: Any) -> None:
    gate = _closed(
        raw,
        "gate verdict ok tree_clean cache_hit status exit duration executed_counts outputs_digest commands",
        "duration_seconds cached_from_run error",
    )
    counts = _closed(gate["executed_counts"], "discovered executed skipped")
    if (
        gate["status"] != "PASSED"
        or type(gate["exit"]) is not int
        or gate["exit"] != 0
        or type(gate["cache_hit"]) is not bool
        or not _hash(gate["outputs_digest"])
        or any(type(v) is not int or v < 0 for v in counts.values())
        or any(
            type(gate[k]) not in (int, float) or gate[k] < 0
            for k in ("duration", "duration_seconds")
            if k in gate
        )
        or any(not isinstance(gate[k], str) for k in ("cached_from_run", "error") if k in gate)
    ):
        raise ValueError("invalid passing gate")
    commands = gate["commands"]
    if not isinstance(commands, list) or not commands:
        raise ValueError("missing gate commands")
    for item in cast(list[Any], commands):
        cmd = _closed(item, "cmd stdout stderr returncode timed_out")
        if (
            type(cmd["returncode"]) is not int
            or cmd["returncode"] != 0
            or cmd["timed_out"] is not False
            or not isinstance(cmd["cmd"], list)
            or not all(isinstance(arg, str) for arg in cast(list[Any], cmd["cmd"]))
            or not isinstance(cmd["stdout"], str)
            or not isinstance(cmd["stderr"], str)
        ):
            raise ValueError("invalid passing command")


def verify_gate_receipt(
    data: Data, expected_head: str, *, required_targets: list[str] | None = None
) -> str:
    """Validate a v1 head-bound or v2 gate receipt against expected_head and return its SHA-256."""
    schema_version = data.get("schema_version")
    if type(schema_version) is not int or data.get("waivers", []) != []:
        raise ValueError("invalid gate receipt version or waivers")
    ok, errors = verify_receipt(data, required_targets=required_targets)
    if not ok or data.get("verdict") != "PASSED" or data.get("ok") is not True:
        raise ValueError(f"invalid gate receipt: {errors or data.get('verdict')}")

    if schema_version == 2:
        _closed(
            data,
            "schema_version subject targeted requested_targets expected_targets plan_digest policy_digest toolchain gates waivers receipt_digest run_id project verdict ok timestamp_utc",
            "error",
        )
        subject_dict = _closed(data["subject"], "repo base_sha head_sha tree_sha dirty")
        if (
            subject_dict["head_sha"] != expected_head
            or subject_dict["dirty"] is not False
            or any(
                not isinstance(subject_dict[k], str)
                for k in ("repo", "base_sha", "head_sha", "tree_sha")
            )
        ):
            raise ValueError("invalid gate subject")
        if data["targeted"] is not False or data["requested_targets"] != []:
            raise ValueError("targeted gate receipt")
        if (
            not isinstance(data["toolchain"], dict)
            or not all(isinstance(v, str) for v in cast(Data, data["toolchain"]).values())
            or any(
                not isinstance(data[k], str)
                for k in ("project", "run_id", "timestamp_utc", "error")
                if k in data
            )
        ):
            raise ValueError("invalid gate metadata")
        if not all(
            _hash(data[k]) for k in ("plan_digest", "policy_digest", "receipt_digest")
        ) or data["receipt_digest"] != receipt_digest(
            {k: v for k, v in data.items() if k != "receipt_digest"}
        ):
            raise ValueError("invalid gate digest")
        if [gate["gate"] for gate in data["gates"]] != data["expected_targets"]:
            raise ValueError("gate order mismatch")
        for gate in data["gates"]:
            _validate_gate(gate)
    elif schema_version == 1:
        subject = data.get("subject")
        receipt_head = data.get("head_sha")
        if receipt_head is None and isinstance(subject, dict):
            receipt_head = cast(Data, subject).get("head_sha")
        if not isinstance(receipt_head, str) or receipt_head != expected_head:
            raise ValueError("gate receipt head_sha mismatch")
        if isinstance(subject, dict):
            subject_dict = cast(Data, subject)
            if "dirty" in subject_dict and subject_dict.get("dirty") is not False:
                raise ValueError("gate receipt subject must be clean")
        if "targeted" in data and data.get("targeted") is not False:
            raise ValueError("gate receipt must not be targeted")
    else:
        raise ValueError(f"unsupported gate receipt schema_version: {schema_version!r}")

    return receipt_digest(data)


def _load_contained_json(root: Path, raw_path: Path) -> Data:
    resolved_root = root.resolve()
    candidate = raw_path if raw_path.is_absolute() else (resolved_root / raw_path)
    resolved = candidate.resolve()
    if not resolved.is_relative_to(resolved_root):
        raise ValueError("gate receipt path outside root")
    if not resolved.is_file():
        raise ValueError("gate receipt file not found")
    parsed: Any = json.loads(resolved.read_text(encoding="utf-8"), parse_constant=_reject_constant)
    if not isinstance(parsed, dict):
        raise ValueError("gate receipt must be a JSON object")
    return cast(Data, parsed)


def _resolve_init_base(root: Path, head_sha: str, explicit_base: str, base_ref: str) -> str:
    head = commit(root, head_sha, label="head_sha")
    if explicit_base:
        base, _, _ = verify_commit_range(root, explicit_base, head)
        return base
    if base_ref and not base_ref.startswith("-"):
        mb = subprocess.run(
            ["git", "merge-base", "--", base_ref, head],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        candidate = mb.stdout.strip()
        if mb.returncode == 0 and candidate and candidate != head:
            base, _, _ = verify_commit_range(root, candidate, head)
            return base
    base, _, _ = verify_commit_range(root, f"{head}~1", head)
    return base


def parser(sub: Any) -> None:
    cmds = sub.add_parser("review").add_subparsers(dest="op", required=True)
    for op in ("init", "record", "check-spawn", "park", "status", "verify"):
        p = cmds.add_parser(op)
        if op == "record":
            p.add_argument("--receipt", required=True, type=Path)
            p.add_argument("--id")
            p.add_argument("--brief", default="")
            p.add_argument(
                "--builder", action="store_true", help="attest the head author before reviews"
            )
            continue
        p.add_argument("id")
        if op == "init":
            p.add_argument("--kind", required=True, choices=["product", "tooling_or_test"])
            p.add_argument("--head", required=True)
            p.add_argument("--base", default="")
        elif op == "check-spawn":
            p.add_argument("action")
            p.add_argument(
                "--apply", action="store_true", help="persist action; fixes require a new --head"
            )
            p.add_argument("--gate-receipt", type=Path, default=None)
            for name in ("head", "base", "brief", "reason"):
                p.add_argument("--" + name, default="")
        elif op == "park":
            p.add_argument("--reason", required=True)
        elif op == "status":
            p.add_argument("--json", action="store_true")
        elif op == "verify":
            p.add_argument("--head", default="")


def _replay_detailed(
    root: Path, events: list[Data], cfg: Data, limits: Limits
) -> tuple[State, str, list[dict[str, str]]]:
    first = events[0]
    head = commit(root, first["head"], label="head_sha")
    if "base" not in first or not isinstance(first["base"], str) or not first["base"].strip():
        raise ValueError("missing pinned base")
    pinned_base, _, _ = verify_commit_range(root, first["base"], head)
    state = State(head, first["kind"], "", limits.initial_budget)
    seen_digests: set[str] = set()
    seen_ci: set[tuple[str, str]] = set()
    seen_ids: set[str] = set()
    recorded_receipts: list[dict[str, str]] = []

    for e in events[1:]:
        if "receipt" in e:
            r = cast(Data, e["receipt"])
            builder = bool(e.get("builder", False))
            digest = receipt_digest(r)
            if e.get("receipt_digest") != digest:
                raise ValueError("receipt digest mismatch")
            if digest in seen_digests:
                raise ValueError("DUPLICATE_RECEIPT")
            rid = text(r, "id")
            if e.get("receipt_id") != rid:
                raise ValueError("receipt id mismatch")
            if rid and rid in seen_ids:
                raise ValueError("DUPLICATE_RECEIPT")
            family = attest(
                root,
                r,
                cfg["families"],
                cfg["require_files_cover"],
                builder=builder,
                expected_base=pinned_base,
            )
            if r["head_sha"] != state.head:
                raise ValueError("stale receipt")
            seen_digests.add(digest)
            if rid:
                seen_ids.add(rid)
            recorded_receipts.append(
                {
                    "digest": digest,
                    "id": rid,
                    "role": "builder" if builder else "reviewer",
                    "family": family,
                    "head": state.head,
                }
            )
            if builder:
                state = advance(state, "BUILDER", limits, family=family, brief=e.get("brief", ""))
                continue
            if r["verdict"] not in CLEAN_VERDICTS and not any(
                f["severity"] in ("P0", "P1", "P2") for f in r["findings"]
            ):
                raise ValueError("unresolved verdict")
            state = advance(state, "REVIEW", limits, family=family, findings=r["findings"])
        else:
            action = e["action"]
            if action == "CI_GREEN":
                gate_receipt = e.get("gate_receipt")
                if not isinstance(gate_receipt, dict):
                    raise ValueError("CI_GREEN requires verified gate_receipt")
                ci_digest = verify_gate_receipt(
                    cast(Data, gate_receipt),
                    state.head,
                    required_targets=cfg.get("required_targets"),
                )
                if e.get("ci_receipt_digest") != ci_digest:
                    raise ValueError("ci receipt digest mismatch")
                if (state.head, ci_digest) in seen_ci:
                    raise ValueError("DUPLICATE_RECEIPT")
                seen_ci.add((state.head, ci_digest))
                state = advance(state, "CI_GREEN", limits, receipt_digest=ci_digest)
                continue
            next_base = pinned_base
            if e.get("head"):
                new_head = commit(root, e["head"], label="head_sha")
                candidate_base = e.get("base") or pinned_base
                next_base, _, _ = verify_commit_range(root, candidate_base, new_head)
            prev_head = state.head
            state = advance(
                state,
                action,
                limits,
                head=e.get("head", ""),
                brief=e.get("brief", ""),
                reason=e.get("reason", ""),
                now=e.get("now", 0),
            )
            if state.head != prev_head:
                pinned_base = next_base
                seen_digests.clear()
                seen_ids.clear()
    return state, pinned_base, recorded_receipts


def replay(root: Path, events: list[Data], cfg: Data, limits: Limits) -> State:
    state, _, _ = _replay_detailed(root, events, cfg, limits)
    return state


def _is_verified_mergeable(state: State) -> bool:
    if state.phase == "READY_TO_MERGE":
        return state.safe()
    if state.phase == "MERGED":
        return bool(
            state.ci
            and state.author
            and state.author not in state.families
            and len(set(state.families)) >= 2
            and state.p0 == 0
            and state.p1 == 0
            and (state.p2 == 0 or bool(state.followup.strip()))
        )
    return False


def handle(a: argparse.Namespace, root: Path) -> int:
    full_cfg = load_config(root, Path(a.config) if a.config else None)
    sections = full_cfg.sections
    limits: Limits = sections["review_loop"]
    required = [name for name, g in full_cfg.gates.items() if g.required]
    cfg: Data = {**sections["review"], "required_targets": required}
    path = root / limits.state_file
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.with_suffix(path.suffix + ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            ledger: dict[str, list[Data]] = (
                json.loads(path.read_text(), parse_constant=_reject_constant)
                if path.exists()
                else {}
            )
            key = a.id
            if a.op == "record":
                r: Data = _load_contained_json(root, a.receipt)
                if not key:
                    rec_id = r.get("id")
                    if isinstance(rec_id, str) and rec_id in ledger:
                        key = rec_id
                    else:
                        matches = [
                            k
                            for k, v in ledger.items()
                            if replay(root, v, cfg, limits).head == r.get("head_sha")
                        ]
                        if len(matches) != 1:
                            raise ValueError("specify --id")
                        key = matches[0]
                digest = receipt_digest(r)
                rid = text(r, "id")
                entry: Data = {
                    "receipt": r,
                    "builder": a.builder,
                    "receipt_digest": digest,
                }
                entry["receipt_id"] = rid
                if a.builder:
                    entry["brief"] = a.brief
                ledger[key].append(entry)
            elif a.op == "init":
                if key in ledger or not key.strip():
                    raise ValueError("invalid or existing id")
                pinned_base = _resolve_init_base(root, a.head, a.base, full_cfg.spec_drift.base_ref)
                ledger[key] = [{"head": a.head, "kind": a.kind, "base": pinned_base}]
            elif a.op == "park":
                ledger[key].append({"action": "PARK", "reason": a.reason, "now": time.time()})
            elif a.op == "check-spawn":
                current = replay(root, ledger[key], cfg, limits)
                if not a.apply:
                    if a.action == "CI_GREEN" and a.gate_receipt is not None:
                        gate_data = _load_contained_json(root, a.gate_receipt)
                        verify_gate_receipt(gate_data, current.head, required_targets=required)
                    advance(
                        current,
                        a.action,
                        limits,
                        head=a.head or "preview",
                        brief=a.brief,
                        reason=a.reason,
                        now=time.time(),
                    )
                    return 0
                if a.action == "CI_GREEN":
                    if a.gate_receipt is None:
                        raise ValueError("CI_GREEN --apply requires --gate-receipt")
                    gate_data = _load_contained_json(root, a.gate_receipt)
                    ci_digest = verify_gate_receipt(
                        gate_data, current.head, required_targets=required
                    )
                    ledger[key].append(
                        {
                            "action": "CI_GREEN",
                            "now": time.time(),
                            "gate_receipt": gate_data,
                            "ci_receipt_digest": ci_digest,
                        }
                    )
                else:
                    action_entry: Data = {
                        "action": a.action,
                        "now": time.time(),
                        "head": a.head,
                        "brief": a.brief,
                        "reason": a.reason,
                    }
                    if a.base:
                        action_entry["base"] = resolve_commit(root, a.base, label="base")
                    ledger[key].append(action_entry)
            state, pinned_base, recorded_receipts = _replay_detailed(root, ledger[key], cfg, limits)
            if a.op not in ("status", "verify"):
                tmp = path.with_suffix(path.suffix + ".tmp")
                tmp.write_text(json.dumps(ledger, allow_nan=False), encoding="utf-8")
                tmp.replace(path)
            result = asdict(state)
            result["base"] = pinned_base
            result["receipts"] = recorded_receipts
            sla_overdue = bool(
                state.phase == "PARKED_ON_HUMAN"
                and state.parked_at
                and time.time() - state.parked_at >= limits.parked_sla_hours * 3600
            )
            result["sla_overdue"] = sla_overdue
            if a.op == "verify":
                expected_head = (
                    resolve_commit(root, a.head, label="head")
                    if a.head
                    else git(root, "rev-parse", "--verify", "HEAD")
                )
                head_matches = state.head == expected_head
                ci_bound = bool(state.ci_receipt_digest)
                result["expected_head"] = expected_head
                result["head_matches"] = head_matches
                sys.stdout.write(json.dumps(result) + "\n")
                return 0 if (head_matches and ci_bound and _is_verified_mergeable(state)) else 3
            sys.stdout.write(json.dumps(result) + "\n")
            return 0
    except (
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        OSError,
        subprocess.CalledProcessError,
    ) as exc:
        sys.stderr.write(f"review: {exc}\n")
        return 3 if isinstance(exc, CircuitOpen) else 1


def register() -> None:
    registry.register_section(registry.SectionSpec("review", review, lambda: review({}, Path())))
    registry.register_section(registry.SectionSpec("review_loop", loop, Limits))
    registry.register_command(registry.CommandSpec("review", parser, handle))
