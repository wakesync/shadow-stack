"""Review ledger. check-spawn previews by default; --apply records a transition."""

import argparse
import fcntl
import json
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, cast

from shadow_stack import registry
from shadow_stack.attest import COVER, FAMILIES, attest, commit, git, text
from shadow_stack.config import load_config
from shadow_stack.review_fsm import CircuitOpen, Limits, State, advance

Data = dict[str, Any]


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


def parser(sub: Any) -> None:
    cmds = sub.add_parser("review").add_subparsers(dest="op", required=True)
    for op in ("init", "record", "check-spawn", "park", "status", "verify"):
        p = cmds.add_parser(op)
        if op == "record":
            p.add_argument("--receipt", required=True, type=Path)
            p.add_argument("--id")
            p.add_argument(
                "--builder", action="store_true", help="attest the head author before reviews"
            )
            continue
        p.add_argument("id")
        if op == "init":
            p.add_argument("--kind", required=True, choices=["product", "tooling_or_test"])
            p.add_argument("--head", required=True)

        elif op == "check-spawn":
            p.add_argument("action")
            p.add_argument(
                "--apply", action="store_true", help="persist action; fixes require a new --head"
            )
            for name in ("head", "brief", "reason"):
                p.add_argument("--" + name, default="")
        elif op == "park":
            p.add_argument("--reason", required=True)
        elif op == "status":
            p.add_argument("--json", action="store_true")


def replay(root: Path, events: list[Data], cfg: Data, limits: Limits) -> State:
    first = events[0]
    state = State(commit(root, first["head"]), first["kind"], "", limits.initial_budget)
    base = None
    for e in events[1:]:
        if "receipt" in e:
            r = e["receipt"]
            builder = e.get("builder", False)
            family = attest(root, r, cfg["families"], cfg["require_files_cover"], builder=builder)
            if r["head_sha"] != state.head:
                raise ValueError("stale receipt")
            if builder:
                state = advance(state, "BUILDER", limits, family=family)
                base = r["base"]
                continue
            if not state.author or base != r["base"]:
                raise ValueError("missing builder or inconsistent base")
            if r["verdict"] not in ("PASS", "APPROVE", "APPROVED", "CLEAN", "CLEAR") and not any(
                f["severity"] in ("P0", "P1", "P2") for f in r["findings"]
            ):
                raise ValueError("unresolved verdict")
            state = advance(state, "REVIEW", limits, family=family, findings=r["findings"])
        else:
            if e.get("head"):
                commit(root, e["head"])
            state = advance(
                state,
                e["action"],
                limits,
                head=e.get("head", ""),
                brief=e.get("brief", ""),
                reason=e.get("reason", ""),
                now=e.get("now", 0),
            )
    return state


def handle(a: argparse.Namespace, root: Path) -> int:
    sections = load_config(root, Path(a.config) if a.config else None).sections
    limits: Limits = sections["review_loop"]
    cfg: Data = sections["review"]
    path = root / limits.state_file
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.with_suffix(path.suffix + ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            ledger: dict[str, list[Data]] = json.loads(path.read_text()) if path.exists() else {}
            key = a.id
            if a.op == "record":
                r: Data = json.loads(a.receipt.read_text())
                key = key or r.get("id")
                if not key:
                    matches = [
                        k
                        for k, v in ledger.items()
                        if replay(root, v, cfg, limits).head == r["head_sha"]
                    ]
                    if len(matches) != 1:
                        raise ValueError("specify --id")
                    key = matches[0]
                r["base"] = git(
                    root, "rev-parse", "--verify", "--end-of-options", text(r, "base") + "^{commit}"
                )
                ledger[key].append({"receipt": r, "builder": a.builder})
            elif a.op == "init":
                if key in ledger or not key.strip():
                    raise ValueError("invalid or existing id")
                ledger[key] = [{"head": a.head, "kind": a.kind}]
            elif a.op == "park":
                ledger[key].append({"action": "PARK", "reason": a.reason, "now": time.time()})
            elif a.op == "check-spawn":
                if not a.apply:
                    current = replay(root, ledger[key], cfg, limits)
                    advance(
                        current,
                        a.action,
                        limits,
                        head=a.head or "preview",
                        brief=a.brief,
                        reason=a.reason,
                    )
                    return 0
                ledger[key].append(
                    {"action": a.action, "head": a.head, "brief": a.brief, "reason": a.reason}
                )
            state = replay(root, ledger[key], cfg, limits)
            if a.op not in ("status", "verify"):
                tmp = path.with_suffix(path.suffix + ".tmp")
                tmp.write_text(json.dumps(ledger))
                tmp.replace(path)
            result = asdict(state)
            result["alert"] = bool(
                state.parked_at and time.time() - state.parked_at >= limits.parked_sla_hours * 3600
            )
            sys.stdout.write(json.dumps(result) + "\n")
            return (
                3
                if a.op == "verify"
                and not (state.safe() and state.phase in ("READY_TO_MERGE", "MERGED"))
                else 0
            )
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
