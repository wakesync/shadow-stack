"""Drop-in commands for parallel development."""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from shadow_stack import lanes, registry, sequence, wave
from shadow_stack.config import ConfigError, load_config


def defaults() -> wave.Table:
    return {"manifest": "waves.toml", "max_concurrent": 4}


def settings(raw: wave.Table, root: Path) -> wave.Table:
    data = defaults() | raw
    if (
        type(data["max_concurrent"]) is not int
        or data["max_concurrent"] < 1
        or not isinstance(data["manifest"], str)
        or not (root / data["manifest"]).resolve().is_relative_to(root)
    ):
        raise ConfigError("invalid wave settings")
    return data


def rules(raw: list[wave.Table], root: Path) -> list[wave.Table]:
    for rule in raw:
        try:
            if (
                not all(
                    isinstance(rule.get(k), str) and rule[k] for k in ("name", "glob", "pattern")
                )
                or not re.compile(str(rule["pattern"])).groups
                or rule.get("scope", "branches") not in ("branches", "worktrees", "all")
                or not isinstance(rule.get("check_expand_contract", False), bool)
            ):
                raise ConfigError("invalid sequence rule")
        except re.error as e:
            raise ConfigError(str(e)) from e
    return raw


def wave_parser(sub: Any) -> None:
    actions = sub.add_parser("wave").add_subparsers(dest="action", required=True)
    actions.add_parser("validate")
    actions.add_parser("merge-tree")
    p = actions.add_parser("check")
    p.add_argument("slice")
    p.add_argument("--head", required=True)


def lane_parser(sub: Any) -> None:
    actions = sub.add_parser("lane").add_subparsers(dest="action", required=True)
    actions.add_parser("status").add_argument("--json", action="store_true")
    for name in ("acquire", "heartbeat", "release"):
        p = actions.add_parser(name)
        p.add_argument("lane_id")
        p.add_argument(
            "--pid",
            type=int,
            help="persistent owner PID (or set SHADOW_STACK_HOLDER_PID)",
        )
        if name == "acquire":
            p.add_argument("--accept-head")
            p.add_argument("--expected-head", required=True)
            p.add_argument("--steal", action="store_true")
        else:
            p.add_argument("--generation", type=int)
        if name == "heartbeat":
            p.add_argument("--head", dest="expected_head")
            p.add_argument("--state", choices=lanes.STATES)


def sequence_parser(sub: Any) -> None:
    actions = sub.add_parser("sequence").add_subparsers(dest="action", required=True)
    for name in ("check", "renumber"):
        p = actions.add_parser(name)
        p.add_argument("--base")
        if name == "check":
            p.add_argument("--check-compat", action="store_true")
        else:
            p.add_argument("--to", choices=["next"], required=True)
            p.add_argument("--apply", action="store_true")


def handle(args: argparse.Namespace, root: Path) -> int:
    a = vars(args)
    action = args.action
    try:
        if "lane_id" in a or action == "status":
            pid = a.get("pid")
            if action != "status" and pid is None:
                raw_pid = os.getenv("SHADOW_STACK_HOLDER_PID")
                if not raw_pid:
                    raise ValueError(f"lane {action} requires --pid or SHADOW_STACK_HOLDER_PID")
                try:
                    pid = int(raw_pid)
                except ValueError as exc:
                    raise ValueError("SHADOW_STACK_HOLDER_PID must be a positive integer") from exc
            result = lanes.lease(
                root,
                action,
                a.get("lane_id", ""),
                a.get("expected_head", ""),
                a.get("steal", False),
                a.get("state"),
                pid=pid,
                accept_head=a.get("accept_head"),
                generation=a.get("generation"),
            )
            sys.stdout.write(json.dumps(result) + "\n")
            return 0
        cfg = load_config(
            root, Path(args.config).resolve() if getattr(args, "config", None) else None
        )
        base = cfg.spec_drift.base_ref
        if "base" in a:
            for rule in cfg.sections["sequence"]:
                for line in sequence.scan(
                    root,
                    args.base or base,
                    rule,
                    action == "renumber",
                    a.get("apply", False),
                    a.get("check_compat", False),
                ):
                    sys.stdout.write(line + "\n")
        else:
            inputs = [adapter.trace_glob for adapter in cfg.replay.adapters]
            inputs.extend(c.log_glob for c in cfg.replay.log_checkers)
            for runner in (*cfg.replay.adapters, *cfg.replay.log_checkers):
                for arg in runner.command:
                    path = Path(arg.split("=", 1)[-1])
                    if (
                        not path.is_absolute()
                        and ".." not in path.parts
                        and (path.suffix or "/" in arg or (root / path).is_file())
                    ):
                        inputs.append(path.as_posix())
            sys.stdout.write(
                wave.run(
                    root,
                    cfg.sections["wave"],
                    base,
                    action,
                    a.get("slice", ""),
                    a.get("head", ""),
                    tuple(inputs),
                )
                + "\n"
            )
        return 0
    except (OverflowError, ValueError, OSError, KeyError, TypeError, AttributeError) as e:
        sys.stderr.write(f"{action}: {e}\n")
        return 1


def register() -> None:
    registry.register_section(registry.SectionSpec("wave", settings, defaults))
    registry.register_section(registry.SectionSpec("sequence", rules, list, is_array=True))
    for name, parser in (
        ("wave", wave_parser),
        ("lane", lane_parser),
        ("sequence", sequence_parser),
    ):
        registry.register_command(registry.CommandSpec(name, parser, handle))
