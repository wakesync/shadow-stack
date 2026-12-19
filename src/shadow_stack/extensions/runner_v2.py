"""Runner CLI and configuration registrations."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from shadow_stack import receipts, registry
from shadow_stack.config import ConfigError, ShadowStackConfig, load_config
from shadow_stack.runner import explain_cache
from shadow_stack.toolchain import pins, redact


def explain(cfg: ShadowStackConfig, args: argparse.Namespace, plan: dict[str, Any]) -> int:
    from shadow_stack.cli import encode_plan_value

    explain_cache(cfg, plan)
    if args.json:
        sys.stdout.write(
            json.dumps(
                plan,
                sort_keys=True,
                default=lambda value: encode_plan_value(value, cfg.root),
                allow_nan=False,
            )
            + "\n"
        )
    else:
        for gate in plan["gates"]:
            sys.stdout.write(
                f"{gate['name']}: {gate['cache_status']} {', '.join(gate['cache_reasons'])}\n"
            )
    return 0


def parser(sub: Any) -> None:
    cmd = sub.add_parser("waive", help="Record a temporary gate waiver")
    cmd.add_argument("gate")
    cmd.add_argument("--reason", required=True)
    cmd.add_argument("--expires", required=True)


def waive(args: argparse.Namespace, root: Path) -> int:
    cfg = load_config(root, Path(args.config) if args.config else None)
    if args.gate not in cfg.gates:
        raise ConfigError("unknown gate")
    record = dict(gate=args.gate, reason=redact(args.reason, {}), expires=args.expires)
    try:
        if receipts.expired(record):
            raise ConfigError("expired waiver")
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    receipts.publish(receipts.waiver_path(root, args.gate), record)
    return 0


def register() -> None:
    registry.register_section(registry.SectionSpec("toolchain", pins, dict))
    registry.register_hook("plan.explain_cache", explain)
    registry.register_command(registry.CommandSpec("waive", parser, waive))
