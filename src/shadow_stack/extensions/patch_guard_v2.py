"""Verifier intent CLI and optional sandbox policy."""

import argparse
import json
from pathlib import Path
from typing import Any

from shadow_stack import intent, registry
from shadow_stack.config import ConfigError, load_config
from shadow_stack.patch_guard import PatchGuardError, _env_base, classify_changes, resolve_base_tree  # pyright: ignore[reportPrivateUsage]


def sandbox(raw: dict[str, Any], root: Path) -> str:
    user = raw.get("lane_user", "")
    if (
        set(raw) - {"lane_user"}
        or not isinstance(user, str)
        or ("lane_user" in raw and not user.strip())
    ):
        raise ConfigError("Expected sandbox.lane_user string")
    return user


def parser(sub: Any) -> None:
    actions = sub.add_parser("verifier-intent").add_subparsers(dest="operation", required=True)
    for name in ("create", "verify", "classify"):
        command = actions.add_parser(name)
        command.add_argument("--head", default="HEAD")
        command.add_argument("--base")
        command.add_argument("--json", action="store_true")
        if name == "create":
            command.add_argument("--reason", required=True)
            command.add_argument("--file", action="append")


def run(args: argparse.Namespace, root: Path) -> int:
    result: dict[str, Any] = {}
    try:
        config = load_config(root, Path(args.config) if args.config else None)
        cfg = config.patch_guard
        head = resolve_base_tree(root, args.head)
        base = resolve_base_tree(root, args.base or _env_base() or config.spec_drift.base_ref)
        if args.operation == "create":
            result["artifact"] = str(
                intent.create(root, cfg, base, head, args.reason, args.file).relative_to(
                    root.resolve()
                )
            )
        elif args.operation == "verify":
            result["files"] = sorted(intent.verify(root, cfg, base, head))
            result["intent_verified"] = True
        else:
            result["classifications"] = classify_changes(root, cfg, base, head)
    except (OSError, ValueError, PatchGuardError, RecursionError) as exc:
        result["error"] = str(exc)
    print(json.dumps(result, sort_keys=True, indent=None if args.json else 2))  # noqa: T201
    return int("error" in result)


def register() -> None:
    registry.register_section(registry.SectionSpec("sandbox", sandbox, str))
    registry.register_command(registry.CommandSpec("verifier-intent", parser, run))
