"""Installed Solid Property Libraries."""

import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, cast

from shadow_stack import registry
from shadow_stack.properties import catalog, scaffold
from shadow_stack.properties.catalog import contained
from shadow_stack.properties.harness import verify


def defaults() -> dict[str, list[str]]:
    return {"enabled": [], "extra_dirs": []}


def settings(raw: dict[str, Any], root: Path) -> dict[str, list[str]]:
    result = defaults()
    for key, value in raw.items():
        if (
            key not in result
            or not isinstance(value, list)
            or not all(isinstance(x, str) for x in cast(list[Any], value))
        ):
            raise ValueError(f"Invalid properties.{key}")
        result[key] = cast(list[str], value)
    if set(result["enabled"]) - registry.get_property_packs().keys():
        raise ValueError("Unknown property pack")
    for path in result["extra_dirs"]:
        contained(root, path)
    return result


def parser(sub: Any) -> None:
    actions = sub.add_parser("properties").add_subparsers(dest="action", required=True)
    for verb in ("list", "inspect", "verify", "init"):
        p = actions.add_parser(verb)
        if verb == "verify":
            p.add_argument("pack", nargs="?")
        elif verb != "list":
            p.add_argument("pack")
        if verb == "init":
            p.add_argument("--dest", required=True)
            p.add_argument("--force", action="store_true")
        else:
            p.add_argument("--json", action="store_true")


def handle(args: argparse.Namespace, root: Path) -> int:
    entries = catalog()
    try:
        if args.action == "init":
            scaffold(root, args.pack, args.dest, args.force)
            return 0
        status = 0
        output: Any
        if args.action == "list":
            output = [
                entries.get(k, asdict(v)) for k, v in sorted(registry.get_property_packs().items())
            ]
        elif args.action == "inspect":
            output = entries[args.pack]
        else:
            reports = [verify(k) for k in ([args.pack] if args.pack else entries)]
            output = [asdict(r) for r in reports]
            status = int(any(r.verdict != "PASSED" or r.undeclared_actions for r in reports))
        sys.stdout.write(json.dumps(output, sort_keys=True, indent=None if args.json else 2) + "\n")
        return status
    except (KeyError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.stderr.write(f"properties: {exc}\n")
        return 1


def register() -> None:
    for name, data in catalog().items():
        registry.register_property_pack(
            registry.PropertyPackSpec(
                name, data["description"], (f"properties/packs/{name}/spec.qnt",), data["version"]
            )
        )
    registry.register_section(registry.SectionSpec("properties", settings, defaults))
    registry.register_command(registry.CommandSpec("properties", parser, handle))
