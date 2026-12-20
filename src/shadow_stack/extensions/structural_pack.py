import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from shadow_stack import arch, registry, structural
from shadow_stack.config import ConfigError, load_config


def parser(name: str, sub: Any) -> Any:
    p = sub.add_parser(name).add_subparsers(required=True).add_parser("check")
    p.add_argument("--json", action="store_true")
    p.set_defaults(pack=name)
    return p


def handle(args: argparse.Namespace, root: Path) -> int:
    try:
        cfg = load_config(
            root, Path(args.config).resolve() if getattr(args, "config", None) else None
        )
        data = cfg.sections[args.pack]
        if not data:
            raise ConfigError(f"missing {args.pack} configuration")
        if args.pack == "arch":
            issues = arch.check(root, data)
            report = {"ok": not issues, "violations": issues}
        else:
            reports = [
                structural.check(
                    root, g, cfg.patch_guard.frozen_paths, cfg.patch_guard.allow_frozen
                )
                for g in data
                if args.name is None or args.name == g["name"]
            ]
            if not reports:
                raise ConfigError("unknown structural gate")
            report = {"ok": all(r["ok"] for r in reports), "gates": reports}
    except (
        RuntimeError,
        ValueError,
        OSError,
        ImportError,
        SyntaxError,
        subprocess.SubprocessError,
        TypeError,
        AttributeError,
    ) as exc:
        report = {"ok": False, "error": str(exc)}
    sys.stdout.write(json.dumps(report, sort_keys=True, indent=None if args.json else 2) + "\n")
    return int(not report["ok"])


def register() -> None:
    registry.register_section(
        registry.SectionSpec("structural", structural.settings, list, is_array=True)
    )
    registry.register_section(registry.SectionSpec("arch", arch.settings, dict))
    registry.register_command(registry.CommandSpec("arch", lambda sub: parser("arch", sub), handle))
    registry.register_command(
        registry.CommandSpec(
            "structural", lambda sub: parser("structural", sub).add_argument("--name"), handle
        )
    )
