import argparse
import json
import sys
from pathlib import Path
from typing import Any

from shadow_stack import docs_check, registry
from shadow_stack.config import load_config


def parser(sub: Any) -> None:
    check = sub.add_parser("docs").add_subparsers(required=True).add_parser("check")
    check.add_argument("--json", action="store_true")


def handle(args: argparse.Namespace, root: Path) -> int:
    try:
        cfg = load_config(
            root, Path(args.config).resolve() if getattr(args, "config", None) else None
        )
        data = cfg.sections["docs"]
        if not data:
            # Validate default paths as explicit inputs when the section is absent.
            data = docs_check.settings(docs_check.settings({}, root), root)
        issues = docs_check.check_configured(root, data)
        report = {"ok": not issues, "violations": issues}
    except (ValueError, RuntimeError, OSError, TypeError) as exc:
        report = {"ok": False, "error": str(exc)}
    sys.stdout.write(json.dumps(report, sort_keys=True, indent=None if args.json else 2) + "\n")
    return int(not report["ok"])


def register() -> None:
    registry.register_section(registry.SectionSpec("docs", docs_check.settings, dict))
    registry.register_command(registry.CommandSpec("docs", parser, handle))
