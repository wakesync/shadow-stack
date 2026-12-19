import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from shadow_stack import registry
from shadow_stack.config import load_config
from shadow_stack.packs import rust


def parser(sub: Any) -> None:
    p = sub.add_parser("rust", help="Check Rust tool evidence")
    p.add_argument("tool", choices=("test", "clippy", "verus", "kani", "dst"))
    p.add_argument("--output-dir")


def run(args: argparse.Namespace, root: Path) -> int:
    cfg = load_config(root, Path(args.config) if args.config else None)
    try:
        counts = rust.check(root, cfg.sections["rust"], args.tool, args.output_dir)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as e:
        sys.stderr.write(f"Rust gate failed: {e}\n")
        if isinstance(e, subprocess.TimeoutExpired):
            return 124
        if isinstance(e, rust.MissingTool):
            return 127
        return 1
    sys.stdout.write(json.dumps({"tool": args.tool, "counts": counts}) + "\n")
    return 0


def register() -> None:
    registry.register_section(registry.SectionSpec("rust", rust.parse, rust.Policy))
    registry.register_command(registry.CommandSpec("rust", parser, run))
