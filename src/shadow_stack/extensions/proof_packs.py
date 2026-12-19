"""Shared proof pack boundaries and sole registry owner."""

import argparse
import json
import math
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from shadow_stack import registry
from shadow_stack.config import ConfigError, load_config

type Table = dict[str, Any]


def local(root: Path, name: str) -> Path:
    p = root / name
    if (
        not name.strip()
        or name.startswith("-")
        or any(x in name for x in ("\\", "\x00", ":"))
        or Path(name).is_absolute()
        or ".." in Path(name).parts
        or not p.resolve().is_relative_to(root.resolve())
    ):
        raise ConfigError(f"unsafe path: {name}")
    return p


def validate(raw: Table, base: Table) -> Table:
    for k, v in raw.items():
        valid = k in base and type(v) is type(base[k])
        if k == "timeout_seconds":
            valid = type(v) in (float, int) and 0 < v <= sys.float_info.max and math.isfinite(v)
        elif type(v) is int:
            valid = valid and v >= int(k != "stability_reruns")
        elif type(v) is list:
            valid = (
                valid
                and (bool(raw[k]) or k == "allowed_axioms")
                and all(isinstance(s, str) and s.strip() for s in raw[k])
            )
        elif type(v) is str:
            valid = valid and bool(v.strip())
        if not valid:
            raise ConfigError(f"invalid proof setting: {k}")
    return base | raw


def run(root: Path, c: Table, cmd: list[str], source: str = "") -> tuple[str, str]:
    env = os.environ.copy()
    if "max_jobs" in c:
        env["ELAN_TOOLCHAIN"] = c["pin"]
        env["LEAN_NUM_THREADS"] = str(c["max_jobs"])
        cmd = [
            "sh",
            "-ec",
            'ulimit -c 0; ulimit -v "$1"; shift; exec "$@"',
            "proof",
            str(c["max_memory_mb"] * 1024),
            *cmd,
        ]
    try:
        r = subprocess.run(
            cmd,
            cwd=root,
            input=source,
            capture_output=True,
            text=True,
            env=env,
            timeout=c["timeout_seconds"],
        )
    except (OSError, subprocess.SubprocessError, UnicodeError, OverflowError) as exc:
        return type(exc).__name__, ""
    return (f"exit:{r.returncode}" if r.returncode else ""), (r.stdout + "\n" + r.stderr).strip()


def lean_parser(sub: Any) -> None:
    p = sub.add_parser("lean-pack").add_subparsers(required=True).add_parser("check")
    p.add_argument("--json", action="store_true")
    p.add_argument("--mode", choices=["fast", "full"])
    p.set_defaults(pack="lean")


def dafny_parser(sub: Any) -> None:
    p = sub.add_parser("dafny-pack").add_subparsers(required=True).add_parser("check")
    p.add_argument("--json", action="store_true")
    p.add_argument("--spec", action="append")
    p.set_defaults(pack="dafny")


def handle(args: argparse.Namespace, root: Path) -> int:
    result: Table
    from shadow_stack.packs import dafny, lean

    try:
        c = load_config(root, Path(args.config) if args.config else None).sections[args.pack].copy()
        if args.pack == "lean":
            if args.mode:
                c["mode"] = args.mode
            result = lean.check(root, c)
        else:
            if args.spec:
                c["spec_globs"] = args.spec
            result = dafny.check(root, c)
    except (ValueError, OSError, RuntimeError, TypeError, KeyError, OverflowError) as exc:
        result = {"findings": [str(exc)]}
    result["ok"] = not result["findings"]
    sys.stdout.write(json.dumps(result, indent=None if args.json else 2) + "\n")
    return int(not result["ok"])


def register() -> None:
    from shadow_stack.packs import dafny, lean

    for name, pack, parser in [("lean", lean, lean_parser), ("dafny", dafny, dafny_parser)]:
        registry.register_section(registry.SectionSpec(name, pack.parse, pack.defaults))
        registry.register_command(registry.CommandSpec(name + "-pack", parser, handle))
