"""Shared proof pack boundaries and sole registry owner."""

import argparse
import contextlib
import json
import math
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

from shadow_stack import registry
from shadow_stack.config import ConfigError, load_config

type Table = dict[str, Any]


def local(root: Path, name: str) -> Path:
    p = root / name
    try:
        inside = p.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unsafe path: {name}") from exc
    if (
        not name.strip()
        or name.startswith("-")
        or any(x in name for x in ("\\", "\x00", ":"))
        or Path(name).is_absolute()
        or ".." in Path(name).parts
        or p.is_symlink()
        or not inside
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
        env.pop("LEAN_PATH", None)
        env["ELAN_TOOLCHAIN"] = c["pin"]
        env["LEAN_NUM_THREADS"] = str(c["max_jobs"])
    try:
        with subprocess.Popen(
            cmd,
            cwd=root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        ) as r:
            try:
                out, err = r.communicate(source, timeout=c["timeout_seconds"])
            except (subprocess.TimeoutExpired, OverflowError):
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(r.pid, signal.SIGKILL)
                r.wait()
                return "timeout", ""
    except FileNotFoundError:
        return "missing-tool", ""
    except (OSError, subprocess.SubprocessError, UnicodeError, OverflowError) as exc:
        return type(exc).__name__, ""
    return (f"exit:{r.returncode}" if r.returncode else ""), (out + "\n" + err).strip()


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
