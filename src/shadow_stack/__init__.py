"""Shadow Stack: language-agnostic deterministic development stack."""

from __future__ import annotations

import contextlib
import importlib.util
import os
import sys
from pathlib import Path

__version__ = "0.1.0"


def _is_cli_invocation() -> bool:
    """Return True only when the current process is launching the shadow-stack CLI."""
    if not sys.argv:
        return False
    prog = Path(sys.argv[0]).name.lower()
    if prog in {"shadow-stack", "shadow-stack.exe", "shadow-stack-script.pyw"}:
        return True
    if sys.argv[0] != "-m":
        return False
    orig = getattr(sys, "orig_argv", ())
    idx = 1
    while idx < len(orig):
        arg = orig[idx]
        if arg in ("-", "--") or not arg.startswith("-"):
            return False
        if arg == "--check-hash-based-pycs":
            idx += 2
            continue
        if arg.startswith("--"):
            idx += 1
            continue
        for pos, ch in enumerate(arg[1:], start=1):
            if ch == "m":
                target = arg[pos + 1 :] or (orig[idx + 1] if idx + 1 < len(orig) else "")
                return target in {"shadow_stack", "shadow_stack.cli"}
            if ch == "c":
                return False
            if ch in ("W", "X"):
                if pos + 1 == len(arg):
                    idx += 1
                break
        idx += 1
    return False


def _suppress_editable_self_bytecode() -> None:
    """Prevent editable-install CLI startup from leaving __pycache__ in watched trees.

    When the console script entrypoint (`shadow-stack`) imports `shadow_stack.cli`,
    CPython writes `__pycache__/__init__.*.pyc` before `__init__.py` executes and
    then writes bytecode for every submodule before `main()` runs. Setting
    `sys.dont_write_bytecode = True` during CLI startup stops all submodule
    bytecode writes and cleans up only this module's just-created `.pyc` when
    running from a source checkout (never inside site-packages/dist-packages).
    Plain library imports leave `sys.dont_write_bytecode` untouched.
    """
    if os.environ.get("SHADOW_STACK_ALLOW_BYTECODE") == "1" or not _is_cli_invocation():
        return
    src_path = Path(__file__).resolve()
    if "site-packages" in src_path.parts or "dist-packages" in src_path.parts:
        return
    was_writing = not sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    if not was_writing:
        return
    with contextlib.suppress(OSError):
        pyc_path = Path(importlib.util.cache_from_source(str(src_path)))
        cache_dir = pyc_path.parent
        expected_dir = src_path.parent / "__pycache__"
        if (
            cache_dir.name == "__pycache__"
            and not cache_dir.is_symlink()
            and cache_dir.resolve() == expected_dir
            and pyc_path.is_file()
            and not pyc_path.is_symlink()
        ):
            pyc_path.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                cache_dir.rmdir()


_suppress_editable_self_bytecode()

__all__ = ["__version__"]
