"""Shadow Stack: language-agnostic deterministic development stack."""

from __future__ import annotations

import contextlib
import importlib.util
import os
import sys
from pathlib import Path

__version__ = "0.1.0"


def _suppress_editable_self_bytecode() -> None:
    """Prevent editable-install imports from leaving __pycache__ in watched trees.

    When the console script entrypoint (`shadow-stack`) imports `shadow_stack.cli`,
    CPython writes `__pycache__/__init__.*.pyc` before `__init__.py` executes and
    then writes bytecode for every submodule before `main()` runs. Setting
    `sys.dont_write_bytecode = True` here stops all submodule bytecode writes and
    cleans up only this module's just-created `.pyc` when running from a source
    checkout (never inside site-packages/dist-packages).
    """
    if os.environ.get("SHADOW_STACK_ALLOW_BYTECODE") == "1":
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
