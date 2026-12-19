"""Extension contracts. Register trusted modules before loading config or building the CLI."""

import argparse
import importlib.metadata
import pkgutil
import re
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True)
class SectionSpec:
    name: str
    parser: Callable[[Any, Path], Any]
    default_factory: Callable[[], Any]
    is_array: bool = False


@dataclass(frozen=True)
class CommandSpec:
    """Register a named subparser. Even with nested subcommands, supply a
    top-level handler or call set_defaults(func=...) on the parent parser.
    """

    name: str
    register: Callable[[Any], None]
    handler: Callable[[argparse.Namespace, Path], int] | None = None


@dataclass(frozen=True)
class PropertyPackSpec:
    name: str
    description: str
    spec_globs: tuple[str, ...] = ()
    version: str = "1"


CORE_TABLES = frozenset(
    ("project", "hygiene", "vacuity", "spec_drift", "doom_loop", "patch_guard", "replay", "gates")
)
CORE_COMMANDS: frozenset[str] = frozenset(
    (
        "init",
        "doctor",
        "gate",
        "hygiene",
        "vacuity",
        "drift",
        "replay",
        "patch-guard",
        "loop",
        "plan",
    )
)
ALLOWED_CORE_HOOKS: frozenset[str] = frozenset(
    {"drift.pr_range", "drift.remap", "plan.explain_cache"}
)
CORE_HOOKS: dict[str, Callable[..., int]] = {}
_DISCOVERED: bool = False
_DISCOVERING: bool = False


def discover_extensions() -> None:
    """Load trusted drop-ins and installed plugins once, allowing recursive reads."""
    global _DISCOVERED, _DISCOVERING
    if _DISCOVERED or _DISCOVERING:
        return
    hooks = CORE_HOOKS.copy()
    sections, commands, packs = SECTIONS.copy(), COMMANDS.copy(), PROPERTY_PACKS.copy()
    _DISCOVERING = True  # pyright: ignore[reportConstantRedefinition]
    name = "shadow_stack.extensions"
    try:
        for package in ("shadow_stack.extensions", "shadow_stack.packs"):
            name = package
            parent = importlib.import_module(package)
            for info in sorted(
                pkgutil.iter_modules(parent.__path__, package + "."), key=lambda item: item.name
            ):
                name = info.name
                module = importlib.import_module(name)
                register = getattr(module, "register", None)
                if not callable(register):
                    raise TypeError("drop-in must define callable register()")
                register()
        name = "shadow_stack.extensions"
        plugins = importlib.metadata.entry_points(group="shadow_stack.extensions")
        for ep in sorted(plugins, key=lambda ep: (ep.name, ep.value)):
            name = ep.name
            plugin = ep.load()
            register = plugin if callable(plugin) else getattr(plugin, "register", None)
            if not callable(register):
                raise TypeError("entry point must be callable or define callable register()")
            register()
        _DISCOVERED = True  # pyright: ignore[reportConstantRedefinition]
    except BaseException as exc:
        SECTIONS.clear()
        SECTIONS.update(sections)
        COMMANDS.clear()
        COMMANDS.update(commands)
        PROPERTY_PACKS.clear()
        PROPERTY_PACKS.update(packs)
        CORE_HOOKS.clear()
        CORE_HOOKS.update(hooks)
        if isinstance(exc, Exception):
            from shadow_stack.config import ConfigError

            if isinstance(exc, ConfigError):
                raise
            raise ConfigError(f"extension {name} failed to load: {exc}") from exc
        raise
    finally:
        _DISCOVERING = False  # pyright: ignore[reportConstantRedefinition]


SECTIONS: dict[str, SectionSpec] = {}
COMMANDS: dict[str, CommandSpec] = {}
PROPERTY_PACKS: dict[str, PropertyPackSpec] = {}


def _register[T](entries: dict[str, T], name: str, spec: T) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9_-]*", name) or name in entries:
        raise ValueError(f"Invalid or duplicate registration: {name!r}")
    entries[name] = spec


def register_hook(name: str, fn: Callable[..., int]) -> None:
    if name not in ALLOWED_CORE_HOOKS or not callable(fn) or name in CORE_HOOKS:
        raise ValueError(f"Invalid or duplicate core hook: {name!r}")
    CORE_HOOKS[name] = fn


def get_hook(name: str) -> Callable[..., int] | None:
    discover_extensions()
    return CORE_HOOKS.get(name)


def register_section(spec: SectionSpec) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", spec.name):
        raise ValueError(f"Invalid section: {spec.name!r}")
    if spec.name in CORE_TABLES or spec.name in ("schema_version", "strict"):
        raise ValueError(f"Reserved section: {spec.name}")
    _register(SECTIONS, spec.name, spec)


def register_command(spec: CommandSpec) -> None:
    if spec.name in CORE_COMMANDS:
        raise ValueError(f"Reserved command: {spec.name}")
    _register(COMMANDS, spec.name, spec)


def register_property_pack(spec: PropertyPackSpec) -> None:
    _register(PROPERTY_PACKS, spec.name, spec)


def get_sections() -> Mapping[str, SectionSpec]:
    discover_extensions()
    return MappingProxyType(dict(SECTIONS))


def get_commands() -> Mapping[str, CommandSpec]:
    discover_extensions()
    return MappingProxyType(dict(COMMANDS))


def get_property_packs() -> Mapping[str, PropertyPackSpec]:
    discover_extensions()
    return MappingProxyType(dict(PROPERTY_PACKS))


@contextmanager
def isolated_registry(clear: bool = True) -> Generator[None, None, None]:
    """Restore process-wide registrations after a test, even on failure."""
    global _DISCOVERED, _DISCOVERING
    if not clear:
        discover_extensions()
    flags = _DISCOVERED, _DISCOVERING
    hooks = CORE_HOOKS.copy()
    sections, commands, packs = SECTIONS.copy(), COMMANDS.copy(), PROPERTY_PACKS.copy()
    try:
        if clear:
            SECTIONS.clear()
            COMMANDS.clear()
            PROPERTY_PACKS.clear()
            CORE_HOOKS.clear()
            _DISCOVERED = True  # pyright: ignore[reportConstantRedefinition]
        yield
    finally:
        _DISCOVERED, _DISCOVERING = flags  # pyright: ignore[reportConstantRedefinition]
        SECTIONS.clear()
        SECTIONS.update(sections)
        COMMANDS.clear()
        COMMANDS.update(commands)
        PROPERTY_PACKS.clear()
        PROPERTY_PACKS.update(packs)
        CORE_HOOKS.clear()
        CORE_HOOKS.update(hooks)
