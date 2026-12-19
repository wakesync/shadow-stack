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
    parser: Callable[[dict[str, Any], Path], Any]
    default_factory: Callable[[], Any]


@dataclass(frozen=True)
class CommandSpec:
    """Register a named subparser. Without a handler, set func(args) on the parser."""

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
_DISCOVERED: bool = False
_DISCOVERING: bool = False


def discover_extensions() -> None:
    """Load trusted drop-ins and installed plugins once, allowing recursive reads."""
    global _DISCOVERED, _DISCOVERING
    if _DISCOVERED or _DISCOVERING:
        return
    _DISCOVERING = True  # pyright: ignore[reportConstantRedefinition]
    try:
        for package in ("shadow_stack.extensions", "shadow_stack.packs"):
            parent = importlib.import_module(package)
            for info in sorted(
                pkgutil.iter_modules(parent.__path__, package + "."), key=lambda item: item.name
            ):
                module = importlib.import_module(info.name)
                register = getattr(module, "register", None)
                if callable(register):
                    register()
        plugins = importlib.metadata.entry_points(group="shadow_stack.extensions")
        for ep in sorted(plugins, key=lambda ep: (ep.name, ep.value)):
            plugin = ep.load()
            register = plugin if callable(plugin) else getattr(plugin, "register", None)
            if callable(register):
                register()
        _DISCOVERED = True  # pyright: ignore[reportConstantRedefinition]
    finally:
        _DISCOVERING = False  # pyright: ignore[reportConstantRedefinition]


SECTIONS: dict[str, SectionSpec] = {}
COMMANDS: dict[str, CommandSpec] = {}
PROPERTY_PACKS: dict[str, PropertyPackSpec] = {}


def _register[T](entries: dict[str, T], name: str, spec: T) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9_-]*", name) or name in entries:
        raise ValueError(f"Invalid or duplicate registration: {name!r}")
    entries[name] = spec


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
    flags = _DISCOVERED, _DISCOVERING
    sections, commands, packs = SECTIONS.copy(), COMMANDS.copy(), PROPERTY_PACKS.copy()
    try:
        if clear:
            SECTIONS.clear()
            COMMANDS.clear()
            PROPERTY_PACKS.clear()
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
