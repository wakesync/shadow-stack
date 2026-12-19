"""Extension contracts. Register trusted modules before loading config or building the CLI."""

import argparse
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
SECTIONS: dict[str, SectionSpec] = {}
COMMANDS: dict[str, CommandSpec] = {}
PROPERTY_PACKS: dict[str, PropertyPackSpec] = {}


def _register[T](entries: dict[str, T], name: str, spec: T) -> None:
    if not name.strip() or name in entries:
        raise ValueError(f"Invalid or duplicate registration: {name!r}")
    entries[name] = spec


def register_section(spec: SectionSpec) -> None:
    if spec.name in CORE_TABLES or spec.name in ("schema_version", "strict"):
        raise ValueError(f"Reserved section: {spec.name}")
    _register(SECTIONS, spec.name, spec)


def register_command(spec: CommandSpec) -> None:
    _register(COMMANDS, spec.name, spec)


def register_property_pack(spec: PropertyPackSpec) -> None:
    _register(PROPERTY_PACKS, spec.name, spec)


def get_sections() -> Mapping[str, SectionSpec]:
    return MappingProxyType(SECTIONS)


def get_commands() -> Mapping[str, CommandSpec]:
    return MappingProxyType(COMMANDS)


def get_property_packs() -> Mapping[str, PropertyPackSpec]:
    return MappingProxyType(PROPERTY_PACKS)


@contextmanager
def isolated_registry() -> Generator[None, None, None]:
    """Restore process-wide registrations after a test, even on failure."""
    sections, commands, packs = SECTIONS.copy(), COMMANDS.copy(), PROPERTY_PACKS.copy()
    try:
        yield
    finally:
        SECTIONS.clear()
        SECTIONS.update(sections)
        COMMANDS.clear()
        COMMANDS.update(commands)
        PROPERTY_PACKS.clear()
        PROPERTY_PACKS.update(packs)
