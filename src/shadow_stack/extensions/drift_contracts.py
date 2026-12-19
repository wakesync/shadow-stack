"""Drift history and statement-lock commands."""

from functools import partial
from typing import Any

from shadow_stack import contract_lock, registry, spec_drift


def _parser(name: str, sub: Any) -> None:
    parser = sub.add_parser(name, help="Lock or check formal contract statements")
    parser.add_argument("operation", choices=("lock", "check"))


def register() -> None:
    registry.register_hook("drift.pr_range", spec_drift.pr_range)
    registry.register_hook("drift.remap", spec_drift.remap)
    registry.register_section(
        registry.SectionSpec("contracts", contract_lock.parse, contract_lock.Contracts)
    )
    for name in ("contract", "contracts"):
        registry.register_command(
            registry.CommandSpec(name, partial(_parser, name), contract_lock.run)
        )
