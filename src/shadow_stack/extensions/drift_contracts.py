"""Drift history and statement-lock commands."""

from typing import Any

from shadow_stack import contract_lock, registry, spec_drift


def _parser(sub: Any) -> None:
    parser = sub.add_parser("contract", help="Lock or check formal contract statements")
    parser.add_argument("operation", choices=("lock", "check"))


def register() -> None:
    registry.register_hook("drift.pr_range", spec_drift.pr_range)
    registry.register_hook("drift.remap", spec_drift.remap)
    registry.register_section(
        registry.SectionSpec("contracts", contract_lock.parse, contract_lock.Contracts)
    )
    registry.register_command(registry.CommandSpec("contract", _parser, contract_lock.run))
