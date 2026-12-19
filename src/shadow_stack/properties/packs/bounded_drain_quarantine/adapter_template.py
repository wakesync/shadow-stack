"""Bind transition to your system, returning observed integer state fields."""

from pathlib import Path

from shadow_stack.properties.harness import main
from shadow_stack.properties.reference import bounded_drain_quarantine as transition

if __name__ == "__main__":
    raise SystemExit(
        main("bounded_drain_quarantine", transition, Path(__file__).with_name("pack.toml"))
    )
