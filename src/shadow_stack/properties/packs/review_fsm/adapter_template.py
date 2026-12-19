"""Bind transition to your system, returning observed integer state fields."""

from pathlib import Path

from shadow_stack.properties.harness import main
from shadow_stack.properties.reference import review_fsm as transition

if __name__ == "__main__":
    raise SystemExit(main("review_fsm", transition, Path(__file__).with_name("pack.toml")))
