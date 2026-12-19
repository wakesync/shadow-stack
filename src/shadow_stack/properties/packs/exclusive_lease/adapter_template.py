"""Bind transition to your system, returning observed integer state fields."""

from pathlib import Path

from shadow_stack.properties.harness import main
from shadow_stack.properties.reference import exclusive_lease as transition

if __name__ == "__main__":
    raise SystemExit(main("exclusive_lease", transition, Path(__file__).with_name("pack.toml")))
