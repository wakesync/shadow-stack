"""Drop in a module defining register() -> None.

No central list is needed, so parallel Wave 2/3 lanes can add modules independently.
"""


def register() -> None:
    """Registration belongs to individual pack modules."""
