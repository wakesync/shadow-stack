#!/usr/bin/env python3
"""Production receipt log-trace invariant checker.

Verifies every emitted .runs/gates/receipt-*.json satisfies Shadow Stack's
fail-closed receipt contract (expected_targets, typed verdicts, tree_clean).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, cast

from shadow_stack.receipts import verify_integrity


def main(argv: list[str]) -> int:
    if not argv:
        return 0
    errors: list[str] = []
    for raw in argv:
        path = Path(raw)
        try:
            data: Any = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{raw}: unreadable JSON ({exc})")
            continue
        if not isinstance(data, dict):
            errors.append(f"{raw}: root is not a JSON object")
            continue
        ok, errs = verify_integrity(cast(dict[str, Any], data))
        if not ok:
            for err in errs:
                errors.append(f"{raw}: {err}")

    if errors:
        for line in errors:
            print(line, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
