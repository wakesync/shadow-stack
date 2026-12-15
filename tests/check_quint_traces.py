"""Check all model invariants and reproduce the seeded replay fixtures."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any


def normalized(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    for field in ("description", "timestamp"):
        data["#meta"].pop(field, None)
    return data


def main() -> None:
    version = subprocess.check_output(["quint", "--version"], text=True).strip()
    if version != "0.33.1":
        raise SystemExit(f"Expected Quint 0.33.1, got {version}")
    with TemporaryDirectory() as tmp:
        for model, seed in (("gate_lifecycle", 1), ("doom_loop", 562), ("step_cache", 15)):
            command = [
                "quint",
                "run",
                "--invariant=inv",
                f"--max-steps={60 if model == 'step_cache' else 20}",
                "--max-samples=300",
                f"--seed={seed}",
                "--backend=rust",
                "--n-threads=1",
                "--verbosity=1",
            ]
            trace = Path(tmp) / f"{model}.itf.json"
            compare = model != "gate_lifecycle"
            if compare:
                command.extend(["--mbt", f"--out-itf={trace}"])
            subprocess.run([*command, f"specs/{model}.qnt"], check=True)
            if compare and normalized(trace) != normalized(Path("specs/traces") / trace.name):
                raise SystemExit(f"{model}: seeded trace differs from committed fixture")
            print(f"{model}: invariant passed" + (", seeded trace matched" if compare else ""))


if __name__ == "__main__":
    main()
