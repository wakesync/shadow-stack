"""Check all model invariants and reproduce the seeded replay fixtures."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

MODELS = {
    "review_lifecycle": (1, 100),
    "lane_lease": (2, 40),
    "gate_lifecycle": (1, 20),
    "doom_loop": (562, 20),
    "step_cache": (15, 60),
}


def quint_command(model: str, trace: Path | None) -> list[str]:
    seed, steps = MODELS[model]
    command = [
        "quint",
        "run",
        "--invariant=inv",
        f"--max-steps={steps}",
        "--max-samples=300",
        f"--seed={seed}",
        "--backend=rust",
        "--n-threads=1",
        "--verbosity=1",
    ]
    if trace is not None:
        command.extend(["--mbt", f"--out-itf={trace}"])
    return [*command, f"specs/{model}.qnt"]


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
        for model in MODELS:
            trace = Path(tmp) / f"{model}.itf.json" if model != "gate_lifecycle" else None
            subprocess.run(quint_command(model, trace), check=True)
            if trace is not None and normalized(trace) != normalized(
                Path("specs/traces") / trace.name
            ):
                raise SystemExit(f"{model}: seeded trace differs from committed fixture")
            print(
                f"{model}: invariant passed"
                + (", seeded trace matched" if trace is not None else "")
            )


if __name__ == "__main__":
    main()
