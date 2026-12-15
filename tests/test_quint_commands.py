from pathlib import Path

import pytest

from check_quint_traces import MODELS, quint_command


@pytest.mark.parametrize("model", MODELS)
def test_effective_quint_command(model: str, tmp_path: Path) -> None:
    trace = tmp_path / f"{model}.itf.json" if model != "gate_lifecycle" else None
    seed, steps = MODELS[model]
    command = quint_command(model, trace)
    assert command[:2] == ["quint", "run"]
    assert command[-1] == f"specs/{model}.qnt"
    assert {
        "--invariant=inv",
        f"--seed={seed}",
        "--max-samples=300",
        f"--max-steps={steps}",
    } <= set(command)
    if trace is not None:
        assert {"--mbt", f"--out-itf={trace}"} <= set(command)
