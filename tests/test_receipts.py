import json
import sys
from pathlib import Path

import pytest

from shadow_stack.cli import main
from shadow_stack.config import load_config
from shadow_stack.receipts import publish, verify_receipt
from shadow_stack.runner import run_gates


def test_receipts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        f'[project]\nname="test"\n[gates.x]\ncommands=[["{sys.executable}","-c","pass"]]\ninputs=["*.txt"]\n'
    )
    cfg = load_config(tmp_path)
    assert verify_receipt({"schema_version": 1}) == (False, ["unbound"])
    path = run_gates(cfg, ["x"]).receipt_path
    assert not verify_receipt(path, require_clean=False)[0]
    assert verify_receipt(path, False, require_clean=False)[0]
    with pytest.raises(FileExistsError):
        publish(path, {}, immutable=True)
    data = json.loads(path.read_text())
    data["project"] = "changed"
    assert "receipt digest mismatch" in verify_receipt(data, False, require_clean=False)[1]
    for year in ("2099", "2001"):
        assert (
            main(
                [
                    "--root",
                    str(tmp_path),
                    "waive",
                    "x",
                    "--reason",
                    "maintenance",
                    "--expires",
                    year + "-01-01T00:00:00Z",
                ]
            )
            == 0
        )
        run = run_gates(cfg)
        assert "maintenance" in capsys.readouterr().out
        assert not run.gates[0]["cache_hit"]
        assert json.loads(run.receipt_path.read_text())["waivers"][0]["gate"] == "x"
        if year == "2001":
            assert not run.ok
            assert "expired waiver" in verify_receipt(run.receipt_path)[1]
        else:
            assert run.gates[0]["status"] == "WAIVED"
