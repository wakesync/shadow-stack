import subprocess
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.extensions import proof_packs as tools
from shadow_stack.packs import dafny


@pytest.mark.parametrize(
    "case", ["audit", "count", "unknown", "timeout", "drift", "pass", "garbage"]
)
def test_solver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str):
    p = tmp_path / "specs/a.dfy"
    p.parent.mkdir()
    p.write_text(
        "lemma L() { assume {:axiom} false; }" if case == "audit" else "lemma L() {} // method M()"
    )
    calls: list[list[str]] = []

    def fake(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        text = (Path(__file__).parent / "fixtures/dafny_pack/output.txt").read_text()
        if "audit" in cmd:
            text = (
                "warning: assumption"
                if case == "audit"
                else "Dafny auditor completed with 0 findings"
            )
        elif case == "timeout":
            raise subprocess.TimeoutExpired(cmd, 1)
        elif case == "count":
            text = text.replace("1 verified", "0 verified")
        elif case in ("unknown", "garbage") or (case == "drift" and "/randomSeed:2" in cmd):
            text = case
        return subprocess.CompletedProcess(cmd, 0, text, "")

    monkeypatch.setattr(tools.subprocess, "run", fake)
    c = dafny.defaults()
    c.update(run_static_precheck=False, stability_reruns=2)
    r = dafny.check(tmp_path, c)
    assert bool(r["findings"]) == (case != "pass")
    assert any("audit" in cmd for cmd in calls)
    assert ("stability-drift" in str(r)) == (case == "drift")


@pytest.mark.parametrize(
    "bad",
    [
        {"other": 1},
        {"resource_limit": True},
        {"resource_limit": 0},
        {"stability_reruns": -1},
        {"spec_globs": ["../x"]},
    ],
)
def test_config(tmp_path: Path, bad: dict[str, Any]):
    with pytest.raises(ValueError):
        dafny.parse(bad, tmp_path)
