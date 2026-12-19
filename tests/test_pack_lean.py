import subprocess
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.extensions import proof_packs as tools
from shadow_stack.packs import lean


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list[list[str]]]:
    for name, text in {
        "lean-toolchain": "leanprover/lean4:v4.20.0",
        "lake-manifest.json": "{}",
        "Proofs.lean": "import Proofs.A\n-- import Proofs.Hidden",
        "Proofs/A.lean": '/- sorry /- admit -/ native_decide -/\ndef sorry_count := "sorry"\ntheorem t : True := by trivial',
        "Proofs/Hidden.lean": "theorem h : True := by trivial",
        "verify/lean_claims.toml": '[[claims]]\nname="t"\nmodule="Proofs.A"',
    }.items():
        p = tmp_path / name
        p.parent.mkdir(exist_ok=True)
        p.write_text(text)
    calls: list[list[str]] = []

    def fake(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd[5:])
        return subprocess.CompletedProcess(
            cmd, 0, (Path(__file__).parent / "fixtures/lean_pack/output.txt").read_text(), ""
        )

    monkeypatch.setattr(tools.subprocess, "run", fake)
    monkeypatch.setattr(lean.shutil, "which", dict[str, str]().get)
    return tmp_path, calls


@pytest.mark.parametrize("bad", ["sorry", "admit", "native_decide", "axiom evil : False"])
def test_ban(project: tuple[Path, list[list[str]]], bad: str):
    root, _ = project
    (root / "Proofs.lean").write_text("import Proofs.A\ntheorem t : False := by " + bad)
    assert lean.check(root, lean.defaults())["findings"]


def test_scope(project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch):
    root, calls = project
    c = lean.defaults()
    c["mode"] = "fast"
    r = lean.check(root, c)
    assert (
        not r["findings"]
        and r["excluded"] == ["Proofs/Hidden.lean"]
        and ["lake", "clean"] not in calls
    )
    c.update(mode="full", require_kernel_replay=True)
    assert lean.check(root, c)["findings"]
    monkeypatch.setattr(lean.shutil, "which", {"lean4checker": "lean4checker"}.get)
    assert not lean.check(root, c)["findings"]
    assert ["lake", "clean"] in calls and any("lean4checker" in a for a in calls)
    (root / "Proofs.lean").write_text("-- import Proofs.A")
    assert "unreachable-claimed-file" in str(lean.check(root, c)["findings"])


@pytest.mark.parametrize("file", ["lean-toolchain", "lake-manifest.json"])
def test_missing(project: tuple[Path, list[list[str]]], file: str):
    root, _ = project
    (root / file).unlink()
    assert lean.check(root, lean.defaults())["findings"]


@pytest.mark.parametrize(
    "output",
    [
        "'t' depends on axioms: [evil]",
        "'t' depends on axioms: [sorryAx]",
        "garbage",
        "timeout",
        "crash",
    ],
)
def test_output(
    project: tuple[Path, list[list[str]]], output: str, monkeypatch: pytest.MonkeyPatch
):
    def fake(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if output == "timeout":
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, int(output == "crash"), output, "")

    monkeypatch.setattr(tools.subprocess, "run", fake)
    assert lean.check(project[0], lean.defaults())["findings"]


@pytest.mark.parametrize(
    "bad",
    [
        {"other": 1},
        {"max_jobs": False},
        {"max_memory_mb": 0},
        {"manifest_file": "../x"},
        {"timeout_seconds": float("inf")},
    ],
)
def test_config(tmp_path: Path, bad: dict[str, Any]):
    with pytest.raises(ValueError):
        lean.parse(bad, tmp_path)
