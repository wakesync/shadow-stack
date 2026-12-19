import shutil
import subprocess
from pathlib import Path

import pytest

from shadow_stack.config import ConfigError
from shadow_stack.packs import rust
from shadow_stack.replay import _verdict  # pyright: ignore[reportPrivateUsage]

F = Path(__file__).parent / "fixtures/rust_pack"
T = F.parents[2] / "templates/rust-itf-adapter"


def test_outputs():
    for tool in ("test", "clippy", "verus", "kani", "dst"):
        text = (F / ("dst.json" if tool == "dst" else tool + ".txt")).read_text()
        assert rust.validate(tool, text) > 0
        with pytest.raises(ValueError):
            rust.validate(tool, text, 1)
        for bad in {
            "test": [
                text.splitlines()[0],
                text.replace("0 failed", "1 failed"),
                text + "test result: bad",
            ],
            "clippy": ["warning: suspicious"],
            "verus": [
                text.replace("2 verified", "0 verified"),
                text.replace("0 errors", "1 errors"),
            ],
            "kani": [
                "0 harnesses",
                text.replace("SUCCESSFUL", "FAILED", 1),
                text.replace("2 total", "3 total"),
            ],
            "dst": [
                text.replace("42", "NaN"),
                text.replace("PASS", "FAIL"),
                text.replace(":2", ":0"),
                text.replace("42", "0"),
            ],
        }[tool] + [""]:
            with pytest.raises(ValueError):
                rust.validate(tool, bad)


@pytest.mark.parametrize(
    "code",
    [
        "assume(false)",
        "admit ()",
        "#[verifier::external_body]",
        "#[ verifier \n :: external ]",
        "kani :: assume ((false))",
        "#[kani::unwind(0)]",
    ],
)
def test_scan(code: str):
    tool = "kani" if "kani" in code else "verus"
    with pytest.raises(ValueError):
        rust.scan(tool, code)
    rust.scan(tool, f'/* /* nested */ {code} */ "{code}" r##"{code}"## // admit()')


def test_matrix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    cfg = rust.parse({"features": ["fast,io"], "no_default_features": True}, tmp_path)
    with pytest.raises(ValueError):
        rust.check(tmp_path, cfg, "test", "logs")
    (tmp_path / "Cargo.toml").touch()
    logs = tmp_path / "logs"
    logs.mkdir()
    for i in range(3):
        with pytest.raises(OSError):
            rust.check(tmp_path, cfg, "test", "logs")
        shutil.copy(F / "test.txt", logs / f"test-{i}.txt")
    assert rust.check(tmp_path, cfg, "test", "logs") == [2, 2, 2]
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path.parent / "shared"))
    with pytest.raises(ValueError):
        rust.check(tmp_path, cfg, "test", "logs")
    for raw in (
        {"timeout": float("nan")},
        {"timeout": 0},
        {"args": ["--cheat"]},
        {"features": ["--foo"]},
        {"entry": "../x.rs"},
    ):
        with pytest.raises(ConfigError):
            rust.parse(raw, tmp_path)


def test_template():
    for f in ("Cargo.toml", "README.md", "src/lib.rs", "src/main.rs"):
        assert (T / f).is_file()
    for key in ("ss_verdict", "phase", "mutant", "trace", "step", "timed_out", "killed_by"):
        assert key in (T / "src/main.rs").read_text()


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
def test_adapter(tmp_path: Path):
    shutil.copytree(T, tmp_path, dirs_exist_ok=True)
    p = subprocess.run(["cargo", "test", "--offline"], cwd=tmp_path, capture_output=True, text=True)
    if p.returncode and "offline" in p.stderr:
        pytest.skip("uncached dependencies")
    p.check_returncode()
    (tmp_path / "t").write_text('{"states":[{"count":1}]}')
    import os

    for name, rc in [("baseline", 0), ("increment", 1), ("bad", 127)]:
        p = subprocess.run(
            ["cargo", "run", "--offline", "--quiet", "--", "t"],
            env=dict(os.environ, REPLAY_MUTANT=name),
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        assert p.returncode == rc
        assert _verdict(p.stdout, name, tmp_path, "t")["phase"] == (
            "setup" if rc == 127 else "verdict"
        )


def test_incomplete_evidence():
    kani = (F / "kani.txt").read_text()
    receipt = (F / "dst.json").read_text()
    assert rust.validate("dst", receipt * 2) == 2
    for tool, text in [
        ("kani", kani.replace("SUCCESSFUL", "UNDETERMINED", 1)),
        ("kani", kani.replace("Checking harness b...", "")),
        ("dst", receipt.replace("42", "1e999")),
        ("dst", receipt + "{"),
        ("dst", "[]"),
        ("dst", receipt.replace('"seed"', '"failed_invariants":["balance"],"seed"')),
        ("test", "running 1 test\nrunning 1 test\n" + (F / "test.txt").read_text().splitlines()[1]),
        ("clippy", "warning: unused\nFinished dev profile"),
    ]:
        with pytest.raises(ValueError):
            rust.validate(tool, text)


def test_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    root = tmp_path / "repo"
    root.mkdir()
    external = tmp_path / "Cargo.toml"
    external.touch()
    manifest = root / "Cargo.toml"
    manifest.symlink_to(external)
    with pytest.raises(ValueError):
        rust.check(root, rust.Policy(), "test", "logs")
    manifest.unlink()
    manifest.touch()
    (root / "target").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        rust.check(root, rust.Policy(), "test", "logs")
