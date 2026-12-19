from pathlib import Path

import pytest

from shadow_stack import registry
from shadow_stack.cli import main
from shadow_stack.extensions.drift_contracts import register


def test_registration() -> None:
    with registry.isolated_registry():
        register()
        assert registry.get_hook("drift.remap")
        assert registry.get_hook("drift.pr_range")
        assert "contract" in registry.get_commands()
        assert "contracts" in registry.get_sections()


@pytest.mark.parametrize(
    "setting",
    [
        'languages=["unknown"]',
        "globs=[]",
        'lock_file="../outside"',
        'globs={lean=[""]}',
        'require_postcondition=["../bad"]',
        "unknown=true",
    ],
)
def test_invalid_config(tmp_path: Path, setting: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        "[contracts]\n" + setting + '\n[gates.a]\ncommands=[["true"]]'
    )
    assert main(["--root", str(tmp_path), "contract", "lock"]) == 1


def test_lock_integrity(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "shadow-stack.toml").write_text(
        '[contracts]\nglobs={quint=["custom/**/*.qnt"]}\n[gates.a]\ncommands=[["true"]]'
    )
    (root / "custom").mkdir()
    source = root / "custom/test.qnt"
    source.write_text("module M { temporal ok = always(x) /* val invFake = false */ }")
    cmd = ["--root", str(root), "contract"]
    (root / "verify").symlink_to(tmp_path, target_is_directory=True)
    assert main([*cmd, "lock"]) == 1
    assert not (tmp_path / "contracts.lock").exists()
    (root / "verify").unlink()
    assert main([*cmd, "lock"]) == 0
    lock = root / "verify/contracts.lock"
    data = lock.read_bytes()
    assert b"always" in data and b"invFake" not in data and data.endswith(b"\n")
    assert main([*cmd, "lock"]) == 0 and data == lock.read_bytes()
    lock.write_text("{")
    assert main([*cmd, "check"]) == 1


@pytest.mark.parametrize(
    ("suffix", "source", "old", "new"),
    [
        ("dfy", "method M() ensures true { assert true; }", "ensures true", ""),
        ("qnt", "module A { val invSafe = x and y // val invFake = true\n}", " and y", ""),
        ("lean", "/- /- theorem fake -/ -/ theorem t : True := by trivial", "True", "False"),
        ("rs", "proof fn f() requires x > 1, ensures x > 0, { assert(true); }", "> 1", ">= 0"),
        ("rs", "spec fn f() ensures x > 0 { true }", "> 0", ">= 0"),
    ],
)
def test_lock(tmp_path: Path, suffix: str, source: str, old: str, new: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[contracts]\nlanguages=["dafny","lean","verus","quint"]\n[gates.a]\ncommands=[["true"]]'
    )
    folder = tmp_path / "specs"
    folder.mkdir()
    path = folder / f"a.{suffix}"
    path.write_text(source)
    cmd = ["--root", str(tmp_path), "contract"]
    assert main([*cmd, "check"]) == 1
    assert main([*cmd, "lock"]) == 0
    path.write_text(
        source.replace("trivial", "exact True.intro")
        .replace("assert true", "assert false")
        .replace("assert(true)", "assert(false)")
        .replace("{ true }", "{ false }")
    )
    assert main([*cmd, "check"]) == 0
    path.write_text(source.replace(old, new))
    assert main([*cmd, "check"]) == 1


def test_postcondition(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[contracts]\nrequire_postcondition=["specs/**/*.dfy"]\n[gates.a]\ncommands=[["true"]]'
    )
    cmd = ["--root", str(tmp_path), "contract"]
    assert main([*cmd, "lock"]) == 0
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a.dfy").write_text('method Missing() { print "ensures true"; }')
    assert main([*cmd, "check"]) == 1
