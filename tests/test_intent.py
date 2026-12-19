import json
from pathlib import Path

import pytest

from shadow_stack.cli import main
from shadow_stack.config import PatchGuardConfig, load_config
from shadow_stack.patch_guard import run_patch_guard
from test_patch_guard_v2 import git


def test_binding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    git(tmp_path, "init", "-q")
    (tmp_path / "shadow-stack.toml").write_text(
        '[patch_guard]\nfrozen_paths=["oracle"]\nintent_approvers=["alice"]\n'
    )
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    base = git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / "oracle").write_text("test")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "oracle")
    head = git(tmp_path, "rev-parse", "HEAD")

    def cli(*args: str) -> int:
        return main(["--root", str(tmp_path), "verifier-intent", *args, "--base", base])

    cfg = load_config(tmp_path).patch_guard
    env = "SHADOW_STACK_INTENT_APPROVER"
    monkeypatch.setenv(env, "bob")
    assert cli("create", "--reason", "review") != 0
    monkeypatch.setenv(env, "alice")
    assert cli("create", "--reason", "review") == 0
    assert cli("verify", "--json") == 0
    assert run_patch_guard(tmp_path, cfg, base=base).ok
    assert not run_patch_guard(tmp_path, PatchGuardConfig(frozen_paths=("oracle",)), base=base).ok
    monkeypatch.delenv(env)
    assert not run_patch_guard(tmp_path, cfg, base=base).ok
    monkeypatch.setenv(env, "alice")
    file = tmp_path / cfg.intent_dir / f"{head}.json"
    original = file.read_text()
    copy = file.rename(tmp_path / "copy.json")
    file.symlink_to(copy)
    assert cli("verify") != 0
    file.unlink()
    copy.rename(file)
    assert cli("classify", "--json") == 0
    for changes in [
        {"files": {"oracle": "0" * 64}},
        {"extra": True},
        {"schema_version": True},
        {"approver_source": "git-signer"},
    ]:
        file.write_text(json.dumps({**json.loads(original), **changes}))
        assert not run_patch_guard(tmp_path, cfg, base=base).ok
    file.write_text(original)
    (tmp_path / "oracle").write_text("changed")
    assert not run_patch_guard(tmp_path, cfg, base=base).ok
    git(tmp_path, "commit", "-qam", "move")
    assert cli("verify", "--head", head) != 0
    assert not run_patch_guard(tmp_path, cfg, base=base).ok
