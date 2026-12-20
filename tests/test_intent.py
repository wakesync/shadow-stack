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
    rejected = run_patch_guard(tmp_path, cfg, base=base)
    assert rejected.intent_error == "Unauthorized intent approver"
    assert rejected.intent_error in rejected.findings[0].message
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


@pytest.mark.parametrize("decoy", [True, False])
def test_monorepo_blob(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, decoy: bool) -> None:
    import hashlib

    from shadow_stack import intent

    git(tmp_path, "init", "-q")
    root = tmp_path / "app"
    root.mkdir()
    if decoy:
        (tmp_path / "oracle").write_text("wrong")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "--allow-empty", "-qm", "base")
    base = git(tmp_path, "rev-parse", "HEAD")
    (root / "oracle").write_text("correct")
    git(root, "add", ".")
    git(root, "commit", "-qm", "edit")
    head = git(root, "rev-parse", "HEAD")
    cfg = PatchGuardConfig(frozen_paths=("oracle",), intent_approvers=("alice",))
    monkeypatch.setenv(cfg.approver_env_var, "alice")
    alias = tmp_path / "alias"
    alias.symlink_to(root)
    receipt = intent.create(alias, cfg, base, head, "review", None)
    assert json.loads(receipt.read_text())["files"] == {
        "oracle": hashlib.sha256(b"correct").hexdigest()
    }
    assert intent.verify(root, cfg, base, head) == {"oracle"}


def test_git_signer_with_signature_display(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil
    import subprocess

    from shadow_stack import intent

    if not shutil.which("ssh-keygen"):
        pytest.skip("requires ssh-keygen")
    key = tmp_path / "sign"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    allowed = tmp_path / "allowed"
    allowed.write_text("alice " + key.with_suffix(".pub").read_text())
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    for option, value in [
        ("gpg.format", "ssh"),
        ("user.signingkey", str(key)),
        ("gpg.ssh.allowedSignersFile", str(allowed)),
        ("log.showSignature", "true"),
    ]:
        git(root, "config", option, value)
    git(root, "commit", "--allow-empty", "-qm", "base")
    base = git(root, "rev-parse", "HEAD")
    (root / "oracle").write_text("approved")
    git(root, "add", ".")
    git(root, "commit", "-S", "-qm", "signed")
    head = git(root, "rev-parse", "HEAD")
    cfg = PatchGuardConfig(frozen_paths=("oracle",), intent_approvers=("alice",))
    monkeypatch.delenv(cfg.approver_env_var, raising=False)
    git(root, "config", "--unset", "gpg.format")
    with pytest.raises(ValueError, match="Repository-local"):
        intent.create(root, cfg, base, head, "review", None)
    git(root, "config", "--unset", "gpg.ssh.allowedSignersFile")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "trusted.gitconfig"))
    git(root, "config", "--global", "gpg.ssh.allowedSignersFile", str(allowed))
    intent.create(root, cfg, base, head, "review", None)
    assert intent.verify(root, cfg, base, head) == {"oracle"}
    option = "gpg.ssh.allowedSignersFile"
    for overrides in [
        {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": option, "GIT_CONFIG_VALUE_0": str(allowed)},
        {"GIT_CONFIG_PARAMETERS": f"'{option}={allowed}'"},
    ]:
        with monkeypatch.context() as env:
            for name, value in overrides.items():
                env.setenv(name, value)
            with pytest.raises(ValueError, match="untrusted signing"):
                intent.verify(root, cfg, base, head)
    evil = root / "evil.cfg"
    git(root, "config", "--file", str(evil), option, str(allowed))
    git(root, "config", "--global", "include.path", str(evil))
    with pytest.raises(ValueError, match="untrusted signing"):
        intent.verify(root, cfg, base, head)
    git(root, "config", "--global", "--unset", "include.path")
    (root / "allowed_signers").write_bytes(allowed.read_bytes())
    for setting in (option, "gpg.ssh.revocationFile"):
        for value in ("allowed_signers", str(root / "allowed_signers")):
            git(root, "config", "--global", setting, value)
            with pytest.raises(ValueError, match="Untrusted SSH"):
                intent.verify(root, cfg, base, head)
        git(root, "config", "--global", "--unset", setting)
        git(root, "config", "--global", option, str(allowed))
    outside = tmp_path / "outside.cfg"
    outside.write_bytes(evil.read_bytes())
    (root / "cfg_link").symlink_to(outside)
    git(root, "config", "--global", "include.path", str(root / "cfg_link"))
    with pytest.raises(ValueError, match="untrusted signing"):
        intent.verify(root, cfg, base, head)
    git(root, "config", "--global", "--unset", "include.path")
    (root / "in_link").symlink_to(allowed)
    (tmp_path / "hop").symlink_to(root / "in_link")
    for link in (root / "in_link", tmp_path / "hop"):
        git(root, "config", "--global", option, str(link))
        with pytest.raises(ValueError, match="Untrusted SSH"):
            intent.verify(root, cfg, base, head)
    git(root, "config", "--global", option, "~/.ssh/allowed_signers")
    with monkeypatch.context() as env:
        for home in (tmp_path, root):
            (home / ".ssh").mkdir(exist_ok=True)
            (home / ".ssh/allowed_signers").write_bytes(allowed.read_bytes())
            env.setenv("HOME", str(home))
            if home == root:
                with pytest.raises(ValueError, match="Untrusted SSH"):
                    intent.verify(root, cfg, base, head)
            else:
                assert intent.verify(root, cfg, base, head) == {"oracle"}
    git(root, "config", "--global", option, str(allowed))
    git(root, "config", "--global", "gpg.ssh.program", str(root / "fake_ssh_keygen.sh"))
    with pytest.raises(ValueError, match="Untrusted signing program"):
        intent.verify(root, cfg, base, head)
    git(root, "config", "--global", "gpg.ssh.program", "ssh-keygen")
    assert intent.verify(root, cfg, base, head) == {"oracle"}
    git(root, "config", "gpg.ssh.program", "ssh-keygen")
    with pytest.raises(ValueError, match="Repository-local"):
        intent.verify(root, cfg, base, head)
