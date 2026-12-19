import os
import pwd
import subprocess
from pathlib import Path

import pytest

from shadow_stack.config import PatchGuardConfig
from shadow_stack.patch_guard import run_patch_guard
from shadow_stack.scaffold import run_doctor


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
        cwd=root,
        text=True,
    ).strip()


@pytest.mark.parametrize(
    "path,edit,kind",
    [
        ("specs/a.qnt", "SHA", "mechanical_header"),
        ("specs/a.qnt", "OFF", "substantive"),
        ("specs/a.qnt", "BODY", "substantive"),
        ("verify/contracts.lock", "append", "substantive"),
        ("verify/mutation_targets.toml", "append", "registry_append"),
        ("verify/mutation_targets.toml", "replace", "substantive"),
        ("verify/mutation_targets.toml", "delete", "substantive"),
        ("verify/mutation_targets.toml", "bad", "substantive"),
    ],
)
def test_classify(tmp_path: Path, path: str, edit: str, kind: str) -> None:
    git(tmp_path, "init", "-q")
    file = tmp_path / path
    file.parent.mkdir()
    spec = path.endswith(".qnt")
    old = (
        "// covered_files: src/a\n// last_checked_sha: " + "0" * 40 + "\nval x = true\n"
        if spec
        else "a=1\n"
    )
    file.write_text(old)
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    base = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "commit", "--allow-empty", "-qm", "off")
    if spec:
        new = old.replace(
            "0" * 40, git(tmp_path, "rev-parse", "HEAD") if edit == "OFF" else base
        ) + (" " if edit == "BODY" else "")
    else:
        new = {"append": old + "b=2\n", "replace": "a=2\n", "delete": "", "bad": old + "["}[edit]
    file.write_text(new)
    cfg = PatchGuardConfig(frozen_paths=("**",), append_only_registries=("verify/**",))
    for _ in range(2):
        report = run_patch_guard(tmp_path, cfg, base=base)
        assert report.classifications == {path: kind}
        assert report.ok == (kind != "substantive")
        git(tmp_path, "commit", "-qam", "edit", "--allow-empty")


def test_lane(tmp_path: Path) -> None:
    config = tmp_path / "shadow-stack.toml"
    config.write_text('[patch_guard]\nfrozen_paths=["oracle"]\n')
    file = tmp_path / "oracle"
    file.touch()
    assert not run_doctor(tmp_path).warnings
    config.write_text(
        config.read_text() + f'[sandbox]\nlane_user="{pwd.getpwuid(os.getuid()).pw_name}"\n'
    )
    assert any("writable" in w for w in run_doctor(tmp_path).warnings)
    if os.getuid():
        file.chmod(0o400)
        assert not run_doctor(tmp_path).warnings
