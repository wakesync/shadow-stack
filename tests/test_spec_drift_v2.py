import subprocess
from pathlib import Path

import pytest

from shadow_stack.cli import main


def test_squash(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=test", "-c", "user.email=test@example.org", *args],
            cwd=tmp_path,
            text=True,
        ).strip()

    git("init", "-b", "main")
    cfg = tmp_path / "shadow-stack.toml"
    cfg.write_text(
        '[spec_drift]\nbase_ref="main"\nrequire_anchor_on_base=true\n[gates.a]\ncommands=[["true"]]'
    )
    git("add", ".")
    git("commit", "-m", "base")
    git("switch", "-c", "feature")
    (tmp_path / "code.py").write_text("x=1")
    git("add", ".")
    git("commit", "-m", "code")
    anchor = git("rev-parse", "HEAD")
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    header = f"// covered_files: **/*.py\n// last_checked_sha: {anchor}"
    spec.write_text(header)
    git("add", ".")
    git("commit", "-m", "spec")
    cmd = ["--root", str(tmp_path), "drift"]
    for span in ("main..feature", "main...feature"):
        assert main([*cmd, "--pr-range", span]) == 1
        out = capsys.readouterr()
        assert "anchor-not-on-base" in out.out + out.err
    git("switch", "main")
    git("merge", "--squash", "feature")
    git("commit", "-m", "squash")
    assert main([*cmd, "remap", "specs/a.dfy"]) == 0
    assert git("rev-parse", "HEAD") in capsys.readouterr().out
    assert spec.read_text() == header and not git("status", "--porcelain")
    assert main([*cmd, "remap", "../outside"]) == 1
    for span in ("missing..HEAD", "main..missing"):
        assert main([*cmd, "--pr-range", span]) == 1
    spec.write_text(header.replace(anchor, git("rev-parse", "HEAD")))
    assert main(cmd) == 0
    cfg.write_text(cfg.read_text().replace("main", "missing"))
    assert main(cmd) == 1
    cfg.write_text(cfg.read_text().replace("missing", "main"))
    spec.write_text(header.replace(anchor, "deadbeef"))
    assert main(cmd) == 1
