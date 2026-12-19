import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.attest import attest, git, identity
from shadow_stack.cli import main


def test_mixed() -> None:
    with pytest.raises(ValueError, match="MIXED_MODEL_REVIEW"):
        identity(json.loads(Path("tests/fixtures/review/mixed.json").read_text()))


def test_receipt(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.name", "test")
    git(tmp_path, "config", "user.email", "test@example.com")
    git(tmp_path, "commit", "--allow-empty", "-qm", "base")
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a").touch()
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "head")
    head = git(tmp_path, "rev-parse", "HEAD")
    r: dict[str, Any] = dict(
        head_sha=head,
        base="HEAD^",
        scope_mode="FULL_DIFF",
        turns=[dict(model="opus", provider="claude")],
        requested_model="opus",
        verdict="PASS",
        findings=[],
        files_reviewed=["specs/a"],
    )
    assert attest(tmp_path, r) == "anthropic"
    for sha in [head[:8], "a" * 40]:
        with pytest.raises((ValueError, subprocess.CalledProcessError)):
            attest(tmp_path, dict(r, head_sha=sha))
    with pytest.raises(ValueError, match="PARTIAL_SCOPE_REVIEW"):
        attest(tmp_path, dict(r, files_reviewed=[]))
    for builder in [True, False]:
        with pytest.raises(
            ValueError, match="builder_model_drift" if builder else "LABEL_MODEL_DRIFT"
        ):
            attest(tmp_path, dict(r, requested_model="other"), builder=builder)
    with pytest.raises(ValueError, match="UNKNOWN_IDENTITY"):
        identity(dict(r, fallback=True))
    (tmp_path / "shadow-stack.toml").write_text('[gates.test]\ncommands=[["true"]]\n')
    args = ["--root", str(tmp_path), "review"]
    assert (
        main(
            [
                *args,
                "init",
                "slice",
                "--kind",
                "product",
                "--head",
                head,
            ]
        )
        == 0
    )
    assert main([*args, "check-spawn", "slice", "MERGE"]) == 3
    path = tmp_path / "r.json"
    r["turns"][0]["provider"] = "google"
    path.write_text(json.dumps(r))
    assert main([*args, "record", "--builder", "--receipt", str(path)]) == 0
    for provider in ("claude", "codex"):
        r["turns"][0]["provider"] = provider
        path.write_text(json.dumps(r))
        assert main([*args, "record", "--receipt", str(path)]) == 0
    assert main([*args, "check-spawn", "slice", "CI_GREEN", "--apply"]) == 0
    assert main([*args, "verify", "slice"]) == 0


def test_author_only_is_not_independent() -> None:
    from shadow_stack.doom_loop import select_next_reviewer_family

    assert select_next_reviewer_family(("OpenAI",), author_family="openai") is None
