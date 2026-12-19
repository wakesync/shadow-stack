import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from shadow_stack import structural as s
from shadow_stack.config import ConfigError

GATE: s.Table = {"name": "quality", "engine": "ast-grep", "rules": "rules"}
FROZEN = ("rules/**",)
RULE = {
    "id": "echo",
    "message": "constant",
    "note": "assert a result",
    "rule": {"pattern": "expect(true).toBe(true)"},
}


def write(root: Path, data: s.Table) -> None:
    (root / "rules").mkdir(exist_ok=True)
    (root / "rules/test.yml").write_text(json.dumps(data))


@pytest.mark.parametrize("engine", ["ast-grep", "opengrep"])
def test_recorded(tmp_path: Path, engine: str) -> None:
    hit = {"ruleId": "echo", "text": "expect(true).toBe(true)"}
    output = json.dumps(hit)
    rule: s.Table = RULE.copy()
    if engine == "opengrep":
        rule = {"rules": [RULE]}
        output = json.dumps({"results": [{"check_id": "echo", "extra": {"lines": hit["text"]}}]})
    write(tmp_path, rule)
    with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1, output, "")):
        report = s.check(tmp_path, GATE | {"engine": engine}, FROZEN)
    assert not report["ok"] and len(report["violations"]) == 1 and report["matches"] == {"echo": 1}


def test_unmatched_and_ratchet(tmp_path: Path) -> None:
    write(tmp_path, RULE | {"severity": "info"})
    with patch.object(s, "execute", return_value=[]):
        assert not s.check(tmp_path, GATE, FROZEN)["ok"]
        assert s.check(tmp_path, GATE | {"allow_unmatched": True}, FROZEN)["ok"]
    with patch.object(s, "execute", return_value=[{"ruleId": "echo"}] * 2):
        report = s.check(tmp_path, GATE, FROZEN)
        assert report["ok"] and report["suppressions"] == {"echo": 2}


@pytest.mark.parametrize("key", ["message", "note"])
def test_prompt(tmp_path: Path, key: str) -> None:
    write(tmp_path, {k: v for k, v in RULE.items() if k != key})
    with pytest.raises(ConfigError, match="message and note"):
        s.check(tmp_path, GATE, FROZEN)


def test_freeze(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[[structural]]\nname="q"\nengine="ast-grep"\nrules="rules"'
    )
    with pytest.raises(ConfigError, match="frozen_paths"):
        s.check(tmp_path, GATE, ())


def test_native(tmp_path: Path) -> None:
    write(tmp_path, RULE)
    (tmp_path / "sgconfig.yml").write_text("customLanguages: {example: parser.so}")
    with pytest.raises(ConfigError, match="native"):
        s.check(tmp_path, GATE, FROZEN)
    assert (
        s.ruleset(
            tmp_path, s.validate(GATE | {"trusted_grammars": True}, tmp_path, FROZEN), FROZEN
        )[1]["echo"]
        == RULE
    )


ROOT = Path(__file__).resolve().parents[1]
PACK = GATE | {"rules": "rules/anti-cheat"}


def test_digest() -> None:
    gate = s.validate(PACK, ROOT, FROZEN)
    digest, rules = s.ruleset(ROOT, gate, FROZEN)
    assert len(rules) == 21 and len(digest) == 64 and digest == s.ruleset(ROOT, gate, FROZEN)[0]


@pytest.mark.skipif(shutil.which("ast-grep") is None, reason="optional ast-grep executable")
def test_live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    (tmp_path / "sgconfig.yml").write_text('ruleDirs: []\nlanguageGlobs: {rust: ["*.py"]}')
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "rules/anti-cheat", repo / "rules")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / ".ignore").write_text("bad.py\n")
    (repo / ".gitignore").write_text("bad.rs\n")
    hidden = repo / ".cheat"
    hidden.mkdir()
    fixtures = ROOT / "tests/fixtures/structural"
    for ext in ["ts", "js", "tsx"]:
        (hidden / f"bad.test.{ext}").write_text(
            "\n".join(json.loads((fixtures / "web.json").read_text()))
        )
    for ext in ["py", "rs"]:
        shutil.copyfile(fixtures / f"bad.{ext}.txt", repo / f"bad.{ext}")
    report = s.check(repo, GATE, FROZEN)
    assert not report["unmatched"]
    assert len(report["violations"]) == 63
    assert list(report["suppressions"].values()) == [6] * 5
    for language in ["javascript", "typescript", "tsx"]:
        assert report["matches"][language + "-unticketed-skip"] == 10
        assert report["matches"][language + "-empty-test"] == 2
        assert report["matches"][language + "-constant-expect"] == 3
    assert report["matches"]["python-unticketed-skip"] == 6
    assert report["matches"]["rust-unticketed-ignore"] == 2
    assert not any(
        "QA-123" in h["text"] and h["file"] in {"bad.py", "bad.rs"} for h in report["violations"]
    )


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from shadow_stack.cli import main

    write(tmp_path, RULE)
    (tmp_path / "src/pkg").mkdir(parents=True)
    (tmp_path / "src/pkg/a.py").touch()
    (tmp_path / "shadow-stack.toml").write_text("""schema_version=2
strict=true
[patch_guard]
frozen_paths=["rules/**"]
[[structural]]
name="q"
engine="ast-grep"
rules="rules"
allow_unmatched=true
[arch]
package="pkg"
[arch.layers]
a=[]
""")
    args = ["--root", str(tmp_path)]
    assert main([*args, "arch", "check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    with patch.object(s, "execute", return_value=[]):
        assert main([*args, "structural", "check", "--name", "q", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["gates"][0]["matches"] == {"echo": 0}


@pytest.mark.parametrize(
    "change",
    [{"paths": ["../other"]}, {"engine": "other"}, {"timeout_seconds": False}, {"typo": 1}],
)
def test_bad_config(tmp_path: Path, change: s.Table) -> None:
    with pytest.raises(ConfigError):
        s.validate(GATE | change, tmp_path, FROZEN)


def test_opengrep_block() -> None:
    assert s.document("rules:\n  - id: echo\n    note: fix\n    message: problem\n")["rules"] == [
        {"id": "echo", "note": "fix", "message": "problem"}
    ]


def test_active_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from shadow_stack.cli import main

    write(tmp_path, RULE)
    config = tmp_path / "active.toml"
    args = ["--root", str(tmp_path), "--config", str(config), "structural", "check", "--json"]
    body = '[patch_guard]\nfrozen_paths=["rules/**"]\n[[structural]]\nname="q"\nengine="ast-grep"\nrules="rules"\nallow_unmatched=true'
    config.write_text(body)
    with patch.object(s, "execute", return_value=[]):
        assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    config.write_text(body.replace("frozen_paths=", 'allow_frozen=["rules/*.yml"]\nfrozen_paths='))
    assert main(args) == 1
    assert "allow_frozen" in json.loads(capsys.readouterr().out)["error"]
    config.write_text(body)
    monkeypatch.setenv("PATH", "")
    assert main(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["ok"] and "ast-grep" in report["error"]
    (tmp_path / "rules").rename(tmp_path / "old")
    (tmp_path / "rules").symlink_to("rules")
    assert main(args) == 1
    assert not json.loads(capsys.readouterr().out)["ok"]


@pytest.mark.parametrize("severity", ["off", "hint"])
def test_dead_rule(tmp_path: Path, severity: str) -> None:
    write(tmp_path, RULE | {"severity": severity, "message": "check lib.so"})
    with pytest.raises(ConfigError, match="severity"):
        s.check(tmp_path, GATE, FROZEN)


def test_engine_crash(tmp_path: Path) -> None:
    write(tmp_path, RULE | {"message": "check lib.so"})
    with (
        patch(
            "subprocess.run", return_value=subprocess.CompletedProcess([], 2, "invalid", "crashed")
        ),
        pytest.raises(ConfigError, match="crashed"),
    ):
        s.check(tmp_path, GATE, FROZEN)
