import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from shadow_stack import structural as s
from shadow_stack.config import ConfigError, load_config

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
        load_config(tmp_path)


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
    assert len(rules) == 16 and len(digest) == 64 and digest == s.ruleset(ROOT, gate, FROZEN)[0]


@pytest.mark.skipif(shutil.which("ast-grep") is None, reason="optional ast-grep executable")
def test_live(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "rules/anti-cheat", tmp_path / "rules")
    for ext in ["ts", "js"]:
        (tmp_path / f"bad.{ext}").write_text("""// @ts-ignore
expect(true).toBe(true);
it.skip("broken", () => {});
test("empty", () => {});""")
    (tmp_path / "bad.py").write_text("""# type: ignore
@pytest.mark.skip
def test_empty(): pass
assert True
mock.return_value = 42
assert mock() == 42""")
    (tmp_path / "bad.rs").write_text("""#[allow(dead_code)]
#[ignore]
#[test]
fn empty() {}""")
    report = s.check(tmp_path, GATE, FROZEN)
    assert report["unmatched"] == []
    assert len(report["violations"]) == 12 and sum(report["suppressions"].values()) == 4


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
