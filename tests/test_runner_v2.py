import json
import sys
from pathlib import Path

import pytest

from shadow_stack.cache import UnsafeInput, expand_input_globs
from shadow_stack.cli import main
from shadow_stack.config import load_config
from shadow_stack.runner import explain_cache, run_gates, verify_receipt


def test_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    tool = tmp_path / "quint"
    tool.write_text("#!/bin/sh\necho quint 0.35.0\n")
    tool.chmod(0o755)
    (tmp_path / "shadow-stack.toml").write_text(f'''schema_version=2
[project]
name="test"
[toolchain]
quint="0.35.0"
[gates.x]
required_tools=["quint"]
commands=[["{sys.executable}","-c","pass"]]
inputs=["shadow-stack.toml"]
''')
    cfg = load_config(tmp_path)
    assert run_gates(cfg).ok
    assert run_gates(cfg).gates[0]["cache_hit"]
    tool.write_text("#!/bin/sh\n# replacement\necho quint 0.35.0\n")
    assert "tool_version_changed" in _reasons(tmp_path)
    assert not run_gates(cfg).gates[0]["cache_hit"]
    tool.unlink()
    missing = run_gates(cfg).gates[0]
    assert missing["exit"] == 127 and missing["status"] == "INFRA_FAIL" and not missing["cache_hit"]
    tool.write_text("#!/bin/sh\necho quint 0.33.1\n")
    tool.chmod(0o755)
    mismatch = run_gates(cfg).gates[0]
    assert "wrong version" in mismatch["error"] and mismatch["status"] == "INFRA_FAIL"
    assert not mismatch["commands"]


def test_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SECRET_TOKEN", "private-test-value")
    (tmp_path / "shadow-stack.toml").write_text(f'''[project]
name="example"
[gates.example]
env_allow=["SECRET_TOKEN"]
inputs=["*.toml"]
commands=[["{sys.executable}","-c","import os; print(os.environ['SECRET_TOKEN'], 'Bearer xyz', 'sk-'+'example', 'gh'+'p_example')"]]
''')
    result = run_gates(load_config(tmp_path))
    assert result.ok
    assert result.gates[0]["commands"][0]["stdout"].count("[redacted]") == 4
    assert "private-test-value" not in result.receipt_path.read_text()


def test_dependency_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "shadow-stack.toml").write_text(f'''[project]
name="test"
[gates.a]
commands=[["{sys.executable}","-c","import os; print(os.environ['MODE'])"]]
env_allow=["MODE"]
inputs=["*.toml"]
[gates.b]
commands=[["{sys.executable}","-c","pass"]]
inputs=["*.toml"]
depends_on=["a"]
''')
    cfg = load_config(tmp_path)
    monkeypatch.setenv("MODE", "one")
    assert run_gates(cfg).ok
    assert run_gates(cfg).gates[1]["cache_hit"]
    monkeypatch.setenv("MODE", "two")
    assert not run_gates(cfg).gates[1]["cache_hit"]


def test_escape(tmp_path: Path):
    with pytest.raises(ValueError):
        expand_input_globs(tmp_path, ("../../*",))
    (tmp_path / "link").symlink_to(tmp_path.parent)
    with pytest.raises(ValueError):
        expand_input_globs(tmp_path, ("link/*",), strict=True)
    with pytest.raises(ValueError):
        expand_input_globs(tmp_path, ("link",), strict=True)


def test_env_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("UNRELATED", "bad")
    monkeypatch.setenv("MODE", "one")
    (tmp_path / "shadow-stack.toml").write_text(f'''[project]
name="test"
[gates.x]
commands=[["{sys.executable}","-c","import os; assert 'UNRELATED' not in os.environ; print(os.environ['MODE'])"]]
env_allow=["PATH","MODE"]
inputs=["shadow-stack.toml"]
''')
    cfg = load_config(tmp_path)
    first = run_gates(cfg, ["x"])
    assert first.ok
    assert not verify_receipt(json.loads(first.receipt_path.read_text()), require_full=True)[0]
    assert run_gates(cfg).gates[0]["cache_hit"]
    monkeypatch.setenv("MODE", "two")
    assert not run_gates(cfg).gates[0]["cache_hit"]
    (tmp_path / "uv.lock").write_text("change")
    assert not run_gates(cfg).gates[0]["cache_hit"]
    assert (
        main(
            [
                "--root",
                str(tmp_path),
                "waive",
                "x",
                "--reason",
                "temporary",
                "--expires",
                "2099-01-01T00:00:00Z",
            ]
        )
        == 0
    )
    waived = run_gates(cfg)
    assert not waived.ok and not waived.gates[0]["cache_hit"]


def test_sanitized_pytest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import os

    monkeypatch.setenv("PATH", str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    for name in ("SECRET_TOKEN", "OPENAI_API_KEY"):
        monkeypatch.setenv(name, "sensitive")
    (tmp_path / "src").mkdir()
    (tmp_path / "src/test_example.py").write_text(
        "import os\ndef test_env():\n assert not {'SECRET_TOKEN','OPENAI_API_KEY'} & os.environ.keys()\n"
    )
    (tmp_path / "shadow-stack.toml").write_text(
        'schema_version=2\n[project]\nname="example"\n[gates.x]\ncommands=[["pytest","-p","no:cacheprovider"]]\n'
    )
    assert run_gates(load_config(tmp_path)).ok
    assert not list((tmp_path / "src").rglob("__pycache__"))


@pytest.mark.parametrize(
    ("field", "reason"),
    [("env_allow", "env_changed"), ("exclusive_resources", "exclusive_resources_changed")],
)
def test_explain(tmp_path: Path, capsys: pytest.CaptureFixture[str], field: str, reason: str):
    config = tmp_path / "shadow-stack.toml"
    config.write_text(
        f'[project]\nname="test"\n[gates.x]\ncommands=[["{sys.executable}","-c","pass"]]\ninputs=["*.txt"]\n'
    )
    assert run_gates(load_config(tmp_path)).ok
    config.write_text(config.read_text() + f'{field}=["PATH"]\n')
    assert main(["--root", str(tmp_path), "plan", "--explain-cache", "--json"]) == 0
    assert reason in json.loads(capsys.readouterr().out)["gates"][0]["cache_reasons"]
    assert not run_gates(load_config(tmp_path)).gates[0]["cache_hit"]


@pytest.mark.parametrize(
    ("settings", "unsafe_lock", "reason"),
    [
        ("", False, "undeclared"),
        ("allow_cache=false", False, "cache_disabled"),
        ("", True, "preflight_failed"),
    ],
)
def test_explain_without_inputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    settings: str,
    unsafe_lock: bool,
    reason: str,
):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "shadow-stack.toml").write_text(
        f'[gates.x]\ncommands=[["{sys.executable}","-c","pass"]]\n{settings}\n'
    )
    if unsafe_lock:
        outside = tmp_path / "outside"
        outside.write_text("lock")
        (root / "uv.lock").symlink_to(outside)
    assert main(["--root", str(root), "plan", "--explain-cache", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["gates"][0]["cache_reasons"] == [reason]


def test_timeout_partial(tmp_path: Path):
    (tmp_path / "shadow-stack.toml").write_text(f'''[gates.x]
timeout_seconds=1
commands=[["{sys.executable}","-c","import time; print('diag'); time.sleep(30)"]]
''')
    run = run_gates(load_config(tmp_path))
    assert run.verdict == "INFRA_FAIL"
    assert "diag" in json.loads(run.receipt_path.read_text())["gates"][0]["commands"][0]["stdout"]


def test_globs_plan_and_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CI", raising=False)
    (tmp_path / ".venv/bin").mkdir(parents=True)
    for name in (".venv/bin/python", ".env"):
        (tmp_path / name).symlink_to(sys.executable)
    (tmp_path / "shadow-stack.toml").write_text(f'''schema_version=2
[gates."unit:test/a"]
inputs=["*","**/*"]
env={{ HOME="bad", CI="bad" }}
commands=[["{sys.executable}","-c","import os;assert os.environ['CI']=='true' and os.environ['HOME']!='bad'"]]
''')
    assert main(["--root", str(tmp_path), "plan", "--explain-cache"]) == 0
    assert not (tmp_path / ".build/home").exists() and not list(tmp_path.rglob("*.sqlite"))
    assert run_gates(load_config(tmp_path), ["unit:test/a"]).ok


def _reasons(root: Path) -> list[str]:
    from typing import Any

    item: dict[str, Any] = dict(name="x", cache_eligible=True)
    explain_cache(load_config(root), dict(gates=[item]))
    return item["cache_reasons"]


def _project(root: Path):
    (root / "shadow-stack.toml").write_text(f'''[gates.x]
inputs=["input"]
exclusive_resources=["db"]
commands=[["{sys.executable}","-c","print(open('input').read())"]]
''')
    (root / "input").write_text("one")
    return load_config(root)


def test_default_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = _project(tmp_path)
    assert cfg.gates["x"].env_allow is None
    assert run_gates(cfg).ok
    for key, value in [("TZ", "Pacific/Guam"), ("LANG", "fr_FR.UTF-8")]:
        monkeypatch.setenv(key, value)
        assert "env_changed" in _reasons(tmp_path)
        assert not run_gates(cfg).gates[0]["cache_hit"]


def test_cache_damage(tmp_path: Path):
    import sqlite3

    cfg = _project(tmp_path)
    db = tmp_path / ".flows/step-cache.sqlite"
    assert run_gates(cfg).ok
    for change in ["run_id", "command"]:
        with sqlite3.connect(db) as conn:
            data = json.loads(conn.execute("SELECT receipt_json FROM cache_head").fetchone()[0])
            if change == "run_id":
                del data["run_id"]
            else:
                data["commands"][0]["returncode"] = 1
            conn.execute("UPDATE cache_head SET receipt_json=?", (json.dumps(data),))
        conn.close()
        run = run_gates(cfg)
        assert run.ok and not run.gates[0]["cache_hit"]
    db.write_bytes(b"not a database")
    assert _reasons(tmp_path) == ["cache_corrupt"]
    run = run_gates(cfg)
    assert run.verdict == "INFRA_FAIL" and "database" in run.gates[0]["error"]


@pytest.mark.parametrize(
    "name", [".runs", ".flows", ".build", ".build/locks", ".runs/waivers", ".runs/waivers/x.json"]
)
def test_unsafe_paths(tmp_path: Path, name: str):
    from shadow_stack.config import ConfigError

    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    cfg = _project(root)
    link = root / name
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.suffix == ".json":
        outside.write_text("untouched")
    else:
        outside.mkdir()
    link.symlink_to(outside)
    if name == ".runs/waivers":
        with pytest.raises(ConfigError):
            explain_cache(cfg, {"gates": []})
    with pytest.raises(ConfigError):
        _reasons(root)
    with pytest.raises(ConfigError):
        run_gates(cfg)
    assert not (root / cfg.receipts_dir).exists()
    if link.suffix == ".json":
        assert outside.read_text() == "untouched"
    else:
        assert not list(outside.iterdir())


@pytest.mark.parametrize("name", ["input", "uv.lock"])
@pytest.mark.parametrize("external", [True, False])
def test_link_inputs(tmp_path: Path, name: str, external: bool):
    root = tmp_path / "repo"
    root.mkdir()
    cfg = _project(root)
    target = (tmp_path if external else root) / "target"
    target.write_text("one")
    link = root / name
    link.unlink(missing_ok=True)
    link.symlink_to(target)
    assert run_gates(cfg).ok
    assert run_gates(cfg).gates[0]["cache_hit"] is not external
    target.write_text("two")
    gate = run_gates(cfg).gates[0]
    assert gate["ok"] and not gate["cache_hit"]
    if name == "input":
        assert gate["commands"][0]["stdout"].strip() == "two"


@pytest.mark.parametrize("external", [True, False])
def test_recursive_link_never_cached(tmp_path: Path, external: bool):
    root = tmp_path / "repo"
    (root / "pkg").mkdir(parents=True)
    real = (tmp_path if external else root) / "real"
    real.mkdir()
    (root / "pkg/ext").symlink_to(real if external else "../real")
    (root / "shadow-stack.toml").write_text(f'''[gates.x]
inputs=["pkg/**/*.py"]
commands=[["{sys.executable}","-c","print(open('pkg/ext/a.py').read())"]]
''')
    cfg = load_config(root)
    with pytest.raises(UnsafeInput):
        expand_input_globs(root, ("pkg/**/*.py",), strict=True)
    assert _reasons(root) == ["preflight_failed"]
    for text in ("one", "two"):
        (real / "a.py").write_text(text)
        gate = run_gates(cfg).gates[0]
        assert not gate["cache_hit"] and gate["commands"][0]["stdout"].strip() == text


@pytest.mark.parametrize(
    "pattern,link,target",
    [
        ("pkg/**/*.py", "pkg/sub/ext", "outside"),
        ("pkg/**/*.py", "pkg/ext", "repo/pkg"),
        ("pkg/*.py", "pkg", "outside"),
        ("pkg/**/*.py", "pkg", "outside"),
        ("pkg/*/*.py", "pkg/ext", "outside"),
        ("pkg/**/*.py", "pkg/broken", "missing"),
        ("a.txt", "a.txt", "missing"),
        ("*", "a.txt", "repo/a.txt"),
    ],
)
def test_filtered_links(tmp_path: Path, pattern: str, link: str, target: str):
    root = tmp_path / "repo"
    (tmp_path / "outside").mkdir()
    (root / link).parent.mkdir(parents=True)
    (root / link).symlink_to(tmp_path / target)
    with pytest.raises(UnsafeInput):
        expand_input_globs(root, (pattern,), strict=True)


def test_linked_root(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(root)
    cfg = _project(alias)
    assert expand_input_globs(alias, ("**/input",), strict=True) == ("input",)
    assert run_gates(cfg).ok and run_gates(cfg).gates[0]["cache_hit"]


@pytest.mark.parametrize("pattern", ["a.txt", "*", "uv.lock"])
def test_file_link_retarget(tmp_path: Path, pattern: str):
    _project(tmp_path)
    config = tmp_path / "shadow-stack.toml"
    config.write_text(config.read_text().replace('["input"]', json.dumps([pattern])))
    cfg = load_config(tmp_path)
    link = tmp_path / ("uv.lock" if pattern == "uv.lock" else "a.txt")
    for name in ("first", "second"):
        target = tmp_path / name
        target.write_text("same")
    for name in ("first", "second"):
        link.unlink(missing_ok=True)
        link.symlink_to(name)
        assert not run_gates(cfg).gates[0]["cache_hit"]
        assert run_gates(cfg).gates[0]["cache_hit"]
    link.write_text("edited")
    assert not run_gates(cfg).gates[0]["cache_hit"]


def test_gate_policy_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from shadow_stack.toolchain import gate_env

    cfg = _project(tmp_path)
    policy = {
        "CI": "1",
        "GITHUB_ACTIONS": "true",
        "GITHUB_BASE_SHA": "a" * 40,
        "SHADOW_STACK_FROZEN_APPROVAL": "b" * 40 + ":frozen.txt",
    }
    for key, value in policy.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("SECRET_TOKEN", "private")
    monkeypatch.setenv("UNLISTED", "private")
    env = gate_env(cfg, cfg.gates["x"])
    assert policy.items() <= env.items()
    assert "SECRET_TOKEN" not in env and "UNLISTED" not in env
    assert run_gates(cfg).ok
    for key in policy:
        monkeypatch.delenv(key)
        assert not run_gates(cfg).gates[0]["cache_hit"]


def test_patch_guard_frozen_approval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import subprocess

    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-q")
    git("config", "commit.gpgsign", "false")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.org")
    (tmp_path / "shadow-stack.toml").write_text(f'''[patch_guard]
frozen_paths=["frozen.txt"]
[gates.patch_guard]
allow_cache=false
commands=[["{sys.executable}","-m","shadow_stack.cli","patch-guard"]]
''')
    (tmp_path / ".gitignore").write_text(".flows/\n.build/\n.runs/\n")
    frozen = tmp_path / "frozen.txt"
    frozen.write_text("before\n")
    git("add", ".")
    git("commit", "-qm", "base")
    monkeypatch.setenv("SHADOW_STACK_PATCH_GUARD_BASE", git("rev-parse", "HEAD"))
    frozen.write_text("after\n")
    git("commit", "-qam", "change frozen file")
    cfg = load_config(tmp_path)
    monkeypatch.setenv("SHADOW_STACK_FROZEN_APPROVAL", git("rev-parse", "HEAD") + ":frozen.txt")
    assert run_gates(cfg).gates[0]["status"] == "PASSED"
    monkeypatch.delenv("SHADOW_STACK_FROZEN_APPROVAL")
    failed = run_gates(cfg).gates[0]
    assert failed["status"] == "FAILED"
    assert "frozen-path" in str(failed["commands"])
