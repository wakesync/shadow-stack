import json
import sys
from pathlib import Path

import pytest

from shadow_stack.cache import expand_input_globs
from shadow_stack.cli import main
from shadow_stack.config import load_config
from shadow_stack.runner import run_gates, verify_receipt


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
    assert not expand_input_globs(tmp_path, ("link/*",))
    with pytest.raises(ValueError):
        expand_input_globs(tmp_path, ("link",))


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


def test_timeout_partial(tmp_path: Path):
    (tmp_path / "shadow-stack.toml").write_text(f'''[gates.x]
timeout_seconds=1
commands=[["{sys.executable}","-c","import time; print('diag'); time.sleep(30)"]]
''')
    run = run_gates(load_config(tmp_path))
    assert run.verdict == "INFRA_FAIL"
    assert "diag" in json.loads(run.receipt_path.read_text())["gates"][0]["commands"][0]["stdout"]


def test_globs_plan_and_isolation(tmp_path: Path):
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
