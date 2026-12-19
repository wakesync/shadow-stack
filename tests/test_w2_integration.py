"""Exercise the checked-in policy and pre-v2 consumer configurations."""

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from shadow_stack.config import load_config
from shadow_stack.replay import run_adapter

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["swarmlab", "pool-proxy", "scarab"])
def test_legacy_policy(name: str, tmp_path: Path) -> None:
    fixture = ROOT / f"tests/fixtures/compat/{name}-v0.toml"
    (tmp_path / "shadow-stack.toml").write_bytes(fixture.read_bytes())
    cfg = load_config(tmp_path)
    assert cfg.schema_version == 1 and not cfg.strict
    assert not cfg.sections["toolchain"]
    assert not {"contracts", "wave"}.intersection(cfg.gates)
    assert all(not a.strict_kills for a in cfg.replay.adapters)


def cli(*args: str) -> str:
    return subprocess.check_output(
        [sys.executable, "-m", "shadow_stack.cli", *args], cwd=ROOT, text=True
    )


def test_repo_policy() -> None:
    cfg = load_config(ROOT)
    assert cfg.schema_version == 2 and cfg.strict
    plan = cli("plan", "--json")
    assert plan == cli("plan", "--json")
    assert set(json.loads(plan)["execution_order"]) == set(cfg.gates)
    cli("wave", "validate")
    cli("contracts", "check")


@pytest.mark.parametrize("name,count", [("gate-lifecycle-itf", 1), ("doom-loop-itf", 12)])
def test_named_kills(name: str, count: int) -> None:
    adapter = next(a for a in load_config(ROOT).replay.adapters if a.name == name)
    assert adapter.strict_kills and len(adapter.expected_kills) == count
    result = run_adapter(ROOT, adapter)
    assert result.verdict == "PASSED", result.message
    assert not result.missing_actions and not result.undeclared_actions
    assert {r.mutant for r in result.mutant_results} == set(adapter.expected_kills)
    for r in result.mutant_results:
        # Only a matching ss_verdict=1 record can populate these fields.
        assert r.status == "KILLED" and r.phase == "verdict"
        assert r.killed_by in adapter.expected_kills[r.mutant]
    unknown = replace(adapter, expected_kills={"unknown": ("decisionInv",)})
    failure = run_adapter(ROOT, unknown).mutant_results[0]
    assert failure.status == "INFRA_FAIL" and failure.phase == "setup"
