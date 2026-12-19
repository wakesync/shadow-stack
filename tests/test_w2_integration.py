"""Exercise the checked-in policy and pre-v2 consumer configurations."""

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from shadow_stack.cache import compute_gate_input_digest
from shadow_stack.config import load_config
from shadow_stack.replay import run_adapter
from shadow_stack.toolchain import gate_env

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", ["swarmlab", "pool-proxy", "scarab"])
def test_legacy_policy(name: str, tmp_path: Path) -> None:
    fixture = ROOT / f"tests/fixtures/compat/{name}-v0.toml"
    (tmp_path / "shadow-stack.toml").write_bytes(fixture.read_bytes())
    cfg = load_config(tmp_path)
    assert cfg.schema_version == 1 and not cfg.strict
    plan = json.loads(cli("--root", str(tmp_path), "plan", "--json"))
    assert set(plan["execution_order"]) == set(cfg.gates)
    assert gate_env(cfg, cfg.gates["test"], create=False)["PYTHONDONTWRITEBYTECODE"] == "1"
    opted_out = replace(cfg, forbidden_artifacts=())
    assert "PYTHONDONTWRITEBYTECODE" not in gate_env(opted_out, cfg.gates["test"], create=False)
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


@pytest.mark.parametrize(
    "gate,path",
    [
        *((gate, "uv.toml") for gate in ("vacuity", "test", "lint", "types", "contracts", "wave")),
        ("test", ".github/workflows/ci.yml"),
        ("vacuity", "tests/__tests__/probe.test.ts"),
        ("wave", "src/shadow_stack/wave.py"),
        ("contracts", "src/shadow_stack/extensions/drift_contracts.py"),
        ("vacuity", "src/shadow_stack/vacuity.py"),
        ("test", "examples/ts-replay-adapter/example_adapter.ts"),
        ("hygiene", "examples/ts-replay-adapter/README.md"),
    ],
)
def test_cache_inputs(tmp_path: Path, gate: str, path: str) -> None:
    spec = load_config(ROOT).gates[gate]
    target = tmp_path / path
    target.parent.mkdir(parents=True, exist_ok=True)
    if path != "tests/__tests__/probe.test.ts":
        target.write_bytes((ROOT / path).read_bytes())
    before = compute_gate_input_digest(tmp_path, spec)
    with target.open("ab") as stream:
        stream.write(b"\n")
    assert compute_gate_input_digest(tmp_path, spec).digest != before.digest


def test_replay_audits_live_receipts_without_cache() -> None:
    assert not load_config(ROOT).gates["replay"].allow_cache
