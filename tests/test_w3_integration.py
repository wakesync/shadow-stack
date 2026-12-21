"""Exercise Wave 3 through the registered commands and checked-in policy."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from shadow_stack import registry, structural
from shadow_stack.cache import compute_gate_input_digest
from shadow_stack.config import load_config
from test_patch_guard_v2 import git

ROOT = Path(__file__).resolve().parents[1]


def cli(*args: str, root: Path = ROOT, fails: bool = False) -> bytes:
    result = subprocess.run(
        [sys.executable, "-m", "shadow_stack.cli", "--root", str(root), *args],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode > 0 if fails else result.returncode == 0, result
    return result.stdout or result.stderr


def test_discovery_and_plan() -> None:
    registry.discover_extensions()
    assert {
        "quint-pack",
        "conform",
        "lean-pack",
        "dafny-pack",
        "rust",
        "verifier-intent",
        "properties",
        "arch",
        "docs",
        "structural",
    } <= registry.get_commands().keys()
    assert {
        "quint",
        "sandbox",
        "conform",
        "lean",
        "dafny",
        "rust",
        "properties",
        "arch",
        "docs",
        "structural",
    } <= registry.get_sections().keys()
    plan = cli("plan", "--json")
    assert plan == cli("plan", "--json")
    assert "arch" in json.loads(plan)["execution_order"]
    assert "docs" in json.loads(plan)["execution_order"]


def test_arch_gate() -> None:
    cfg = load_config(ROOT)
    assert cfg.gates["arch"].required
    assert cfg.sections["arch"]["fail_on_unknown"]
    assert cfg.sections["arch"]["fail_on_unused_edges"]
    assert json.loads(cli("arch", "check")) == {"ok": True, "violations": []}


def test_properties() -> None:
    registry.discover_extensions()
    expected = {
        "bounded_drain_quarantine",
        "exclusive_lease",
        "idempotency_dedup",
        "monotonic_conservation",
        "review_fsm",
    }
    assert registry.get_property_packs().keys() == expected
    assert {p["name"] for p in json.loads(cli("properties", "list"))} == expected
    reports = json.loads(cli("properties", "verify", "--json"))
    assert len(reports) == len(expected)
    assert all(r["verdict"] == "PASSED" for r in reports)


def test_structural_config(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        'schema_version = 2\nstrict = true\n[[structural]]\nname = "quality"\n'
        'engine = "ast-grep"\nrules = "rules"\n'
    )
    gate = load_config(tmp_path).sections["structural"][0]
    assert gate["engine"] == "ast-grep" and gate["rules"] == "rules"
    result = cli("structural", "check", "--json", root=tmp_path, fails=True)
    assert "frozen_paths" in json.loads(result)["error"]
    frozen = ("rules/**",)
    pack = structural.validate({**gate, "rules": "rules/anti-cheat"}, ROOT, frozen)
    digest, rules = structural.ruleset(ROOT, pack, frozen)
    assert len(digest) == 64 and len(rules) == 26


def test_intent_and_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    git(tmp_path, "init", "-q")
    (tmp_path / "shadow-stack.toml").write_text(
        '[patch_guard]\nfrozen_paths=["oracle"]\nintent_approvers=["reviewer"]\n'
    )
    oracle = tmp_path / "oracle"
    oracle.write_text("limit=1\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    base = git(tmp_path, "rev-parse", "HEAD")
    oracle.write_text("limit=2\n")
    git(tmp_path, "commit", "-qam", "change limit")
    flags = ("--base", base, "--json")
    monkeypatch.setenv("SHADOW_STACK_INTENT_APPROVER", "reviewer")
    result = cli("verifier-intent", "classify", *flags, root=tmp_path)
    assert json.loads(result)["classifications"] == {"oracle": "substantive"}
    blocked = json.loads(cli("patch-guard", *flags, root=tmp_path, fails=True))
    assert not blocked["ok"] and blocked["findings"][0]["path"] == "oracle"
    cli("verifier-intent", "create", *flags, "--reason", "reviewed limit", root=tmp_path)
    verified = json.loads(cli("verifier-intent", "verify", *flags, root=tmp_path))
    assert verified["intent_verified"] and verified["files"] == ["oracle"]
    approved = json.loads(cli("patch-guard", *flags, root=tmp_path))
    assert approved["ok"] and not approved["findings"]


def test_quint_and_conform(tmp_path: Path) -> None:
    spec = (ROOT / "tests/fixtures/quint_pack/Counter.qnt").read_text()
    (tmp_path / "Counter.qnt").write_text(
        spec.replace("action unused = x' = 9", "").replace("x >= 0 or true", "x <= 10")
    )
    (tmp_path / "projection.toml").write_text('action="op"\n[state]\nx="value"\n')
    (tmp_path / "counter.jsonl").write_text('{"op":"init","value":0}\n{"op":"tick","value":1}\n')
    (tmp_path / "shadow-stack.toml").write_text("""schema_version=2
[quint]
max_samples=30
max_steps=2
seeds=[1]
[[conform]]
name="counter"
logs="*.jsonl"
spec="Counter.qnt"
projection="projection.toml"
""")
    for args in [
        ("quint-pack", "check", "--spec", "Counter.qnt"),
        ("conform", "check", "--name", "counter"),
    ]:
        assert json.loads(cli(*args, root=tmp_path))["ok"]


@pytest.mark.parametrize("pack", ["lean", "dafny", "rust"])
def test_offline_pack_validation(tmp_path: Path, pack: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(f"[{pack}]\nunknown=true\n")
    if pack == "rust":
        assert b"invalid rust settings" in cli("rust", "test", root=tmp_path, fails=True)
    else:
        report = json.loads(cli(f"{pack}-pack", "check", "--json", root=tmp_path, fails=True))
        assert not report["ok"] and "invalid proof setting: unknown" in report["findings"]


@pytest.mark.parametrize("gate", ["lint", "types"])
def test_stub_digest(tmp_path: Path, gate: str) -> None:
    spec = load_config(ROOT).gates[gate]
    stub = tmp_path / "src/pkg/a.pyi"
    stub.parent.mkdir(parents=True)
    stub.write_text("x: int")
    before = compute_gate_input_digest(tmp_path, spec)
    stub.write_text("x: str")
    assert compute_gate_input_digest(tmp_path, spec).digest != before.digest
