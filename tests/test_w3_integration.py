"""Exercise Wave 3 through the registered commands and checked-in policy."""

import json
import subprocess
import sys
from pathlib import Path

from shadow_stack import registry
from shadow_stack.config import load_config

ROOT = Path(__file__).resolve().parents[1]


def cli(*args: str, data: bytes = b"") -> bytes:
    return subprocess.check_output(
        [sys.executable, "-m", "shadow_stack.cli", *args], cwd=ROOT, input=data
    )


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
        "structural",
    } <= registry.get_commands().keys()
    assert {
        "quint",
        "conform",
        "lean",
        "dafny",
        "rust",
        "properties",
        "arch",
        "structural",
    } <= registry.get_sections().keys()
    plan = cli("plan", "--json")
    assert plan == cli("plan", "--json")
    assert "arch" in json.loads(plan)["execution_order"]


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


def test_intent_and_guard() -> None:
    result = cli("verifier-intent", "classify", "--base", "HEAD", "--head", "HEAD", "--json")
    assert json.loads(result)["classifications"] == {}
    diff = b"diff --git a/example.txt b/example.txt\n--- a/example.txt\n+++ b/example.txt\n@@ -1 +1 @@\n-old\n+new\n"
    guard = json.loads(cli("patch-guard", "--diff-file", "-", "--json", data=diff))
    assert guard["ok"] and guard["files_checked"] == 1


def test_structural_config(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        'schema_version = 2\nstrict = true\n[[structural]]\nname = "quality"\n'
        'engine = "ast-grep"\nrules = "rules"\n'
    )
    gate = load_config(tmp_path).sections["structural"][0]
    assert gate["engine"] == "ast-grep" and gate["rules"] == "rules"
