import json
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.attest import attest, git, identity, receipt_digest
from shadow_stack.cli import main
from shadow_stack.extensions.review import verify_gate_receipt

TESTS_DIR = Path(__file__).resolve().parent


def _init_repo(tmp_path: Path) -> tuple[str, str]:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.name", "test")
    git(tmp_path, "config", "user.email", "test@example.com")
    (tmp_path / "README.md").write_text("base\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    base = git(tmp_path, "rev-parse", "HEAD")

    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a.qnt").write_text("// spec\n", encoding="utf-8")
    (tmp_path / "src/auth").mkdir(parents=True)
    (tmp_path / "src/auth/login.py").write_text("ok = True\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("hello\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "head")
    head = git(tmp_path, "rev-parse", "HEAD")
    return base, head


def _make_receipt(
    head: str,
    base: str,
    *,
    files_reviewed: list[str] | None = None,
    scope_mode: str = "FULL_DIFF",
    provider: str = "claude",
    model: str = "opus",
    verdict: str = "PASS",
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "head_sha": head,
        "base": base,
        "scope_mode": scope_mode,
        "turns": [{"model": model, "provider": provider}],
        "requested_model": model,
        "verdict": verdict,
        "findings": findings if findings is not None else [],
        "files_reviewed": (
            files_reviewed
            if files_reviewed is not None
            else ["notes.txt", "specs/a.qnt", "src/auth/login.py"]
        ),
    }


def _make_gate_receipt_v1(head: str, *, passed: bool = True) -> dict[str, Any]:
    verdict = "PASSED" if passed else "FAILED"
    return {
        "schema_version": 1,
        "run_id": "run-001",
        "project": "demo",
        "head_sha": head,
        "verdict": verdict,
        "ok": passed,
        "expected_targets": ["test"],
        "gates": [
            {
                "gate": "test",
                "verdict": verdict,
                "ok": passed,
                "tree_clean": True,
                "commands": [],
            }
        ],
    }


def _make_gate_receipt_v2(
    head: str,
    *,
    dirty: bool = False,
    targeted: bool = False,
    waivers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 2,
        "run_id": "run-002",
        "project": "demo",
        "subject": {
            "head_sha": head,
            "dirty": dirty,
            "repo": "demo",
            "base_sha": "a" * 40,
            "tree_sha": "b" * 40,
        },
        "requested_targets": [],
        "plan_digest": "a" * 64,
        "policy_digest": "b" * 64,
        "toolchain": {},
        "timestamp_utc": "2026-12-18T00:00:00Z",
        "waivers": [],
        "targeted": targeted,
        "verdict": "PASSED",
        "ok": True,
        "expected_targets": ["test"],
        "gates": [
            {
                "gate": "test",
                "verdict": "PASSED",
                "ok": True,
                "tree_clean": True,
                "commands": [
                    {
                        "cmd": ["true"],
                        "returncode": 0,
                        "timed_out": False,
                        "stdout": "",
                        "stderr": "",
                    }
                ],
                "exit": 0,
                "duration": 1,
                "cache_hit": False,
                "status": "PASSED",
                "executed_counts": {"discovered": 1, "executed": 1, "skipped": 0},
                "outputs_digest": "c" * 64,
            }
        ],
    }
    if waivers is not None:
        payload["waivers"] = waivers
    payload["receipt_digest"] = receipt_digest(payload)
    return payload


def test_mixed() -> None:
    fixture = TESTS_DIR / "fixtures" / "review" / "mixed.json"
    with pytest.raises(ValueError, match="MIXED_MODEL_REVIEW"):
        identity(json.loads(fixture.read_text(encoding="utf-8")))


def test_attest_base_ancestry_empty_diff_and_pinning(tmp_path: Path) -> None:
    base, head = _init_repo(tmp_path)
    r = _make_receipt(head, base)
    assert attest(tmp_path, r, expected_base=base) == "anthropic"
    assert len(receipt_digest(r)) == 64
    assert receipt_digest(r) == receipt_digest(dict(reversed(list(r.items()))))

    # Fabricated 40-hex SHA and short SHA must raise ValueError (never CalledProcessError)
    for bad_sha in (head[:8], "a" * 40):
        with pytest.raises(ValueError, match="invalid head_sha"):
            attest(tmp_path, dict(r, head_sha=bad_sha))

    # Invalid base ref raises ValueError (never CalledProcessError)
    with pytest.raises(ValueError, match="invalid base"):
        attest(tmp_path, dict(r, base="no-such-ref"))

    # base == head_sha must be rejected as EMPTY_DIFF
    with pytest.raises(ValueError, match="EMPTY_DIFF"):
        attest(tmp_path, dict(r, base=head))

    # Non-ancestor base (child commit or unrelated branch) must be rejected
    git(tmp_path, "checkout", "-qb", "side", base)
    (tmp_path / "side.txt").write_text("side\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "side")
    side = git(tmp_path, "rev-parse", "HEAD")
    with pytest.raises(ValueError, match="BASE_NOT_ANCESTOR"):
        attest(tmp_path, dict(r, base=side))

    # Empty commit diff (base != head, strict ancestor, 0 changed files) rejected
    git(tmp_path, "checkout", "-q", head)
    git(tmp_path, "commit", "--allow-empty", "-qm", "empty")
    empty_head = git(tmp_path, "rev-parse", "HEAD")
    with pytest.raises(ValueError, match="EMPTY_DIFF"):
        attest(tmp_path, dict(r, base=head, head_sha=empty_head))

    # expected_base mismatch fails closed with BASE_MISMATCH
    with pytest.raises(ValueError, match="BASE_MISMATCH"):
        attest(tmp_path, dict(r, base=base), expected_base=side)


def test_attest_full_diff_midpath_glob_and_schema(tmp_path: Path) -> None:
    base, head = _init_repo(tmp_path)
    r = _make_receipt(head, base)

    # FULL_DIFF missing a non-sensitive changed file (notes.txt) must be rejected
    with pytest.raises(ValueError, match="PARTIAL_SCOPE_REVIEW"):
        attest(tmp_path, dict(r, files_reviewed=["specs/a.qnt", "src/auth/login.py"]))

    # SCOPED_DELTA with mid-path ** glob (src/**/auth/*.py matching src/auth/login.py)
    scoped = _make_receipt(
        head,
        base,
        scope_mode="SCOPED_DELTA",
        files_reviewed=["specs/a.qnt"],
    )
    with pytest.raises(ValueError, match="PARTIAL_SCOPE_REVIEW"):
        attest(tmp_path, scoped, require_files_cover=["src/**/auth/*.py"])
    scoped_ok = dict(scoped, files_reviewed=["specs/a.qnt", "src/auth/login.py"])
    assert attest(tmp_path, scoped_ok, require_files_cover=["src/**/auth/*.py"]) == "anthropic"

    # Model drift & fallback checks
    for builder in (True, False):
        with pytest.raises(
            ValueError, match="builder_model_drift" if builder else "LABEL_MODEL_DRIFT"
        ):
            attest(tmp_path, dict(r, requested_model="other"), builder=builder)
    with pytest.raises(ValueError, match="UNKNOWN_IDENTITY"):
        attest(tmp_path, dict(r, fallback=True))

    # Unknown top-level / turn / finding keys rejected by schema validation
    with pytest.raises(ValueError, match="unknown receipt fields"):
        attest(tmp_path, dict(r, unexpected_field="boom"))
    with pytest.raises(ValueError, match="unknown turn fields"):
        attest(tmp_path, dict(r, turns=[{"model": "opus", "provider": "claude", "extra": 1}]))
    with pytest.raises(ValueError, match="unknown finding fields"):
        attest(
            tmp_path,
            dict(r, findings=[{"file": "notes.txt", "severity": "P2", "bogus": True}]),
        )


def test_review_cli_pinning_gate_receipt_replay_and_head_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base, head = _init_repo(tmp_path)
    (tmp_path / "shadow-stack.toml").write_text(
        '[gates.test]\ncommands=[["true"]]\n', encoding="utf-8"
    )
    args = ["--root", str(tmp_path), "review"]

    assert main([*args, "init", "slice", "--kind", "product", "--head", head, "--base", base]) == 0
    capsys.readouterr()
    assert main([*args, "check-spawn", "slice", "MERGE"]) == 3

    # Record builder receipt
    builder_r = _make_receipt(head, base, provider="google", model="gemini")
    builder_r["id"] = "rec-builder-1"
    rpath = tmp_path / "r.json"
    rpath.write_text(json.dumps(builder_r), encoding="utf-8")
    assert main([*args, "record", "--id", "slice", "--builder", "--receipt", str(rpath)]) == 0

    # Reject receipt with mismatched base (even if valid commit range)
    git(tmp_path, "checkout", "-q", head)
    (tmp_path / "extra.txt").write_text("v2\n", encoding="utf-8")
    git(tmp_path, "add", "extra.txt")
    git(tmp_path, "commit", "-qm", "second")
    head2 = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "checkout", "-q", head)

    bad_base_r = _make_receipt(head, head, provider="claude", model="opus")
    rpath.write_text(json.dumps(bad_base_r), encoding="utf-8")
    assert main([*args, "record", "--id", "slice", "--receipt", str(rpath)]) == 1

    # Record reviewer 1 (claude)
    rev1 = _make_receipt(head, base, provider="claude", model="opus")
    rev1["id"] = "rec-rev-1"
    rpath.write_text(json.dumps(rev1), encoding="utf-8")
    assert main([*args, "record", "--id", "slice", "--receipt", str(rpath)]) == 0

    # Duplicate receipt digest replay rejected
    assert main([*args, "record", "--id", "slice", "--receipt", str(rpath)]) == 1

    # Duplicate receipt id replay (different content, same id) rejected
    rev1_dup_id = _make_receipt(head, base, provider="codex", model="astra")
    rev1_dup_id["id"] = "rec-rev-1"
    rpath.write_text(json.dumps(rev1_dup_id), encoding="utf-8")
    assert main([*args, "record", "--id", "slice", "--receipt", str(rpath)]) == 1

    # Record reviewer 2 (codex) with unique id
    rev2 = _make_receipt(head, base, provider="codex", model="astra")
    rev2["id"] = "rec-rev-2"
    rpath.write_text(json.dumps(rev2), encoding="utf-8")
    assert main([*args, "record", "--id", "slice", "--receipt", str(rpath)]) == 0

    # CI_GREEN --apply without --gate-receipt must fail
    assert main([*args, "check-spawn", "slice", "CI_GREEN", "--apply"]) == 1

    # Failing gate receipt rejected
    gate_path = tmp_path / "gate.json"
    gate_path.write_text(json.dumps(_make_gate_receipt_v1(head, passed=False)), encoding="utf-8")
    assert (
        main(
            [*args, "check-spawn", "slice", "CI_GREEN", "--apply", "--gate-receipt", str(gate_path)]
        )
        == 1
    )

    # Mismatched head gate receipt rejected
    gate_path.write_text(json.dumps(_make_gate_receipt_v1(head2, passed=True)), encoding="utf-8")
    assert (
        main(
            [*args, "check-spawn", "slice", "CI_GREEN", "--apply", "--gate-receipt", str(gate_path)]
        )
        == 1
    )

    # Dirty v2 receipt, targeted v2 receipt, and expired-waiver v2 receipt rejected
    for bad_v2 in (
        _make_gate_receipt_v2(head, dirty=True),
        _make_gate_receipt_v2(head, targeted=True),
        _make_gate_receipt_v2(head, waivers=[{"id": "w1", "expires_at": "2020-01-01T00:00:00Z"}]),
    ):
        gate_path.write_text(json.dumps(bad_v2), encoding="utf-8")
        assert (
            main(
                [
                    *args,
                    "check-spawn",
                    "slice",
                    "CI_GREEN",
                    "--apply",
                    "--gate-receipt",
                    str(gate_path),
                ]
            )
            == 1
        )

    # Valid v2 passing gate receipt succeeds and persists ci_receipt_digest
    valid_v2 = _make_gate_receipt_v2(head)
    gate_path.write_text(json.dumps(valid_v2), encoding="utf-8")
    capsys.readouterr()
    assert (
        main(
            [*args, "check-spawn", "slice", "CI_GREEN", "--apply", "--gate-receipt", str(gate_path)]
        )
        == 0
    )
    ci_out = json.loads(capsys.readouterr().out)
    assert ci_out["ci_receipt_digest"] == receipt_digest(valid_v2)
    assert ci_out["phase"] == "READY_TO_MERGE"

    # verify passes when repo HEAD == reviewed head
    assert main([*args, "verify", "slice"]) == 0

    # Adding a new commit on HEAD MUST cause review verify to fail with exit 3
    git(tmp_path, "checkout", "-q", head2)
    assert main([*args, "verify", "slice"]) == 3
    # Explicit --head matching reviewed head still succeeds
    assert main([*args, "verify", "slice", "--head", head]) == 0


def test_review_cli_v1_rejected_and_runner_v2_accepted(tmp_path: Path) -> None:
    _, base = _init_repo(tmp_path)
    (tmp_path / "shadow-stack.toml").write_text(
        '[gates.test]\ncommands=[["true"]]\n', encoding="utf-8"
    )
    (tmp_path / ".gitignore").write_text(".runs/\n.flows/\n", encoding="utf-8")
    git(tmp_path, "add", "shadow-stack.toml", ".gitignore")
    git(tmp_path, "commit", "-qm", "configure gates")
    head = git(tmp_path, "rev-parse", "HEAD")
    assert main(["--root", str(tmp_path), "gate", "all"]) == 0
    args = ["--root", str(tmp_path), "review"]
    assert main([*args, "init", "slice-v1", "--kind", "tooling_or_test", "--head", head]) == 0
    rpath = tmp_path / ".runs" / "r.json"
    for is_builder, provider in ((True, "google"), (False, "claude"), (False, "codex")):
        rec = _make_receipt(
            head,
            base,
            provider=provider,
            model="m1",
            files_reviewed=[".gitignore", "shadow-stack.toml"],
        )
        rec["id"] = provider
        rpath.write_text(json.dumps(rec), encoding="utf-8")
        cmd = [*args, "record", "--id", "slice-v1", "--receipt", str(rpath)]
        if is_builder:
            cmd.insert(cmd.index("--receipt"), "--builder")
        assert main(cmd) == 0
    gate_path = tmp_path / ".runs" / "gate-v1.json"
    gate_path.write_text(json.dumps(_make_gate_receipt_v1(head, passed=True)), encoding="utf-8")
    check = [*args, "check-spawn", "slice-v1", "CI_GREEN", "--apply", "--gate-receipt"]
    assert main([*check, str(gate_path)]) == 1
    assert main([*check, str(tmp_path / ".runs/gates/latest.json")]) == 0
    assert main([*args, "verify", "slice-v1"]) == 0


def test_author_only_is_not_independent() -> None:
    from shadow_stack.doom_loop import select_next_reviewer_family

    assert select_next_reviewer_family(("OpenAI",), author_family="openai") is None


def test_gate_contract() -> None:
    head = "d" * 40
    for version in (_make_gate_receipt_v1, _make_gate_receipt_v2):
        for waiver in ([{"expires": "2099"}], {"bad": True}, None):
            with pytest.raises(ValueError):
                verify_gate_receipt(dict(version(head), waivers=waiver), head)
    with pytest.raises(ValueError):
        verify_gate_receipt(dict(_make_gate_receipt_v1(head), schema_version=True), head)
    for key in ("status", "requested_targets", "extra", "missing", "digest"):
        r = _make_gate_receipt_v2(head)
        del r["receipt_digest"]
        if key == "status":
            r["gates"][0]["status"] = "WAIVED"
        elif key == "missing":
            del r["project"]
        elif key != "digest":
            r[key] = ["lint"]
        r["receipt_digest"] = "0" * 64 if key == "digest" else receipt_digest(r)
        with pytest.raises(ValueError):
            verify_gate_receipt(r, head)
    with pytest.raises(ValueError):
        verify_gate_receipt(_make_gate_receipt_v2(head), head, required_targets=["lint"])


def test_builder_retry(tmp_path: Path) -> None:
    base, head = _init_repo(tmp_path)
    (tmp_path / "shadow-stack.toml").write_text('[gates.test]\ncommands=[["true"]]\n')
    args = ["--root", str(tmp_path), "review"]
    assert main([*args, "init", "x", "--kind", "product", "--head", head]) == 0
    assert main([*args, "check-spawn", "x", "TIMEOUT", "--apply", "--brief", "first"]) == 0
    (tmp_path / "r.json").write_text(json.dumps(dict(_make_receipt(head, base), id="r")))
    record = [*args, "record", "--id", "x", "--receipt", "r.json", "--builder", "--brief"]
    assert main([*record, "first"]) == 3
    assert main([*record, "changed"]) == 0


@pytest.mark.parametrize("hit", [True, False])
def test_cached_gate_contract(hit: bool) -> None:
    head = "d" * 40
    data = _make_gate_receipt_v2(head)
    data["gates"][0].update(status="CACHED", cache_hit=hit)
    del data["receipt_digest"]
    data["receipt_digest"] = receipt_digest(data)
    if hit:
        verify_gate_receipt(data, head)
    else:
        with pytest.raises(ValueError):
            verify_gate_receipt(data, head)
