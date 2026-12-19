"""Edge cases and fail-closed branches of the Layer 1 and Layer 2 modules."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.cache import StepCache, UnsafeInput, compute_gate_input_digest, expand_input_globs
from shadow_stack.config import (
    ConfigError,
    DoomLoopConfig,
    GateSpec,
    HygieneConfig,
    LogCheckerConfig,
    ReplayAdapterConfig,
    ReplayConfig,
    SpecDriftConfig,
    VacuityConfig,
    load_config,
)
from shadow_stack.doom_loop import (
    DoomLoopGuard,
    compute_diff_hash,
    extract_failure_signatures,
    normalize_failure_signature,
    select_next_reviewer_family,
)
from shadow_stack.hygiene import run_hygiene_check
from shadow_stack.replay import run_adapter, run_all_replays, run_log_checker, validate_itf_trace
from shadow_stack.runner import (
    compute_watched_tree_digest,
    inspect_manifest,
    run_gates,
    verify_receipt,
)
from shadow_stack.scaffold import detect_language, init_repo, render_default_config, run_doctor
from shadow_stack.spec_drift import (
    compute_covered_digest,
    parse_spec_header,
    run_spec_drift_check,
)
from shadow_stack.vacuity import (
    check_command_file,
    check_dafny_spec,
    check_quint_spec,
    check_test_output_vacuity,
    run_vacuity_check,
)

PY = sys.executable


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _git_repo(root: Path) -> None:
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test-author")
    _git(root, "config", "user.name", "T")


# --------------------------------------------------------------------------
# hygiene
# --------------------------------------------------------------------------


def test_hygiene_walk_respects_excludes_symlinks_binaries_and_missing_paths(
    tmp_path: Path,
) -> None:
    dash = "bad \u2014 dash\n"
    (tmp_path / "keep").mkdir()
    (tmp_path / "keep" / "a.txt").write_text(dash, encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.txt").write_text(dash, encoding="utf-8")
    (tmp_path / "keep" / "skipme.lock").write_text(dash, encoding="utf-8")
    (tmp_path / "keep" / "blob.bin").write_bytes(b"\0\1" + dash.encode())
    (tmp_path / "keep" / "latin.txt").write_bytes(b"caf\xe9 " + dash.encode())
    outside = tmp_path.parent / f"{tmp_path.name}-outside.txt"
    outside.write_text(dash, encoding="utf-8")
    try:
        (tmp_path / "keep" / "link.txt").symlink_to(outside)

        cfg = HygieneConfig(
            paths=(".", "keep/a.txt", "does-not-exist"),
            exclude=("node_modules", "skipme.lock"),
        )
        findings = run_hygiene_check(tmp_path, cfg)
    finally:
        outside.unlink()
    # One finding per real text file: the duplicate path entry, the excluded
    # directory and file name, the binary, and the symlink add nothing.
    assert sorted((f.path, f.line, f.rule) for f in findings) == [
        ("keep/a.txt", 1, "em-dash"),
        ("keep/latin.txt", 1, "em-dash"),
    ]


def test_hygiene_rule_toggles_patterns_and_line_numbers(tmp_path: Path) -> None:
    pem = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    aws = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
    mac_home = "/" + "Users" + "/bob/project"
    url = "https://example.com/" + "home" + "/bob/page"
    (tmp_path / "f.txt").write_text(
        f"clean line\n{pem}\nkey={aws} and {mac_home}\n{url}\nrelative " + "home" + "/bob/x\n",
        encoding="utf-8",
    )
    found = run_hygiene_check(tmp_path, HygieneConfig())
    assert [(f.line, f.rule) for f in found] == [(2, "secret"), (3, "secret"), (3, "home-path")]
    assert "PEM private key header" in found[0].message
    assert all(aws not in f.message and pem not in f.message for f in found)

    off = HygieneConfig(forbid_secrets=False, forbid_home_paths=False, forbid_em_dash=False)
    assert run_hygiene_check(tmp_path, off) == []

    only_deny = HygieneConfig(
        forbid_secrets=False, forbid_home_paths=False, denylist=(r"clean\s+line", r"^relative")
    )
    deny = run_hygiene_check(tmp_path, only_deny)
    assert [(f.line, f.rule) for f in deny] == [(1, "denylist"), (5, "denylist")]
    assert deny[0].message == r"Matched denylist pattern: clean\s+line"

    with pytest.raises(ConfigError, match="not a valid regular expression"):
        run_hygiene_check(tmp_path, HygieneConfig(denylist=("[unterminated",)))


def test_hygiene_reports_absolute_path_for_files_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "notes.txt").write_text("a \u2014 b\n", encoding="utf-8")
    findings = run_hygiene_check(root, HygieneConfig(paths=("../shared",)))
    assert len(findings) == 1
    assert Path(findings[0].path).is_absolute()
    assert findings[0].path.endswith("shared/notes.txt")


# --------------------------------------------------------------------------
# spec drift
# --------------------------------------------------------------------------


def test_parse_spec_header_forms() -> None:
    assert parse_spec_header("module m {}\n") is None
    assert parse_spec_header("") is None

    digest = "AB" * 32
    header = parse_spec_header(
        f"// covered_files: [\"src/a.py\", 'src/b.py', , src/c/*.py]\n"
        f"// last_checked_digest: {digest}\n"
        "// last_checked_sha: ABCDEF1\n"
        "// covered_files: ignored/second.py\n"
    )
    assert header is not None
    assert header.covered_patterns == ("src/a.py", "src/b.py", "src/c/*.py")
    assert header.last_checked_digest == digest.lower()
    assert header.last_checked_sha == "abcdef1"

    # Anchors without covered_files still parse (the checker reports the gap).
    anchor_only = parse_spec_header("# last_checked_sha: 0123abc\n")
    assert anchor_only is not None and anchor_only.covered_patterns == ()

    # Too-short hashes are not anchors, and only the first 40 lines are a header.
    assert parse_spec_header("// last_checked_sha: abc12\n") is None
    assert parse_spec_header("// last_checked_digest: abc123\n") is None
    late = "\n" * 40 + "// covered_files: src/a.py\n"
    assert parse_spec_header(late) is None


def test_covered_digest_depends_on_names_content_and_not_order(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("one", encoding="utf-8")
    (tmp_path / "b.txt").write_text("two", encoding="utf-8")
    base = compute_covered_digest(tmp_path, ("a.txt", "b.txt"))
    assert base == compute_covered_digest(tmp_path, ("b.txt", "a.txt"))
    assert base != compute_covered_digest(tmp_path, ("a.txt",))
    # Moving bytes across the file boundary must change the digest.
    (tmp_path / "a.txt").write_text("onet", encoding="utf-8")
    (tmp_path / "b.txt").write_text("wo", encoding="utf-8")
    assert compute_covered_digest(tmp_path, ("a.txt", "b.txt")) != base
    # Same content under another name is a different digest.
    (tmp_path / "c.txt").write_text("onet", encoding="utf-8")
    assert compute_covered_digest(tmp_path, ("c.txt",)) != compute_covered_digest(
        tmp_path, ("a.txt",)
    )


def test_spec_drift_header_rules_strict_and_lenient(tmp_path: Path) -> None:
    (tmp_path / "specs").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "impl.py").write_text("v = 1\n", encoding="utf-8")
    specs = tmp_path / "specs"
    (specs / "no_header.qnt").write_text("module m {}\n", encoding="utf-8")
    (specs / "no_anchor.qnt").write_text("// covered_files: src/impl.py\n", encoding="utf-8")
    (specs / "no_match.qnt").write_text(
        "// covered_files: src/gone.py\n// last_checked_digest: " + "0" * 64 + "\n",
        encoding="utf-8",
    )
    (specs / "anchor_only.dfy").write_text("// last_checked_sha: abcdef0\n", encoding="utf-8")

    strict = run_spec_drift_check(tmp_path, SpecDriftConfig())
    assert sorted((f.spec_path, f.rule) for f in strict) == [
        ("specs/anchor_only.dfy", "missing-drift-header"),
        ("specs/no_anchor.qnt", "missing-drift-anchor"),
        ("specs/no_header.qnt", "missing-drift-header"),
        ("specs/no_match.qnt", "empty-covered-files"),
    ]

    # Lenient mode tolerates missing metadata but never a dangling covered_files.
    lenient = run_spec_drift_check(tmp_path, SpecDriftConfig(strict=False))
    assert [(f.spec_path, f.rule) for f in lenient] == [
        ("specs/no_match.qnt", "empty-covered-files")
    ]

    assert run_spec_drift_check(tmp_path, SpecDriftConfig(spec_globs=("nothing/*.qnt",))) == []


def test_spec_drift_digest_and_sha_anchors_together(tmp_path: Path) -> None:
    _git_repo(tmp_path)
    (tmp_path / "specs").mkdir()
    (tmp_path / "src").mkdir()
    impl = tmp_path / "src" / "impl.py"
    impl.write_text("v = 1\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base")
    sha = _git(tmp_path, "rev-parse", "HEAD")
    digest = compute_covered_digest(tmp_path, ("src/impl.py",))
    spec = tmp_path / "specs" / "m.qnt"
    spec.write_text(
        f"// covered_files: src/impl.py\n// last_checked_digest: {digest}\n"
        f"// last_checked_sha: {sha}\n",
        encoding="utf-8",
    )
    cfg = SpecDriftConfig()
    assert run_spec_drift_check(tmp_path, cfg) == []

    # An uncommitted edit trips both anchors.
    impl.write_text("v = 2\n", encoding="utf-8")
    both = run_spec_drift_check(tmp_path, cfg)
    assert [f.rule for f in both] == ["spec-digest-drift", "spec-sha-drift"]
    assert both[0].changed_files == ("src/impl.py",)
    assert both[1].changed_files == ("src/impl.py",)

    # A staged-only edit is still drift for the sha anchor.
    _git(tmp_path, "add", "-A")
    assert "spec-sha-drift" in [f.rule for f in run_spec_drift_check(tmp_path, cfg)]

    # A sha that is not a commit in this repository fails closed.
    spec.write_text(
        "// covered_files: src/impl.py\n// last_checked_sha: " + "0" * 40 + "\n", encoding="utf-8"
    )
    unknown = run_spec_drift_check(tmp_path, cfg)
    assert [f.rule for f in unknown] == ["invalid-drift-sha"]
    assert "not found in repository history" in unknown[0].message


def test_spec_drift_sha_anchor_outside_git_fails_closed(tmp_path: Path) -> None:
    (tmp_path / "specs").mkdir()
    (tmp_path / "impl.py").write_text("v = 1\n", encoding="utf-8")
    (tmp_path / "specs" / "m.qnt").write_text(
        "// covered_files: impl.py\n// last_checked_sha: abcdef0\n", encoding="utf-8"
    )
    findings = run_spec_drift_check(tmp_path, SpecDriftConfig())
    assert [f.rule for f in findings] == ["invalid-drift-sha"]


# --------------------------------------------------------------------------
# cache
# --------------------------------------------------------------------------


def test_expand_input_globs_skips_links_and_excluded_dirs(tmp_path: Path) -> None:
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "a.py").write_text("a", encoding="utf-8")
    (tmp_path / "src" / "pkg" / "b.py").write_text("b", encoding="utf-8")
    (tmp_path / "src" / "node_modules").mkdir()
    (tmp_path / "src" / "node_modules" / "c.py").write_text("c", encoding="utf-8")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "d.py").write_text("d", encoding="utf-8")
    (tmp_path / "src" / "link.py").symlink_to(tmp_path / "src" / "a.py")

    assert expand_input_globs(tmp_path, ("src/**/*.py",)) == (
        "src/a.py",
        "src/pkg/b.py",
    )
    # Directories matched by a glob are not files; duplicates collapse; output is sorted.
    assert expand_input_globs(tmp_path, ("src/*", "src/pkg/b.py", "src/a.py")) == (
        "src/a.py",
        "src/pkg/b.py",
    )
    # Direct paths obey the same skip rules as globbed ones.
    assert expand_input_globs(tmp_path, (".venv/d.py", "src/link.py", "missing.py")) == ()
    (tmp_path / "alias").symlink_to(tmp_path / "src")
    assert expand_input_globs(tmp_path, ("alias/*.py", "alias/pkg/b.py"), strict=False) == ()
    assert expand_input_globs(tmp_path, ("src/*.py",), strict=True, include_symlinks=True) == (
        "src/a.py",
        "src/link.py",
    )
    assert expand_input_globs(tmp_path, (".venv/d.py",), skip_dirs=frozenset()) == (".venv/d.py",)
    assert expand_input_globs(tmp_path, ()) == ()


def test_input_links_must_resolve_inside_workspace(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "outside").write_text("outside")
    for name in ("outside", "dangling"):
        (root / name).symlink_to(tmp_path / name)
        assert expand_input_globs(root, (name,), include_symlinks=True) == ()
        with pytest.raises(UnsafeInput):
            expand_input_globs(root, (name,), strict=True, include_symlinks=True)


def test_gate_input_digest_covers_commands_env_toolchain_and_undeclared(tmp_path: Path) -> None:
    (tmp_path / "in.txt").write_text("x", encoding="utf-8")
    base = GateSpec(name="g", commands=(("run", "a"),), inputs=("in.txt",))
    d0 = compute_gate_input_digest(tmp_path, base, "tc1")
    assert d0.declared is True and d0.file_count == 1 and d0.files == ("in.txt",)
    assert d0 == compute_gate_input_digest(tmp_path, base, "tc1")

    variants = [
        (GateSpec(name="h", commands=(("run", "a"),), inputs=("in.txt",)), "tc1"),
        (GateSpec(name="g", commands=(("run", "b"),), inputs=("in.txt",)), "tc1"),
        (GateSpec(name="g", commands=(("run", "a"),), inputs=("in.txt",), env={"K": "1"}), "tc1"),
        (base, "tc2"),
    ]
    digests = {compute_gate_input_digest(tmp_path, spec, tc).digest for spec, tc in variants}
    assert len(digests) == len(variants) and d0.digest not in digests

    # Declared inputs that match nothing are still a declared (empty) read-set.
    none = compute_gate_input_digest(
        tmp_path, GateSpec(name="g", commands=(("run", "a"),), inputs=("nope/*",))
    )
    assert none.declared is True and none.file_count == 0

    undeclared = compute_gate_input_digest(tmp_path, GateSpec(name="g", commands=(("run", "a"),)))
    assert undeclared.declared is False and undeclared.files == ()
    assert undeclared.digest not in digests | {d0.digest, none.digest}


def test_step_cache_get_rejects_corrupt_or_non_passing_rows(tmp_path: Path) -> None:
    cache = StepCache(tmp_path / "deep" / "dir" / "cache.sqlite")
    assert cache.db_path.is_file()
    assert cache.get("g", "d") is None
    assert cache.ledger_count() == 0

    good = {
        "run_id": "r",
        "outputs_digest": "a" * 64,
        "exit": 0,
        "status": "PASSED",
        "commands": [dict(cmd=["true"], stdout="", stderr="", returncode=0, timed_out=False)],
        "gate": "g",
        "verdict": "PASSED",
        "ok": True,
        "tree_clean": True,
    }
    cache.put(run_id="r1", gate_name="g", input_digest="d", receipt=good)
    cache.put(run_id="r2", gate_name="g", input_digest="d", receipt={**good, "n": 2})
    hit = cache.get("g", "d")
    assert hit is not None and hit["n"] == 2
    # Head is overwritten, ledger is append-only.
    assert cache.ledger_count() == 2
    assert cache.get("g", "other") is None and cache.get("other", "d") is None

    for bad in (
        {"verdict": "FAILED", "ok": False, "tree_clean": True},
        {"verdict": "INFRA_FAIL", "ok": False, "tree_clean": True},
        {"verdict": "PASSED", "ok": False, "tree_clean": True},
        {"verdict": "PASSED", "ok": 1, "tree_clean": True},
        {"verdict": "PASSED", "ok": True, "tree_clean": False},
        {"verdict": "PASSED", "ok": True},
    ):
        with pytest.raises(ValueError, match="Refusing to cache"):
            cache.put(run_id="r3", gate_name="g", input_digest="d", receipt=bad)
    assert cache.ledger_count() == 2

    # Rows tampered with behind the cache's back are never served.
    def overwrite(payload: str) -> None:
        with sqlite3.connect(str(cache.db_path)) as conn:
            conn.execute("UPDATE cache_head SET receipt_json = ?", (payload,))

    for tampered in (
        "{ not json",
        "[1, 2]",
        json.dumps({**good, "verdict": "FAILED"}),
        json.dumps({**good, "ok": "true"}),
        json.dumps({**good, "tree_clean": False}),
    ):
        overwrite(tampered)
        assert cache.get("g", "d") is None, tampered


# --------------------------------------------------------------------------
# runner
# --------------------------------------------------------------------------


def test_watched_tree_digest_tracks_content_names_and_artifacts(tmp_path: Path) -> None:
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "a.py").write_text("a", encoding="utf-8")
    (tmp_path / "cfg.toml").write_text("k = 1", encoding="utf-8")
    watched = ("src", "cfg.toml", "missing-dir")
    forbidden = ("__pycache__", ".cache")

    d0, v0 = compute_watched_tree_digest(tmp_path, watched, forbidden)
    assert v0 == []
    assert (d0, v0) == compute_watched_tree_digest(tmp_path, watched, forbidden)

    # Empty directories and symlinks do not change the digest.
    (tmp_path / "src" / "empty").mkdir()
    (tmp_path / "src" / "link.py").symlink_to(tmp_path / "src" / "a.py")
    (tmp_path / "linked-root").symlink_to(tmp_path / "src")
    assert compute_watched_tree_digest(tmp_path, (*watched, "linked-root"), forbidden)[0] == d0

    (tmp_path / "cfg.toml").write_text("k = 2", encoding="utf-8")
    d1, _ = compute_watched_tree_digest(tmp_path, watched, forbidden)
    assert d1 != d0
    (tmp_path / "src" / "a.py").rename(tmp_path / "src" / "b.py")
    d2, _ = compute_watched_tree_digest(tmp_path, watched, forbidden)
    assert d2 != d1

    # Forbidden names anywhere below a watched dir, and any .pyc, are violations
    # and are excluded from the digest itself.
    (tmp_path / "src" / "pkg" / "__pycache__").mkdir()
    (tmp_path / "src" / "pkg" / "__pycache__" / "m.cpython-312.pyc").write_bytes(b"x")
    (tmp_path / "src" / "stray.pyc").write_bytes(b"x")
    (tmp_path / "src" / ".cache").write_text("x", encoding="utf-8")
    d3, v3 = compute_watched_tree_digest(tmp_path, watched, forbidden)
    assert d3 == d2
    assert v3 == [
        "src/.cache",
        "src/pkg/__pycache__",
        "src/stray.pyc",
    ]


Mutator = Callable[[dict[str, Any]], object]


def _passing_receipt() -> dict[str, Any]:
    return {
        "verdict": "PASSED",
        "ok": True,
        "expected_targets": ["lint", "test"],
        "gates": [
            {"gate": "lint", "verdict": "PASSED", "ok": True, "tree_clean": True},
            {"gate": "test", "verdict": "PASSED", "ok": True, "tree_clean": True},
        ],
    }


def test_verify_receipt_accepts_consistent_receipts() -> None:
    assert inspect_manifest(_passing_receipt()) == (True, [])
    assert inspect_manifest(_passing_receipt(), required_targets=["test"]) == (True, [])

    failing = _passing_receipt()
    failing["verdict"] = "FAILED"
    failing["ok"] = False
    failing["gates"][1] = {"gate": "test", "verdict": "FAILED", "ok": False, "tree_clean": True}
    assert inspect_manifest(failing) == (True, [])


def test_verify_receipt_rejects_every_inconsistency() -> None:
    def errors_after(mutate: Mutator, **kwargs: Any) -> list[str]:
        receipt = _passing_receipt()
        mutate(receipt)
        ok, errs = inspect_manifest(receipt, **kwargs)
        assert ok is False and errs
        return errs

    def set_key(key: str, value: Any) -> Mutator:
        return lambda r: r.__setitem__(key, value)

    def set_gate(idx: int, key: str, value: Any) -> Mutator:
        return lambda r: r["gates"][idx].__setitem__(key, value)

    manifest = "Receipt missing non-empty expected_targets list"
    assert errors_after(lambda r: r.pop("expected_targets")) == [manifest]
    assert errors_after(set_key("expected_targets", [])) == [manifest]
    assert errors_after(set_key("expected_targets", "lint")) == [manifest]
    assert errors_after(set_key("expected_targets", ["lint", 3])) == [manifest]

    assert "Receipt missing gates list" in errors_after(lambda r: r.pop("gates"))
    assert "Receipt missing gates list" in errors_after(set_key("gates", {"lint": "PASSED"}))
    # An empty gates list can never back a PASSED claim.
    empty = errors_after(set_key("gates", []))
    assert "Missing expected gate results: ['lint', 'test']" in empty
    assert "Receipt claims PASSED despite failing/missing gates" in empty

    assert "Receipt missing required targets: ['deploy']" in errors_after(
        lambda r: None, required_targets=["test", "deploy"]
    )
    assert "Receipt expected_targets contains duplicate entries" in errors_after(
        set_key("expected_targets", ["lint", "test", "lint"])
    )

    assert "Gate entry 0 is not an object" in errors_after(
        lambda r: r["gates"].__setitem__(0, "lint: PASSED")
    )
    assert "Gate entry 1 missing gate name" in errors_after(set_gate(1, "gate", ""))
    assert "Gate entry 1 missing gate name" in errors_after(set_gate(1, "gate", 7))
    assert "Duplicate gate result for 'lint'" in errors_after(set_gate(1, "gate", "lint"))
    assert "Invalid verdict for 'lint': 'SKIPPED'" in errors_after(
        set_gate(0, "verdict", "SKIPPED")
    )
    assert "Invalid verdict for 'lint': None" in errors_after(
        lambda r: r["gates"][0].pop("verdict")
    )
    assert "Mismatched verdict/ok fields for 'lint'" in errors_after(set_gate(0, "ok", False))
    assert "Mismatched verdict/ok fields for 'lint'" in errors_after(set_gate(0, "ok", "true"))
    assert "Gate 'test' marked PASSED with tree_clean != True" in errors_after(
        set_gate(1, "tree_clean", False)
    )
    assert "Gate 'test' marked PASSED with tree_clean != True" in errors_after(
        lambda r: r["gates"][1].pop("tree_clean")
    )

    dropped = errors_after(lambda r: r["gates"].pop())
    assert "Missing expected gate results: ['test']" in dropped
    extra = errors_after(
        lambda r: r["gates"].append(
            {"gate": "sneaky", "verdict": "PASSED", "ok": True, "tree_clean": True}
        )
    )
    assert "Unexpected gate results not in manifest: ['sneaky']" in extra
    assert "Receipt claims PASSED despite failing/missing gates" in extra

    assert "Invalid top-level verdict: 'GREEN'" in errors_after(set_key("verdict", "GREEN"))
    assert "Top-level verdict disagrees with gate results" in errors_after(set_key("ok", False))
    assert "Top-level verdict disagrees with gate results" in errors_after(
        set_key("verdict", "FAILED")
    )

    def one_failed_but_top_ok(receipt: dict[str, Any]) -> None:
        receipt["gates"][0].update({"verdict": "FAILED", "ok": False})
        receipt["verdict"] = "FAILED"

    assert "Receipt claims PASSED despite failing/missing gates" in errors_after(
        one_failed_but_top_ok
    )


def _gate_cfg(root: Path, body: str) -> Any:
    (root / "src").mkdir(exist_ok=True)
    (root / "shadow-stack.toml").write_text(
        '[project]\nname = "edge"\nwatched_paths = ["src", "shadow-stack.toml"]\n' + body,
        encoding="utf-8",
    )
    return load_config(root)


def test_runner_blocks_run_when_tree_is_dirty_before_start(tmp_path: Path) -> None:
    cfg = _gate_cfg(
        tmp_path,
        f'[gates.a]\ncommands = [["{PY}", "-c", "open(\'ran.txt\', \'w\').close()"]]\n',
    )
    (tmp_path / "src" / "__pycache__").mkdir()
    summary = run_gates(cfg, ["all"], use_cache=False)
    assert summary.verdict == "INFRA_FAIL" and summary.ok is False
    (gate,) = summary.gates
    assert "Forbidden cache artifacts present before run" in gate["error"]
    assert gate["commands"] == [] and gate["tree_clean"] is False
    # The command never ran.
    assert not (tmp_path / "ran.txt").exists()


def test_runner_flags_artifacts_left_behind_and_never_caches_them(tmp_path: Path) -> None:
    cfg = _gate_cfg(
        tmp_path,
        f"""
[gates.litter]
commands = [["{PY}", "-c", "import os; os.makedirs('src/.pytest_cache', exist_ok=True)"]]
inputs = ["shadow-stack.toml"]
""",
    )
    first = run_gates(cfg, ["all"], use_cache=True)
    assert first.verdict == "INFRA_FAIL"
    (gate,) = first.gates
    assert gate["commands"][0]["returncode"] == 0
    assert "Forbidden cache artifacts left behind: ['src/.pytest_cache']" in gate["error"]
    assert gate["artifact_violations"] == ["src/.pytest_cache"]
    assert StepCache(tmp_path / ".flows" / "step-cache.sqlite").ledger_count() == 0


def test_runner_enforces_zero_test_vacuity_and_stops_at_first_failure(tmp_path: Path) -> None:
    cfg = _gate_cfg(
        tmp_path,
        f"""
[gates.test]
commands = [
  ["{PY}", "-c", "print('collected 0 items')"],
  ["{PY}", "-c", "open('second.txt', 'w').close()"],
]

[gates.multi]
commands = [
  ["{PY}", "-c", "print('1 passed')"],
  ["{PY}", "-c", "import sys; sys.exit(5)"],
  ["{PY}", "-c", "open('third.txt', 'w').close()"],
]
required = false
""",
    )
    vacuous = run_gates(cfg, ["test"], use_cache=False)
    assert vacuous.verdict == "FAILED"
    (gate,) = vacuous.gates
    assert "zero tests" in gate["error"]
    assert len(gate["commands"]) == 1 and not (tmp_path / "second.txt").exists()

    multi = run_gates(cfg, ["multi"], use_cache=False)
    assert multi.verdict == "FAILED"
    assert [c["returncode"] for c in multi.gates[0]["commands"]] == [0, 5]
    assert not (tmp_path / "third.txt").exists()

    # The same output is accepted once the vacuity guard is switched off.
    relaxed = _gate_cfg(
        tmp_path,
        f"""
[vacuity]
forbid_zero_tests = false

[gates.test]
commands = [["{PY}", "-c", "print('collected 0 items')"]]
""",
    )
    assert run_gates(relaxed, ["test"], use_cache=False).verdict == "PASSED"


def test_runner_cache_rules_env_and_receipt_files(tmp_path: Path) -> None:
    cfg = _gate_cfg(
        tmp_path,
        f"""
[gates.declared]
commands = [["{PY}", "-c", "import os; print(os.environ['MARK'], os.environ['PYTHONDONTWRITEBYTECODE'])"]]
inputs = ["src/**/*"]
env = {{ MARK = "from-gate-env" }}

[gates.undeclared]
commands = [["{PY}", "-c", "print('x' * 70000)"]]

[gates.uncached]
commands = [["{PY}", "-c", "pass"]]
inputs = ["src/**/*"]
allow_cache = false
""",
    )
    (tmp_path / "src" / "a.txt").write_text("1", encoding="utf-8")
    _git_repo(tmp_path)
    (tmp_path / ".gitignore").write_text(".runs/\n.flows/\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-m", "init")
    first = run_gates(cfg, None, use_cache=True)
    assert first.verdict == "PASSED"
    assert verify_receipt(json.loads(first.receipt_path.read_text(encoding="utf-8"))) == (True, [])
    assert first.expected_targets == ("declared", "uncached", "undeclared")
    by_name = {g["gate"]: g for g in first.gates}
    assert by_name["declared"]["commands"][0]["stdout"].split() == ["from-gate-env", "1"]
    assert by_name["declared"]["read_set_file_count"] == 1
    long_out = by_name["undeclared"]["commands"][0]["stdout"]
    assert long_out.endswith("...[truncated]") and len(long_out) < 70000

    second = run_gates(cfg, [], use_cache=True)
    hits = {g["gate"]: g["cache_hit"] for g in second.gates}
    # Only gates with declared inputs and allow_cache are ever served from cache.
    assert hits == {"declared": True, "undeclared": False, "uncached": False}

    (tmp_path / "src" / "a.txt").write_text("2", encoding="utf-8")
    _git(tmp_path, "commit", "-m", "update input", "src/a.txt")
    third = run_gates(cfg, ["declared"], use_cache=True)
    assert third.gates[0]["cache_hit"] is False

    receipts_dir = tmp_path / ".runs" / "gates"
    assert third.receipt_path.parent == receipts_dir
    assert "-declared-" in third.receipt_path.name
    latest: Any = json.loads((receipts_dir / "latest.json").read_text(encoding="utf-8"))
    on_disk: Any = json.loads(third.receipt_path.read_text(encoding="utf-8"))
    assert latest == on_disk
    assert latest["run_id"] == third.run_id and latest["project"] == "edge"
    assert verify_receipt(latest) == (False, ["targeted run"])
    assert verify_receipt(latest, required_targets=["declared"]) == (True, [])
    assert not list(receipts_dir.glob("*.tmp"))


def test_runner_timeout_is_infra_fail_with_partial_record(tmp_path: Path) -> None:
    cfg = _gate_cfg(
        tmp_path,
        f"""
[gates.slow]
commands = [["{PY}", "-c", "import time; time.sleep(30)"]]
timeout_seconds = 0.3
""",
    )
    summary = run_gates(cfg, ["slow"], use_cache=False)
    assert summary.verdict == "INFRA_FAIL"
    (gate,) = summary.gates
    assert "hard wall-clock cap (0.3s)" in gate["error"]
    assert gate["commands"][0]["timed_out"] is True and gate["commands"][0]["returncode"] == 124
    assert gate["duration_seconds"] < 10


# --------------------------------------------------------------------------
# replay
# --------------------------------------------------------------------------


def test_validate_itf_trace_shapes(tmp_path: Path) -> None:
    trace = tmp_path / "t.itf.json"
    assert validate_itf_trace(trace)[0] is False  # missing file

    for body, fragment in (
        ("{ nope", "Invalid JSON trace"),
        ("[]", "root must be an object"),
        ("{}", "empty or missing 'states'"),
        ('{"states": []}', "empty or missing 'states'"),
        ('{"states": {"0": {}}}', "empty or missing 'states'"),
    ):
        trace.write_text(body, encoding="utf-8")
        ok, detail = validate_itf_trace(trace)
        assert ok is False and fragment in detail, body

    trace.write_text('{"states": [{}, {}, {}]}', encoding="utf-8")
    assert validate_itf_trace(trace) == (True, "3 states")


def _adapter(tmp_path: Path, script_body: str, **kwargs: Any) -> ReplayAdapterConfig:
    script = tmp_path / "adapter.py"
    script.write_text(script_body, encoding="utf-8")
    return ReplayAdapterConfig(
        name="a", trace_glob="traces/*.itf.json", command=(PY, "-B", str(script)), **kwargs
    )


def test_replay_adapter_fail_closed_paths(tmp_path: Path) -> None:
    honest = "import os, sys\nsys.exit(1 if os.environ.get('REPLAY_MUTANT') == '1' else 0)\n"
    adapter = _adapter(tmp_path, honest)

    none = run_adapter(tmp_path, adapter)
    assert none.verdict == "INFRA_FAIL" and none.files_checked == 0
    assert "No ITF traces matched" in none.message

    traces = tmp_path / "traces"
    traces.mkdir()
    (traces / "a.itf.json").write_text('{"states": [{}]}', encoding="utf-8")
    (traces / "b.itf.json").write_text('{"states": []}', encoding="utf-8")
    invalid = run_adapter(tmp_path, adapter)
    assert invalid.verdict == "INFRA_FAIL" and invalid.files_checked == 2
    assert "b.itf.json has empty or missing 'states'" in invalid.message

    (traces / "b.itf.json").write_text('{"states": [{}, {}]}', encoding="utf-8")
    good = run_adapter(tmp_path, adapter)
    assert (good.verdict, good.mutant_checked, good.mutant_killed) == ("PASSED", True, True)
    assert good.files_checked == 2

    skipped = run_adapter(tmp_path, adapter, verify_mutant=False)
    assert (skipped.verdict, skipped.mutant_checked) == ("PASSED", False)
    opt_out = run_adapter(tmp_path, _adapter(tmp_path, honest, require_mutant_fail=False))
    assert (opt_out.verdict, opt_out.mutant_checked) == ("PASSED", False)

    # Baseline failure reports the adapter's own diagnostic, stderr first.
    failing = _adapter(
        tmp_path,
        "import sys\nprint('out detail')\nprint('err detail', file=sys.stderr)\nsys.exit(4)\n",
    )
    failed = run_adapter(tmp_path, failing)
    assert failed.verdict == "FAILED" and failed.mutant_checked is False
    assert "Baseline replay failed on traces/a.itf.json: err detail" in failed.message
    quiet = run_adapter(tmp_path, _adapter(tmp_path, "raise SystemExit(4)\n"))
    assert quiet.message.endswith("exit 4")

    # Custom mutant variable names are honoured.
    custom = _adapter(
        tmp_path,
        "import os, sys\nsys.exit(1 if os.environ.get('BREAK_IT') == 'on' else 0)\n",
        mutant_env_var="BREAK_IT",
        mutant_env_value="on",
    )
    assert run_adapter(tmp_path, custom).mutant_killed is True
    survived = run_adapter(tmp_path, _adapter(tmp_path, honest, mutant_env_var="OTHER"))
    assert survived.verdict == "FAILED" and "Mutant survived (OTHER=1 exited 0)" in survived.message


def test_replay_adapter_infra_failures(tmp_path: Path) -> None:
    traces = tmp_path / "traces"
    traces.mkdir()
    (traces / "a.itf.json").write_text('{"states": [{}]}', encoding="utf-8")

    ghost = ReplayAdapterConfig(
        name="ghost", trace_glob="traces/*.itf.json", command=("no-such-adapter-binary-xyz",)
    )
    missing = run_adapter(tmp_path, ghost)
    assert missing.verdict == "INFRA_FAIL" and "Baseline replay infra failure" in missing.message

    slow = _adapter(tmp_path, "import time\ntime.sleep(30)\n", timeout_seconds=0.3)
    timed_out = run_adapter(tmp_path, slow)
    assert timed_out.verdict == "INFRA_FAIL" and "exceeded timeout" in timed_out.message

    # A mutant run that hangs is an infrastructure failure, not a kill.
    hang_on_mutant = _adapter(
        tmp_path,
        "import os, time\nif os.environ.get('REPLAY_MUTANT') == '1':\n    time.sleep(30)\n",
        timeout_seconds=1.5,
    )
    hung = run_adapter(tmp_path, hang_on_mutant)
    assert hung.verdict == "INFRA_FAIL"
    assert hung.mutant_checked is True and hung.mutant_killed is False
    assert "Mutant replay infra failure" in hung.message


def test_log_checker_paths(tmp_path: Path) -> None:
    script = tmp_path / "check.py"
    script.write_text(
        "import sys\n"
        "bad = [p for p in sys.argv[1:] if 'BAD' in open(p, encoding='utf-8').read()]\n"
        "print('violations: ' + ', '.join(bad))\n"
        "sys.exit(1 if bad else 0)\n",
        encoding="utf-8",
    )

    def checker(**kwargs: Any) -> LogCheckerConfig:
        return LogCheckerConfig(
            name="logs", log_glob="logs/*.log", command=(PY, "-B", str(script)), **kwargs
        )

    closed = run_log_checker(tmp_path, checker())
    assert closed.verdict == "INFRA_FAIL" and "(fail-closed)" in closed.message
    allowed = run_log_checker(tmp_path, checker(allow_empty_logs=True))
    assert allowed.verdict == "PASSED" and allowed.files_checked == 0

    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "1.log").write_text("fine\n", encoding="utf-8")
    (tmp_path / "logs" / "2.log").write_text("fine\n", encoding="utf-8")
    passed = run_log_checker(tmp_path, checker())
    assert passed.verdict == "PASSED" and passed.files_checked == 2
    assert passed.kind == "log-checker" and passed.mutant_checked is False

    (tmp_path / "logs" / "2.log").write_text("BAD\n", encoding="utf-8")
    failed = run_log_checker(tmp_path, checker())
    assert failed.verdict == "FAILED"
    assert "Log invariant violation: violations: logs/2.log" in failed.message

    ghost = LogCheckerConfig(name="g", log_glob="logs/*.log", command=("no-such-checker-xyz",))
    assert run_log_checker(tmp_path, ghost).verdict == "INFRA_FAIL"

    # Adapters run before log checkers and every outcome is reported.
    cfg = ReplayConfig(
        adapters=(ReplayAdapterConfig(name="none", trace_glob="x/*.json", command=(PY,)),),
        log_checkers=(checker(),),
    )
    assert [(o.kind, o.verdict) for o in run_all_replays(tmp_path, cfg)] == [
        ("itf-replay", "INFRA_FAIL"),
        ("log-checker", "FAILED"),
    ]
    assert run_all_replays(tmp_path, ReplayConfig()) == []


# --------------------------------------------------------------------------
# vacuity
# --------------------------------------------------------------------------

_HEADER = "// covered_files: src/a.py\n// last_checked_sha: abcdef0\n"


def test_quint_spec_checks() -> None:
    good = _HEADER + "module m {\n  action step = true\n  val safetyInv = x > 0\n}\n"
    assert check_quint_spec("m.qnt", good, True) == []

    def rules(text: str, require_headers: bool = True) -> list[str]:
        return [f.rule for f in check_quint_spec("m.qnt", text, require_headers)]

    assert rules(good.replace(_HEADER, "")) == ["missing-spec-header"]
    assert rules(good.replace(_HEADER, ""), require_headers=False) == []
    assert rules("// covered_files: a\nmodule m { action a = true\n val inv = x }\n") == [
        "missing-spec-header"
    ]
    assert rules(_HEADER + "module m {\n  val inv = x > 0\n}\n") == ["quint-no-actions"]
    assert rules(_HEADER + "module m {\n  action step = true\n}\n") == ["quint-no-invariant"]

    for trivial in ("val inv = true", "  pure val Inv = true  ", "val safety_inv: bool = true"):
        found = check_quint_spec("m.qnt", _HEADER + f"action a = true\n{trivial}\n", True)
        assert [(f.rule, f.line) for f in found] == [("quint-trivial-invariant", 4)], trivial
    # Not trivial: a real expression that merely starts with `true`.
    assert rules(_HEADER + "action a = true\nval inv = true and x > 0\n") == []

    assert rules(_HEADER + "action a = assume( false )\nval inv = x\n") == ["quint-assume-false"]
    # Commented-out code neither counts as structure nor as a violation.
    commented = _HEADER + "// action a = true\n// val inv = true\n// assume(false)\n"
    assert rules(commented) == ["quint-no-actions", "quint-no-invariant"]


def test_dafny_spec_checks() -> None:
    clean = _HEADER + "method M(x: int) returns (y: int)\n  ensures y == x\n{ y := x; }\n"
    assert check_dafny_spec("p.dfy", clean, True) == []
    assert [f.rule for f in check_dafny_spec("p.dfy", "method M() {}\n", True)] == [
        "missing-spec-header"
    ]
    assert check_dafny_spec("p.dfy", "method M() {}\n", False) == []

    bypasses = (
        ("method {:verify false} M() {}", [("dafny-verify-false", 3)]),
        ("lemma {:axiom} L()", [("dafny-axiom", 3), ("dafny-bodyless-proof", 3)]),
        ("  assume false;", [("dafny-assume-false", 3)]),
        ("  ensures true", [("dafny-ensures-true", 3)]),
        ("  decreases *", [("dafny-decreases-star", 3)]),
    )
    for line, expected in bypasses:
        found = check_dafny_spec("p.dfy", _HEADER + line + "\n", True)
        assert [(f.rule, f.line) for f in found] == expected, line
    # `assume {:axiom} false` is two bypasses on one line.
    double = check_dafny_spec("p.dfy", _HEADER + "assume {:axiom} false;\n", True)
    assert sorted(f.rule for f in double) == ["dafny-assume-false", "dafny-axiom"]
    assert check_dafny_spec("p.dfy", _HEADER + "// assume false;\nensures true ==> x\n", True) == []


def test_command_file_checks() -> None:
    makefile = (
        "verify:\n"
        "\tquint run --invariant=inv specs/a.qnt\n"
        "\tquint run --max-steps=5 specs/b.qnt\n"
        "\tquint run --invariant inv specs/c.qnt && quint run specs/d.qnt\n"
        "\tquint typecheck specs/e.qnt\n"
        "\tquint run --mbt --out-itf=t.json specs/f.qnt\n"
    )
    found = check_command_file("Makefile", makefile)
    assert [(f.line, f.rule) for f in found] == [
        (3, "quint-run-missing-invariant"),
        (4, "quint-run-missing-invariant"),
        (6, "quint-run-missing-invariant"),
    ]

    toml = """
[gates.model]
commands = [
  ["quint", "run", "--max-samples=10", "specs/a.qnt"],
  ["npx", "/usr/local/bin/quint", "run", "specs/b.qnt"],
  ["quint", "run", "--invariant", "inv", "specs/c.qnt"],
  ["quint", "run", "--invariant=inv", "specs/d.qnt"],
  ["quint", "typecheck", "specs/e.qnt"],
  ["echo", "quint"],
]

[gates.odd]
commands = "not-a-list"

[gates.mixed]
commands = [["quint", 1], "quint-run"]
"""
    toml_found = check_command_file("shadow-stack.toml", toml)
    assert [f.message for f in toml_found] == [
        "Gate 'model' invokes quint run without --invariant=<name>",
        "Gate 'model' invokes quint run without --invariant=<name>",
    ]
    # Unparseable or gate-less TOML degrades to the line scanner only.
    assert check_command_file("x.toml", "gates = [\n") == []
    assert check_command_file("x.toml", "gates = 3\n") == []
    assert check_command_file("x.toml", "[gates]\na = 3\n") == []
    broken = check_command_file("x.toml", "[broken\ncmd = 'quint run specs/a.qnt'\n")
    assert [(f.line, f.rule) for f in broken] == [(2, "quint-run-missing-invariant")]


def test_test_output_vacuity_patterns() -> None:
    def rules(output: str) -> list[str]:
        return [f.rule for f in check_test_output_vacuity("test", output)]

    assert rules("===== 12 passed in 0.5s =====") == []
    assert rules("12 passed, 3 skipped in 0.5s") == []
    assert rules("10 passed, 0 failed") == []
    assert rules("ok  \texample.com/pkg\t0.01s") == []
    assert rules("running 4 tests\ntest result: ok. 4 passed; 0 failed") == []
    assert rules("") == []

    assert rules("collected 0 items") == ["pytest-zero-tests"]
    assert rules("no tests ran in 0.01s") == ["pytest-zero-tests"]
    assert rules(" 0 pass\n 0 fail") == ["bun-zero-tests"]
    assert rules("0 passed, 0 failed") == ["js-zero-tests"]
    assert rules("?   \texample.com/pkg\t[no test files]") == ["go-no-tests"]
    assert rules("running 0 tests") == ["cargo-zero-tests"]
    assert rules("===== 4 skipped in 0.1s =====") == ["pytest-all-skipped"]
    assert rules("0 passed, 4 skipped") == []
    assert rules("0 passed, 4 skipped in 0.1s") == ["pytest-all-skipped"]
    finding = check_test_output_vacuity("unit", "collected 0 items")[0]
    assert finding.path == "gate:unit" and "zero tests" in finding.message


def test_run_vacuity_check_scans_specs_and_command_files(tmp_path: Path) -> None:
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs" / "m.qnt").write_text("module m {}\n", encoding="utf-8")
    (tmp_path / "specs" / "p.dfy").write_text("lemma {:axiom} L()\n", encoding="utf-8")
    (tmp_path / "Makefile").write_text("v:\n\tquint run specs/m.qnt\n", encoding="utf-8")
    cfg = VacuityConfig(require_spec_headers=False)
    found = run_vacuity_check(tmp_path, cfg)
    assert sorted((f.path, f.rule) for f in found) == [
        ("Makefile", "quint-run-missing-invariant"),
        ("specs/m.qnt", "quint-no-actions"),
        ("specs/m.qnt", "quint-no-invariant"),
        ("specs/p.dfy", "dafny-axiom"),
        ("specs/p.dfy", "dafny-bodyless-proof"),
    ]
    nothing = VacuityConfig(quint_globs=(), dafny_globs=(), command_files=())
    assert run_vacuity_check(tmp_path, nothing) == []


# --------------------------------------------------------------------------
# scaffold
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("manifest", "lang", "test_command"),
    [
        ("pyproject.toml", "python", '["pytest"]'),
        ("setup.py", "python", '["pytest"]'),
        ("package.json", "ts", '["npm", "test"]'),
        ("go.mod", "go", '["go", "test", "./..."]'),
        ("Cargo.toml", "rust", '["cargo", "test"]'),
        ("foundry.toml", "solidity", '["forge", "test"]'),
        ("README.txt", "generic", "# [gates.test]"),
    ],
)
def test_init_detects_language_and_emits_loadable_config(
    tmp_path: Path, manifest: str, lang: str, test_command: str
) -> None:
    (tmp_path / manifest).write_text("", encoding="utf-8")
    assert detect_language(tmp_path) == lang
    detected, created = init_repo(tmp_path)
    assert detected == lang
    text = (tmp_path / "shadow-stack.toml").read_text(encoding="utf-8")
    assert test_command in text
    names = sorted(p.relative_to(tmp_path).as_posix() for p in created)
    assert {"AGENTS.md", "playbooks/PRINCIPLES.md", "shadow-stack.toml"} <= set(names)

    # The scaffold always yields a config that loads, with a valid gate DAG.
    cfg = load_config(tmp_path)
    assert cfg.project_name == tmp_path.name
    assert {"hygiene", "vacuity", "drift"} <= set(cfg.gates)
    assert cfg.gates["drift"].allow_cache is False
    assert ("test" in cfg.gates) == (lang != "generic")
    report = run_doctor(tmp_path)
    assert report.ok is True and report.gate_count == len(cfg.gates)


def test_language_detection_precedence_and_unknown_lang(tmp_path: Path) -> None:
    for name in ("foundry.toml", "Cargo.toml", "go.mod", "package.json", "pyproject.toml"):
        (tmp_path / name).write_text("", encoding="utf-8")
    assert detect_language(tmp_path) == "python"
    (tmp_path / "pyproject.toml").unlink()
    assert detect_language(tmp_path) == "ts"
    assert detect_language(tmp_path / "does-not-exist") == "generic"
    # An unrecognised language falls back to the generic template.
    assert render_default_config("p", "cobol") == render_default_config("p", "generic")
    assert 'name = "p"' in render_default_config("p", "go")


def test_init_creates_missing_directory_and_is_idempotent(tmp_path: Path) -> None:
    target = tmp_path / "new" / "repo"
    _, created = init_repo(target, lang="go")
    assert target.is_dir() and len(created) >= 2
    assert init_repo(target, lang="go")[1] == []
    playbook = target / "playbooks" / "PRINCIPLES.md"
    playbook.write_text("local edits\n", encoding="utf-8")
    forced = init_repo(target, lang="rust", force=True)[1]
    assert len(forced) == len(created)
    assert playbook.read_text(encoding="utf-8") != "local edits\n"
    assert '["cargo", "test"]' in (target / "shadow-stack.toml").read_text(encoding="utf-8")


def test_doctor_reports_config_errors_and_explicit_config(tmp_path: Path) -> None:
    missing = run_doctor(tmp_path)
    assert (missing.ok, missing.config_ok, missing.tree_clean) == (False, False, False)
    assert "Config file not found" in missing.config_message
    assert missing.gate_count == 0 and "git" in missing.tools

    alt = tmp_path / "alt.toml"
    alt.write_text('[gates.a]\ncommands = [["true"]]\n', encoding="utf-8")
    report = run_doctor(tmp_path, alt)
    assert report.ok is True and report.config_message == "Loaded 1 gate(s) from alt.toml"


# --------------------------------------------------------------------------
# doom loop
# --------------------------------------------------------------------------


def test_failure_signature_normalization() -> None:
    a = normalize_failure_signature(
        "test", "  Fail at /tmp/pytest-1/x.py:10:4\n\t2026-01-02T03:04:05.123Z ptr=0xdeadbeef01  "
    )
    b = normalize_failure_signature(
        "test", "Fail at /tmp/other/run/y.py:999 2027-11-12 13:14:15 ptr=0x00aa11bb22"
    )
    assert a == b and a.startswith("test:") and len(a) == len("test:") + 16
    assert normalize_failure_signature("lint", "Fail") != normalize_failure_signature(
        "test", "Fail"
    )
    assert normalize_failure_signature("test", "Fail A") != normalize_failure_signature(
        "test", "Fail B"
    )
    # Only the first 300 normalized characters distinguish signatures.
    long = "x" * 300
    assert normalize_failure_signature("t", long + "tail-1") == normalize_failure_signature(
        "t", long + "tail-2"
    )

    assert compute_diff_hash("+a\n") != compute_diff_hash("+b\n")
    assert compute_diff_hash("+a  \n+b\n") == compute_diff_hash("+a\n+b")
    assert compute_diff_hash("index 1..2 100644\n+a\n") == compute_diff_hash("+a\n")


def test_extract_failure_signatures_from_gate_entries() -> None:
    receipt: dict[str, Any] = {
        "gates": [
            {"gate": "lint", "verdict": "PASSED"},
            "not-an-object",
            {"gate": "test", "verdict": "FAILED", "error": "boom", "commands": "odd"},
            {
                "gate": "types",
                "verdict": "FAILED",
                "commands": [
                    "odd",
                    {"returncode": 0, "stderr": "ignored"},
                    {"returncode": 2, "stderr": "", "stdout": "type error"},
                    {"returncode": 3},
                ],
            },
            {"gate": "bare", "verdict": "INFRA_FAIL"},
            {"verdict": "FAILED"},
            {"gate": "no-verdict"},
        ]
    }
    failing, signatures = extract_failure_signatures(receipt)
    assert failing == ("bare", "no-verdict", "test", "types", "unknown")
    assert len(signatures) == 5
    assert normalize_failure_signature("test", "boom") in signatures
    assert normalize_failure_signature("types", "type error | rc=3") in signatures
    # With no error text the verdict itself is the signature source.
    assert normalize_failure_signature("bare", "INFRA_FAIL") in signatures
    assert normalize_failure_signature("no-verdict", "INFRA_FAIL") in signatures
    passing = {"verdict": "PASSED", "ok": True, "gates": [{"gate": "a", "verdict": "PASSED"}]}
    assert extract_failure_signatures(passing) == ((), ())


def test_reviewer_selection_edge_cases() -> None:
    assert select_next_reviewer_family(()) is None
    assert select_next_reviewer_family(("", "  ")) is None
    # A pool containing only the author's family yields no reviewer: self-review is not allowed.
    assert select_next_reviewer_family(("anthropic",), author_family="anthropic") is None
    # Case, whitespace, and duplicates are normalized.
    families = (" Anthropic ", "OPENAI", "anthropic", "google")
    assert select_next_reviewer_family(families, author_family="ANTHROPIC ") == "openai"
    assert (
        select_next_reviewer_family(families, author_family="anthropic", recent_reviewers=["", " "])
        == "openai"
    )
    # Least recently used wins; unknown names in the history are ignored.
    assert (
        select_next_reviewer_family(
            families, recent_reviewers=["google", "mystery", "OpenAI", "anthropic", "openai"]
        )
        == "google"
    )
    assert (
        select_next_reviewer_family(
            families, author_family="google", recent_reviewers=["openai", "anthropic"]
        )
        == "openai"
    )


def _fail_receipt(path: Path, gate: str = "test", error: str = "boom") -> Path:
    path.write_text(
        json.dumps(
            {
                "verdict": "FAILED",
                "ok": False,
                "expected_targets": [gate],
                "gates": [{"gate": gate, "verdict": "FAILED", "ok": False, "error": error}],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_doom_loop_malformed_receipts_fail_closed_without_recording(tmp_path: Path) -> None:
    guard = DoomLoopGuard(tmp_path / "state" / "nested", DoomLoopConfig())
    receipt = tmp_path / "r.json"
    cases = (
        (None, "Missing gate receipt"),
        ("{ not json", "Unreadable gate receipt"),
        ('["PASSED"]', "root is not an object"),
        ('{"verdict": "PASSED", "ok": true, "gates": []}', "missing expected_targets"),
        (
            '{"verdict": "PASSED", "ok": true, "expected_targets": "all"}',
            "missing expected_targets",
        ),
    )
    for idx, (body, fragment) in enumerate(cases):
        if body is not None:
            receipt.write_text(body, encoding="utf-8")
        decision = guard.record_attempt(
            task_id="t",
            receipt_path=None if body is None else receipt,
            diff_text="+x",
            reviewer_family="openai",
        )
        assert decision.decision == "ESCALATE_MISSING_RECEIPT", idx
        assert decision.should_escalate is True and fragment in decision.reason
        assert decision.attempt_number == 1
    # Nothing was persisted for any of them.
    assert guard.load_state("t")["attempts"] == []
    assert not list((tmp_path / "state" / "nested").iterdir())


def test_doom_loop_stagnation_pass_reset_and_state_files(tmp_path: Path) -> None:
    cfg = DoomLoopConfig(
        max_retries_per_signature=10, max_identical_diff_count=10, max_consecutive_same_test_fail=3
    )
    guard = DoomLoopGuard(tmp_path / "loop", cfg)

    def attempt(idx: int, gate: str = "test") -> str:
        receipt = _fail_receipt(tmp_path / f"r{idx}.json", gate=gate, error=f"new error {idx}")
        return guard.record_attempt(
            task_id="feat/x y", receipt_path=receipt, diff_text=f"+attempt {idx}"
        ).decision

    # Distinct errors and diffs every time: only the stagnant failing set trips.
    assert [attempt(i) for i in range(3)] == ["CONTINUE", "CONTINUE", "ESCALATE_STAGNANT_FAILURE"]
    # A different failing set breaks the run of identical failures.
    assert attempt(3, gate="lint") == "CONTINUE"
    assert attempt(4) == "CONTINUE"

    # Task ids are sanitized into a single file name inside the state dir.
    assert [p.name for p in (tmp_path / "loop").iterdir()] == ["feat_x_y.json"]
    state = guard.load_state("feat/x y")
    assert [a["attempt"] for a in state["attempts"]] == [1, 2, 3, 4, 5]
    assert state["attempts"][0]["failing_gates"] == ["test"]
    assert state["attempts"][0]["passed"] is False

    guard.reset("feat/x y")
    guard.reset("feat/x y")
    assert list((tmp_path / "loop").iterdir()) == []
    assert guard.load_state("feat/x y")["attempts"] == []
    # An empty or blank task id maps to a stable default file.
    assert attempt(9) == "CONTINUE"
    guard.record_attempt(
        task_id="  ", receipt_path=_fail_receipt(tmp_path / "d.json"), diff_text=""
    )
    assert sorted(p.name for p in (tmp_path / "loop").iterdir()) == [
        "default.json",
        "feat_x_y.json",
    ]


def test_doom_loop_corrupt_state_file_is_rejected(tmp_path: Path) -> None:
    guard = DoomLoopGuard(tmp_path / "loop", DoomLoopConfig())
    (tmp_path / "loop" / "t.json").write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError, match="Corrupted doom-loop state file"):
        guard.load_state("t")
    with pytest.raises(ValueError, match="Corrupted doom-loop state file"):
        guard.record_attempt(
            task_id="t", receipt_path=_fail_receipt(tmp_path / "r.json"), diff_text=""
        )


def test_doom_loop_top_level_pass_claim_needs_passing_gates(tmp_path: Path) -> None:
    guard = DoomLoopGuard(tmp_path / "loop", DoomLoopConfig())
    receipt = tmp_path / "r.json"
    receipt.write_text(
        json.dumps(
            {
                "verdict": "PASSED",
                "ok": True,
                "expected_targets": ["test"],
                "gates": [{"gate": "test", "verdict": "FAILED", "ok": False, "error": "boom"}],
            }
        ),
        encoding="utf-8",
    )
    decision = guard.record_attempt(task_id="t", receipt_path=receipt, diff_text="")
    assert decision.decision == "ESCALATE_MISSING_RECEIPT"
    assert "Unverified gate receipt" in decision.reason
    assert guard.load_state("t")["attempts"] == []

    receipt.write_text(
        json.dumps(
            {
                "verdict": "PASSED",
                "ok": True,
                "expected_targets": ["test"],
                "gates": [{"gate": "test", "verdict": "PASSED", "ok": True, "tree_clean": True}],
            }
        ),
        encoding="utf-8",
    )
    done = guard.record_attempt(
        task_id="t", receipt_path=receipt, diff_text="", author_family="openai"
    )
    assert done.decision == "ESCALATE_MISSING_RECEIPT" and "unbound" in done.reason
