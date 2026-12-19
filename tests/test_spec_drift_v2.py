import subprocess
from pathlib import Path

import pytest

from shadow_stack.cli import main
from shadow_stack.config import SpecDriftConfig
from shadow_stack.spec_drift import compute_covered_digest, parse_spec_header, run_spec_drift_check


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", "user.name=test", "-c", "user.email=test@example.org", *args],
        cwd=cwd,
        text=True,
    ).strip()


def _init_repo(tmp_path: Path, *, object_format: str = "sha1", strict: bool = True) -> Path:
    args = ["init", "-b", "main"]
    if object_format != "sha1":
        args.extend(["--object-format", object_format])
    _git(tmp_path, *args)
    cfg = tmp_path / "shadow-stack.toml"
    cfg.write_text(
        "[spec_drift]\n"
        'base_ref="main"\n'
        "require_anchor_on_base=true\n"
        f"strict={'true' if strict else 'false'}\n"
        '[gates.a]\ncommands=[["true"]]\n'
    )
    return cfg


def test_squash(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = _init_repo(tmp_path)
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "base")
    _git(tmp_path, "switch", "-c", "feature")
    (tmp_path / "code.py").write_text("x=1")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "code")
    anchor = _git(tmp_path, "rev-parse", "HEAD")
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    header = f"// covered_files: **/*.py\n// last_checked_sha: {anchor}"
    spec.write_text(header)
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "spec")
    cmd = ["--root", str(tmp_path), "drift"]
    for span in ("main..feature", "main...feature"):
        assert main([*cmd, "--pr-range", span]) == 1
        out = capsys.readouterr()
        assert "anchor-not-on-base" in out.out + out.err
    _git(tmp_path, "switch", "main")
    _git(tmp_path, "merge", "--squash", "feature")
    _git(tmp_path, "commit", "-m", "squash")
    assert main([*cmd, "remap", "specs/a.dfy"]) == 0
    assert _git(tmp_path, "rev-parse", "HEAD") in capsys.readouterr().out
    assert spec.read_text() == header and not _git(tmp_path, "status", "--porcelain")
    assert main([*cmd, "remap", "../outside"]) == 1
    for span in ("missing..HEAD", "main..missing"):
        assert main([*cmd, "--pr-range", span]) == 1
    spec.write_text(header.replace(anchor, _git(tmp_path, "rev-parse", "HEAD")))
    assert main(cmd) == 0
    cfg.write_text(cfg.read_text().replace("main", "missing"))
    assert main(cmd) == 1
    cfg.write_text(cfg.read_text().replace("missing", "main"))
    spec.write_text(header.replace(anchor, "deadbeef"))
    assert main(cmd) == 1


def test_pr_range_deleted_spec_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _init_repo(tmp_path)
    (tmp_path / "code.py").write_text("x = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "init")
    sha = _git(tmp_path, "rev-parse", "HEAD")
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: code.py\n// last_checked_sha: {sha}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "add-spec")

    _git(tmp_path, "switch", "-c", "drop-spec")
    spec.unlink()
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-m", "delete-spec")

    assert main(["--root", str(tmp_path), "drift", "--pr-range", "main...drop-spec"]) == 1
    assert "spec-deleted" in capsys.readouterr().err


def test_annotated_tag_and_abbreviated_sha_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_repo(tmp_path)
    (tmp_path / "code.py").write_text("x = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "init")
    commit_sha = _git(tmp_path, "rev-parse", "HEAD")
    _git(tmp_path, "tag", "-a", "v1.0", "-m", "release tag")
    tag_oid = _git(tmp_path, "rev-parse", "v1.0")
    assert tag_oid != commit_sha

    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()

    # Annotated tag OID must be rejected everywhere.
    spec.write_text(f"// covered_files: code.py\n// last_checked_sha: {tag_oid}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "tag-anchor")
    cmd = ["--root", str(tmp_path), "drift"]
    assert main(cmd) == 1
    assert main([*cmd, "--pr-range", f"{commit_sha}..HEAD"]) == 1
    assert main([*cmd, "remap", "specs/a.dfy"]) == 1
    capsys.readouterr()

    # Abbreviated SHA prefix of a real commit must be rejected everywhere.
    short_sha = commit_sha[:8]
    spec.write_text(f"// covered_files: code.py\n// last_checked_sha: {short_sha}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "short-anchor")
    assert main(cmd) == 1
    assert main([*cmd, "--pr-range", f"{commit_sha}..HEAD"]) == 1
    assert main([*cmd, "remap", "specs/a.dfy"]) == 1


def test_sha256_repo_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _init_repo(tmp_path, object_format="sha256")
    (tmp_path / "code.py").write_text("x = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "base")

    _git(tmp_path, "switch", "-c", "feat")
    (tmp_path / "code.py").write_text("x = 2\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "code")
    feat_sha = _git(tmp_path, "rev-parse", "HEAD")
    assert len(feat_sha) == 64

    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: code.py\n// last_checked_sha: {feat_sha}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "spec")

    _git(tmp_path, "switch", "main")
    _git(tmp_path, "merge", "--squash", "feat")
    _git(tmp_path, "commit", "-m", "squash")
    squash_sha = _git(tmp_path, "rev-parse", "HEAD")
    assert len(squash_sha) == 64

    cmd = ["--root", str(tmp_path), "drift"]
    assert main([*cmd, "remap", "specs/a.dfy"]) == 0
    assert squash_sha in capsys.readouterr().out

    spec.write_text(f"// covered_files: code.py\n// last_checked_sha: {squash_sha}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "update-anchor")
    assert main(cmd) == 0
    assert main([*cmd, "--pr-range", f"{squash_sha}..HEAD"]) == 0


def test_trailing_garbage_digest_fails_even_non_strict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_repo(tmp_path, strict=False)
    (tmp_path / "code.py").write_text("x = 1\n")
    digest = compute_covered_digest(tmp_path, ("code.py",))
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: code.py\n// last_checked_digest: {digest}xyz\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "bad-digest")

    findings = run_spec_drift_check(tmp_path, SpecDriftConfig(strict=False))
    assert any(f.rule == "invalid-drift-digest" for f in findings)
    assert main(["--root", str(tmp_path), "drift", "--pr-range", "HEAD..HEAD"]) == 1
    assert "invalid-drift-digest" in capsys.readouterr().err


def test_tree_skips_symlinks_skip_dirs_and_matches_case_sensitivity(tmp_path: Path) -> None:
    _init_repo(tmp_path)
    (tmp_path / "code.py").write_text("x = 1\n")
    (tmp_path / "Upper.PY").write_text("y = 2\n")
    (tmp_path / "link.py").symlink_to("code.py")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules/pkg.py").write_text("z = 3\n")
    digest = compute_covered_digest(tmp_path, ("code.py",))
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: **/*.py\n// last_checked_digest: {digest}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "files")

    # Digest computed over ONLY code.py matches _tree() in --pr-range, proving link.py (120000),
    # node_modules/pkg.py (skip dir), and Upper.PY (case-sensitive on POSIX) were all excluded.
    assert main(["--root", str(tmp_path), "drift"]) == 0
    assert main(["--root", str(tmp_path), "drift", "--pr-range", "HEAD..HEAD"]) == 0


def test_remap_earliest_in_span_first_parent_and_disjoint_ambiguity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_repo(tmp_path)
    (tmp_path / "code.py").write_text("v = 0\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "init")

    # Feature branch commits target state (v = 1) + spec anchored to feature commit.
    _git(tmp_path, "switch", "-c", "feature")
    (tmp_path / "code.py").write_text("v = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "feature-v1")
    feat_sha = _git(tmp_path, "rev-parse", "HEAD")
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: code.py\n// last_checked_sha: {feat_sha}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "feature-spec")

    # Squash merge onto main, followed by two unrelated doc commits on main.
    _git(tmp_path, "switch", "main")
    _git(tmp_path, "merge", "--squash", "feature")
    _git(tmp_path, "commit", "-m", "squash-v1")
    squash_sha = _git(tmp_path, "rev-parse", "HEAD")

    (tmp_path / "README.md").write_text("doc 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "doc-1")
    (tmp_path / "README.md").write_text("doc 2\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "doc-2")

    # remap must suggest the earliest commit in the contiguous span (squash_sha), not doc-2!
    cmd = ["--root", str(tmp_path), "drift"]
    assert main([*cmd, "remap", "specs/a.dfy"]) == 0
    out = capsys.readouterr().out
    assert squash_sha in out

    # Now mutate code.py to v = 2 and revert back to v = 1 -> 2 disjoint spans -> ambiguous error!
    (tmp_path / "code.py").write_text("v = 2\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "v2")
    (tmp_path / "code.py").write_text("v = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "revert-to-v1")

    assert main([*cmd, "remap", "specs/a.dfy"]) == 1
    assert "Ambiguous remap" in capsys.readouterr().err


def test_pr_range_pre_branch_drift_reports_non_empty_affected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_repo(tmp_path)
    (tmp_path / "code.py").write_text("v = 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "c1")
    c1 = _git(tmp_path, "rev-parse", "HEAD")

    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: code.py\n// last_checked_sha: {c1}\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "c2-spec")

    # Drift occurs BEFORE the branch point!
    (tmp_path / "code.py").write_text("v = 2\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "c3-drift-on-main")

    _git(tmp_path, "switch", "-c", "unrelated-pr")
    (tmp_path / "README.md").write_text("docs\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "c4-doc-only")

    assert main(["--root", str(tmp_path), "drift", "--pr-range", "main...unrelated-pr"]) == 1
    err = capsys.readouterr().err
    assert "spec-sha-drift" in err
    assert "['code.py']" in err


@pytest.mark.parametrize("pattern", ["[ab].py", "[!c].py", "[a-z].py"])
def test_class_globs(tmp_path: Path, pattern: str) -> None:
    _init_repo(tmp_path)
    code = tmp_path / "a.py"
    code.write_text("old")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "base")
    sha = _git(tmp_path, "rev-parse", "HEAD")
    _git(tmp_path, "switch", "-c", "feature")
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: {pattern}\n// last_checked_sha: {sha}")
    code.write_text("new")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "change")
    cmd = ["--root", str(tmp_path), "drift"]
    assert main(cmd) == 1
    assert main([*cmd, "--pr-range", "main..HEAD"]) == 1
    assert main([*cmd, "remap", "specs/a.dfy"]) == 0


@pytest.mark.parametrize("key", ["sha", "digest"])
@pytest.mark.parametrize("suffix", [".junk", " extra", ";"])
def test_anchor_suffix(tmp_path: Path, key: str, suffix: str) -> None:
    _init_repo(tmp_path, strict=False)
    (tmp_path / "a.py").write_text("old")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "base")
    value = (
        _git(tmp_path, "rev-parse", "HEAD")
        if key == "sha"
        else compute_covered_digest(tmp_path, ("a.py",))
    )
    spec = tmp_path / "specs/a.dfy"
    spec.parent.mkdir()
    spec.write_text(f"// covered_files: a.py\n// last_checked_{key}: {value}{suffix}")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "spec")
    cmd = ["--root", str(tmp_path), "drift"]
    assert main(cmd) == 1
    assert main([*cmd, "--pr-range", "HEAD~1..HEAD"]) == 1


@pytest.mark.parametrize("strict", [True, False])
@pytest.mark.parametrize(
    "bad",
    [
        "last_checked_sha: bad",
        "last_checked_digest: bad",
        "covered_files:",
        "covered_files: a.py",
        "/a.py",
        "../a.py",
        "x/../a.py",
        "x//a.py",
        "x/./a.py",
        "x/",
        "C:/a.py",
    ],
)
def test_invalid_header_all_modes(
    tmp_path: Path, strict: bool, bad: str, capsys: pytest.CaptureFixture[str]
) -> None:
    _init_repo(tmp_path, strict=strict)
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "base")
    anchor = _git(tmp_path, "rev-parse", "HEAD")
    path = tmp_path / "specs/a.dfy"
    path.parent.mkdir()
    duplicate = bad.startswith(("last_checked", "covered_files"))
    first = bad + "\n// covered_files: a.py" if duplicate else "covered_files: " + bad
    path.write_text(
        f"// {first}\n// last_checked_sha: {anchor}\n// last_checked_digest: " + "a" * 64
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "spec")
    for args in ([], ["--pr-range", anchor + "..HEAD"], ["remap", "specs/a.dfy"]):
        assert main(["--root", str(tmp_path), "drift", *args]) == 1
        out = capsys.readouterr()
        assert (
            "duplicate drift header" if duplicate else "invalid covered_files pattern"
        ) in out.out + out.err


def test_header_ignores_prefixed_keys() -> None:
    text = (
        "// uncovered_files: none\n// covered_files: a.py\n// old_last_checked_sha: abcdef0\n// old_last_checked_digest: "
        + "a" * 64
    )
    header = parse_spec_header(text, reject_duplicates=True)
    assert header and header.covered_patterns == ("a.py",)
    assert header.last_checked_sha is None and header.last_checked_digest is None


def test_strict_header_rejects_two_keys_on_one_line() -> None:
    with pytest.raises(ValueError, match="multiple drift header keys on one line"):
        parse_spec_header(
            "// covered_files: a.py last_checked_sha: abcdef1", reject_duplicates=True
        )
