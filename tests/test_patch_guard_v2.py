import os
import pwd
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from shadow_stack.config import PatchGuardConfig
from shadow_stack.patch_guard import run_patch_guard
from shadow_stack.scaffold import lane_warnings, run_doctor


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
        cwd=root,
        text=True,
    ).strip()


@pytest.mark.parametrize(
    "path,edit,kind",
    [
        ("specs/a.qnt", "SHA", "mechanical_header"),
        ("specs/a.qnt", "OFF", "substantive"),
        ("specs/a.qnt", "BODY", "substantive"),
        ("verify/contracts.lock", "append", "substantive"),
        ("verify/mutation_targets.toml", "append", "registry_append"),
        ("verify/mutation_targets.toml", "replace", "substantive"),
        ("verify/mutation_targets.toml", "delete", "substantive"),
        ("verify/mutation_targets.toml", "bad", "substantive"),
    ],
)
def test_classify(tmp_path: Path, path: str, edit: str, kind: str) -> None:
    git(tmp_path, "init", "-q")
    file = tmp_path / path
    file.parent.mkdir()
    spec = path.endswith(".qnt")
    old = (
        "// covered_files: src/a\n// last_checked_sha: " + "0" * 40 + "\nval x = true\n"
        if spec
        else "a=1\n"
    )
    file.write_text(old)
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    base = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "commit", "--allow-empty", "-qm", "off")
    if spec:
        new = old.replace(
            "0" * 40, git(tmp_path, "rev-parse", "HEAD") if edit == "OFF" else base
        ) + (" " if edit == "BODY" else "")
    else:
        new = {
            "append": old + "[[targets]]\nname='new'\n",
            "replace": "a=2\n",
            "delete": "",
            "bad": old + "[",
        }[edit]
    file.write_text(new)
    cfg = PatchGuardConfig(frozen_paths=("**",), append_only_registries=("verify/**",))
    for _ in range(2):
        report = run_patch_guard(tmp_path, cfg, base=base)
        assert report.classifications == {path: kind}
        assert report.ok == (kind != "substantive")
        git(tmp_path, "commit", "-qam", "edit", "--allow-empty")


def test_lane(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "shadow-stack.toml"
    config.write_text('[patch_guard]\nfrozen_paths=["oracle"]\n')
    file = tmp_path / "oracle"
    file.touch()
    assert not run_doctor(tmp_path).warnings
    config.write_text(
        config.read_text() + f'[sandbox]\nlane_user="{pwd.getpwuid(os.getuid()).pw_name}"\n'
    )
    assert any("writable" in w for w in run_doctor(tmp_path).warnings)
    file.chmod(0o400)
    tmp_path.chmod(0o500)
    try:
        assert any("chmod" in w for w in run_doctor(tmp_path).warnings)
        other_lane(monkeypatch)
        assert not lane_warnings(tmp_path, "lane", ("oracle",))
        file.chmod(0o406)
        assert lane_warnings(tmp_path, "lane", ("oracle",))
        file.chmod(0o400)
        tmp_path.chmod(0o707)
        assert lane_warnings(tmp_path, "lane", ("oracle",))
    finally:
        tmp_path.chmod(0o700)


def other_lane(monkeypatch: pytest.MonkeyPatch) -> None:
    def account(_: str) -> SimpleNamespace:
        return SimpleNamespace(pw_uid=os.getuid() + 1, pw_gid=1)

    def groups(_: str, __: int) -> list[int]:
        return []

    monkeypatch.setattr(pwd, "getpwnam", account)
    monkeypatch.setattr(os, "getgrouplist", groups)


@pytest.mark.parametrize("kind", ["file", "directory", "child", "loop", "dangling"])
def test_lane_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    other_lane(monkeypatch)
    target = tmp_path / "target"
    link = tmp_path / "verify"
    if kind == "file":
        target.touch()
        target.chmod(0o406)
        link.mkdir()
        link /= "oracle"
    elif kind in ("directory", "child"):
        target.mkdir()
        (target / "oracle").touch()
        (target / "oracle").chmod(0o406 if kind == "child" else 0o400)
        target.chmod(0o707 if kind == "directory" else 0o500)
    link.symlink_to(link if kind == "loop" else target)
    if kind == "file":
        link.parent.chmod(0o500)
    tmp_path.chmod(0o500)
    try:
        expected = "Cannot inspect" if kind in ("loop", "dangling") else "writable"
        assert any(expected in w for w in lane_warnings(tmp_path, "lane", ("verify/**", "verify")))
    finally:
        tmp_path.chmod(0o700)
        if kind == "file":
            link.parent.chmod(0o700)
        if kind == "child":
            target.chmod(0o700)


def check_edit(root: Path, path: str, before: str, after: str, kind: str = "substantive") -> None:
    git(root, "init", "-q")
    file = root / path
    file.parent.mkdir()
    file.write_bytes(before.encode())
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    file.write_bytes(after.replace("HEAD_SHA", git(root, "rev-parse", "HEAD")).encode())
    report = run_patch_guard(root, PatchGuardConfig(frozen_paths=("**",)), base="HEAD")
    assert report.classifications == {path: kind}
    assert report.ok == (kind != "substantive")


COVER = "// covered_files: src/a.py\n"
SHA = "// last_checked_sha: " + "0" * 40 + "\n"
DIGEST = "// last_checked_digest: " + "a" * 64 + "\n"
BODY = "module example { val inv = false }\n"
HEADER = SHA + DIGEST + COVER


@pytest.mark.parametrize("separator", list("\v\f\x1c\x1d\x1e\x85\u2028\u2029\r\x00\x7f"))
def test_header_requires_physical_newline(tmp_path: Path, separator: str) -> None:
    check_edit(tmp_path, "specs/a.qnt", HEADER + BODY, HEADER[:-1] + separator + BODY)


@pytest.mark.parametrize(
    "before,after",
    [
        (HEADER, HEADER.replace("src/a.py", "README.md")),
        (HEADER, SHA + DIGEST),
        (HEADER, SHA + COVER),
        (HEADER, HEADER.replace("a" * 64, "NOT_HEX")),
        (HEADER, HEADER.replace("a" * 64, "b" * 64)),
        ("", HEADER),
        (HEADER, HEADER.replace("0" * 40, "BAD")),
    ],
)
def test_scope_and_digest_are_substantive(tmp_path: Path, before: str, after: str) -> None:
    check_edit(tmp_path, "specs/a.qnt", before + BODY, after.replace("0" * 40, "HEAD_SHA") + BODY)


@pytest.mark.parametrize(
    "suffix",
    [
        "skip=true\nmodules=[]",
        "[targets.override]\nfloor=0.0",
        "enabled=false",
        "[evil]\nfoo=1",
        "[[targets]]\nname='old'",
        "# comment\n\n",
        "[[targets]]\nname=' '",
        "[[targets]]\nname='new'",
    ],
)
def test_registry_requires_fresh_tables(tmp_path: Path, suffix: str) -> None:
    before = "schema_version=1\n"
    if not suffix.startswith(("enabled", "[evil]")):
        before += "[[targets]]\nname='old'\n"
    check_edit(
        tmp_path,
        "verify/mutation_targets.toml",
        before,
        before + suffix + "\n",
        "registry_append" if suffix.endswith("'new'") else "substantive",
    )


@pytest.mark.parametrize(
    "setting",
    [
        "intent_dir='.'",
        "intent_dir='./.git/x'",
        "intent_dir='.git'",
        "intent_dir='C:/tmp'",
        r"intent_dir='a\b'",
        'intent_dir="a\\tb"',
        "intent_dir='outside/x'",
        "intent_approvers=[' ']",
        "allow_frozen=[' a']",
        "frozen_paths=['x ']",
        "append_only_registries=[' x']",
        "[sandbox]\nlane_user=' '",
    ],
)
def test_invalid_policy(tmp_path: Path, setting: str) -> None:
    from shadow_stack.config import ConfigError, load_config

    (tmp_path / "outside").symlink_to(tmp_path.parent)
    (tmp_path / "shadow-stack.toml").write_text("[patch_guard]\n" + setting)
    with pytest.raises(ConfigError):
        load_config(tmp_path)


@pytest.mark.parametrize("separator", ["..", "..."])
def test_base_requires_single_commit(tmp_path: Path, separator: str) -> None:
    git(tmp_path, "init", "-q")
    git(tmp_path, "commit", "--allow-empty", "-qm", "base")
    assert (
        run_patch_guard(tmp_path, PatchGuardConfig(), base=f"HEAD{separator}HEAD").verdict
        == "INFRA_FAIL"
    )


def test_divergent_spec_range_uses_merge_base_only_for_three_dots(tmp_path: Path) -> None:
    from shadow_stack.cli import main

    git(tmp_path, "init", "-q")
    (tmp_path / "shadow-stack.toml").touch()
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "shared")
    git(tmp_path, "branch", "topic")
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a.qnt").write_text(HEADER + BODY)
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base spec")
    args = ["--root", str(tmp_path), "drift", "--pr-range"]
    assert main([*args, "HEAD..topic"]) == 1
    assert main([*args, "HEAD...topic"]) == 0


@pytest.mark.parametrize(
    "suffix",
    ['targets = [{ name = "poison", note = """\n[[targets]]\n""" }]\n', '[[targets]]\nname="new"'],
)
def test_registry_boundaries(tmp_path: Path, suffix: str) -> None:
    before = "schema_version = 1\n"
    check_edit(tmp_path, "verify/mutation_targets.toml", before, before + suffix)


@pytest.mark.parametrize(
    ("name", "pattern"), [("Verify", "verify/oracle"), ("verify", "./verify/oracle")]
)
def test_lane_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, pattern: str
) -> None:
    other_lane(monkeypatch)
    root = tmp_path / "repo"
    root.mkdir()
    target = tmp_path / "outside"
    target.mkdir()
    (target / "oracle").touch()
    target.chmod(0o707)
    (root / name).symlink_to(target)
    assert any("writable" in w for w in lane_warnings(root, "lane", (pattern,)))


@pytest.mark.parametrize("pattern", ["verify/*", "verify/**", "**/oracle"])
def test_lane_bounded_walk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str) -> None:
    import time

    other_lane(monkeypatch)
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "oracle").touch()
    (outside / "oracle").chmod(0o606)
    (root / "sys").symlink_to(outside)
    (root / "docs").mkdir()
    (root / "docs/dangling_link").symlink_to("missing")
    (root / "scratch").mkdir()
    (root / "scratch/loop").symlink_to(".")
    for i in range(22):
        node = root / str(i)
        node.mkdir()
        if i:
            for name in ("a", "b"):
                (node / name).symlink_to(root / str(i - 1))
    start = time.monotonic()
    assert not lane_warnings(root, "lane", (pattern,))
    assert time.monotonic() - start < 1


def test_lane_intermediate_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    other_lane(monkeypatch)
    for name in ("verify", "mid", "safe"):
        (tmp_path / name).mkdir()
    (tmp_path / "safe/target").touch()
    (tmp_path / "verify/oracle").symlink_to("../mid/link2")
    (tmp_path / "mid/link2").symlink_to("../safe/target")
    assert not lane_warnings(tmp_path, "lane", ("verify/oracle",))
    (tmp_path / "mid").chmod(0o707)
    assert any("writable" in w for w in lane_warnings(tmp_path, "lane", ("verify/oracle",)))


@pytest.mark.parametrize(
    ("pattern", "target"),
    [
        ("**/verify/oracle", "verify/oracle"),
        ("**/verify/*", "verify/oracle"),
        ("**/verify/oracle", "shared/oracle"),
        ("a/**/b/oracle", "shared/oracle"),
        ("verify/[id]/oracle", "verify/[id]/oracle"),
        ("v**/oracle", "v1/sub/oracle"),
        ("**oracle", "v1/sub/myoracle"),
    ],
)
def test_lane_glob_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, target: str
) -> None:
    other_lane(monkeypatch)
    file = tmp_path / target
    file.parent.mkdir(parents=True)
    file.touch()
    file.chmod(0o646 if target == "verify/oracle" else 0o666)
    if target == "verify/oracle":
        (tmp_path / "zz").symlink_to("verify")
    elif target == "shared/oracle":
        (tmp_path / "a").mkdir()
        for alias in ("aaa", "verify", "a/aaa", "a/b"):
            (tmp_path / alias).symlink_to(file.parent)
    assert any("writable" in w for w in lane_warnings(tmp_path, "lane", (pattern,)))


def test_lane_literal_and_ascent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    other_lane(monkeypatch)
    for directory in ("verify", "wdir/sub", "safe"):
        (tmp_path / directory).mkdir(parents=True)
    (tmp_path / "verify/b").symlink_to("/nonexistent")
    assert not lane_warnings(tmp_path, "lane", ("verify/[a-z]/oracle",))
    (tmp_path / "safe/target").touch()
    (tmp_path / "verify/oracle").symlink_to("../wdir/sub/../../safe/target")
    assert not lane_warnings(tmp_path, "lane", ("verify/oracle",))
    (tmp_path / "wdir").chmod(0o707)
    assert any("writable" in w for w in lane_warnings(tmp_path, "lane", ("verify/oracle",)))
