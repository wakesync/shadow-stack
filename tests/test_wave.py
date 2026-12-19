from pathlib import Path

import pytest

from shadow_stack.wave import check, git, merge_tree, validate


def repo(root: Path) -> None:
    git(root, "init", "-b", "main")
    git(root, "config", "user.name", "test")
    git(root, "config", "user.email", "test@example.org")
    commit(root, "trace", "base")


def commit(root: Path, path: str, text: str) -> None:
    (root / path).write_text(text)
    git(root, "add", ".")
    git(root, "commit", "-m", "change")


@pytest.mark.parametrize(
    "extra",
    [
        {"owned_paths": []},
        {"owned_paths": ["src/x.py"]},
        {"depends_on": ["a"]},
        {"exclusive_resources": ["port"]},
    ],
)
def test_invalid(extra: dict[str, list[str]]) -> None:
    with pytest.raises(ValueError):
        validate(
            {
                "a": {
                    "owned_paths": ["src/**/*.py"],
                    "exclusive_resources": ["port"],
                    "depends_on": ["b"] if "depends_on" in extra else [],
                },
                "b": {"owned_paths": ["b"], **extra},
            }
        )


def test_extension(tmp_path: Path) -> None:
    from shadow_stack.cli import main

    repo(tmp_path)
    (tmp_path / "shadow-stack.toml").write_text('[wave]\nmanifest="work.toml"\n')
    (tmp_path / "work.toml").write_text("""base="main"
shared_allow=["lock"]
[[slice]]
id="a"
state="done"
owned_paths=["src/a/**","lock"]
head="feature"
[[slice]]
id="b"
owned_paths=["src/b/**","lock"]
depends_on=["a"]
""")
    args = ["--root", str(tmp_path), "wave"]
    assert main([*args, "validate"]) == 0
    git(tmp_path, "checkout", "-b", "feature")
    git(tmp_path, "commit", "--allow-empty", "-m", "feature")
    cmd = [*args, "check", "b", "--head", "feature"]
    assert main(cmd) == 1
    git(tmp_path, "branch", "-f", "main", "feature")
    assert main(cmd) == 0
    assert main([*args, "check", "b", "--head=--help"]) == 1


def test_merge(tmp_path: Path) -> None:
    r = tmp_path
    repo(r)
    git(r, "checkout", "-b", "one")
    commit(r, "trace", "one")
    with pytest.raises(ValueError, match="trace"):
        check(r, "main", "one", ("other",))
    git(r, "checkout", "-b", "two", "main")
    commit(r, "trace", "two")
    with pytest.raises(ValueError, match="conflict"):
        merge_tree(r, "main", ["one", "two"], ())
    git(r, "rm", "trace")
    git(r, "commit", "-m", "remove")
    with pytest.raises(ValueError, match="adapter input"):
        merge_tree(r, "main", ["one", "two"], ("tr*",))


def test_glob_exemptions() -> None:
    from shadow_stack.wave import overlaps

    assert not overlaps("locks/**", "locks/**", ("locks/**",))
    assert not overlaps("locks/a.lock", "locks/*.lock", ("locks/*.lock",))
    assert not overlaps("docs/", "docs/a.md", ("docs/",))
    assert overlaps("src/**", "src/a.py", ("docs/**",))
    assert overlaps("src/*", "src/*", ("src/?",))
    with pytest.raises(ValueError, match="ownership"):
        validate({k: dict(wave=k, head=k, owned_paths=["src/"]) for k in ("a", "b")})


def test_diverged(tmp_path: Path) -> None:
    repo(tmp_path)
    git(tmp_path, "checkout", "-b", "feature")
    commit(tmp_path, "owned", "a")
    git(tmp_path, "checkout", "main")
    commit(tmp_path, "other", "b")
    check(tmp_path, "main", "feature", ("owned",))
    objects = tmp_path / ".git/objects"
    before = set(objects.rglob("*"))
    merge_tree(tmp_path, "main", ["feature"], ())
    assert before == set(objects.rglob("*"))


def test_dependency_state_and_config(tmp_path: Path) -> None:
    from shadow_stack.cli import main

    repo(tmp_path)
    config = tmp_path / "custom.toml"
    git(tmp_path, "checkout", "-b", "topic")
    commit(tmp_path, "owned", "ok")
    config.write_text('[wave]\nmanifest="plan.toml"\n')
    args = ["--root", str(tmp_path), "--config", str(config), "wave", "check", "b", "--head"]
    for state in (
        None,
        "running",
        "queued",
        "paused",
        "approval_pending",
        "no_progress",
        "abandoned",
        "unknown",
        "done",
        "merged",
    ):
        declaration = f'state="{state}"' if state else ""
        ref = "deleted" if state == "merged" else "main"
        (tmp_path / "plan.toml").write_text(f'''base="main"
[slices.a]
{declaration}
head="{ref}"
owned_paths=["owned"]
[slices.b]
head="topic"
depends_on=["a"]
owned_paths=["owned"]
''')
        assert main([*args, "topic"]) == int(state not in ("done", "merged"))
        assert main([*args, "main"]) == 1


def test_symlink_root(tmp_path: Path) -> None:
    from shadow_stack.wave import run

    link = tmp_path / "link"
    link.symlink_to(tmp_path, target_is_directory=True)
    (tmp_path / "plan.toml").write_text('[slices.a]\nowned_paths=["a"]')
    assert (
        run(link, {"manifest": "plan.toml", "max_concurrent": 1}, "main", "validate", "", "", ())
        == "ok"
    )
