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
