from pathlib import Path

import pytest

from shadow_stack.sequence import scan
from shadow_stack.wave import git
from test_wave import commit, repo


def test_numbers(tmp_path: Path) -> None:
    r = tmp_path
    repo(r)
    commit(r, "0028_a.sql", "")
    rule = {
        "name": "sql",
        "glob": "*.sql",
        "pattern": r"^(\d{4})_.*",
        "scope": "all",
        "check_expand_contract": True,
    }
    git(r, "checkout", "-b", "one")
    commit(r, "0029_b.sql", "")
    git(r, "checkout", "-b", "two", "main")
    f = r / "0029_c.sql"
    f.touch()
    with pytest.raises(ValueError, match="duplicate"):
        scan(r, "main", rule)
    scan(r, "main", rule, True)
    assert f.exists()
    scan(r, "main", rule, True, True)
    f = r / "0030_c.sql"
    assert not scan(r, "main", rule, True, True)
    assert f.exists()
    f.write_text("DROP /* comment */ TABLE x")
    with pytest.raises(ValueError, match="destructive"):
        scan(r, "main", rule)
    f.write_text("-- shadow-stack: allow-destructive reviewed\nDROP TABLE x")
    scan(r, "main", rule)
    f.rename(r / "0027_c.sql")
    with pytest.raises(ValueError, match="base"):
        scan(r, "main", rule)


@pytest.mark.parametrize(
    "action",
    [
        "drop email",
        "drop if exists email",
        "alter email type bigint",
        'alter column "a;b" set data type int',
        "rename email to old",
        "rename to users_old",
        "rename column x to y",
    ],
)
def test_ddl(action: str) -> None:
    from shadow_stack.sequence import compatible

    assert not compatible('alter table "a--b" ' + action)


@pytest.mark.parametrize(
    "prefix",
    [
        '"it\'s"',
        '"a--b"',
        "$$--$$",
        "$$ it's $$",
        r"E'it\'s'",
        "/* /* */ */ 1",
        '"-- shadow-stack: allow-destructive ok"',
        "$tag$-- shadow-stack: allow-destructive ok$tag$",
        "/* /* */ -- shadow-stack: allow-destructive ok */ 1",
        "'it''s'",
        '"a""b"',
    ],
)
def test_sql_boundaries(prefix: str) -> None:
    from shadow_stack.sequence import compatible

    assert compatible(f"select {prefix};")
    assert not compatible(f"select {prefix}; drop table users")


def test_safe_sql() -> None:
    from shadow_stack.sequence import compatible

    assert compatible(
        'alter table "truncate" drop constraint c, alter column x drop default; select $$drop table$$'
    )
    for tail in ("/*", '"', "'", "$$", "$x$", "e'abc\\'"):
        assert not compatible("-- shadow-stack: allow-destructive reviewed\n" + tail)


def test_stacked_and_edit(tmp_path: Path) -> None:
    repo(tmp_path)
    rule = {"glob": "*.sql", "pattern": r"(\d+)_.*", "scope": "all", "check_expand_contract": True}
    commit(tmp_path, "1_a.sql", "select 1;")
    git(tmp_path, "checkout", "-b", "feature")
    commit(tmp_path, "2_b.sql", "select 2;")
    git(tmp_path, "branch", "stack")
    scan(tmp_path, "main", rule)
    commit(tmp_path, "1_a.sql", "select 1; drop table x;")
    with pytest.raises(ValueError, match="destructive"):
        scan(tmp_path, "main", rule)
