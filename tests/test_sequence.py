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


def test_stacked_and_deleted(tmp_path: Path) -> None:
    r = tmp_path
    repo(r)
    rule = {"pattern": r"(\d+)_.*", "glob": "*.sql", "check_expand_contract": True}
    commit(r, "1_base.sql", "")
    git(r, "checkout", "-b", "parent")
    commit(r, "2_a.sql", "select 1")
    git(r, "checkout", "-b", "child")
    commit(r, "2_a.sql", "select 2")
    scan(r, "main", rule)
    commit(r, "2_a.sql", "drop table x")
    with pytest.raises(ValueError, match="destructive"):
        scan(r, "main", rule)
    git(r, "rm", "1_base.sql")
    git(r, "commit", "-m", "delete")
    with pytest.raises(ValueError, match="deleted migration"):
        scan(r, "main", rule)


@pytest.mark.parametrize(
    "sql",
    [
        "DO 'BEGIN DROP TABLE users; END';",
        "DO LANGUAGE plpgsql 'BEGIN DROP TABLE users; END';",
        "DO LANGUAGE language 'BEGIN DROP TABLE t; END';",
        "DO LANGUAGE LANGUAGE 'BEGIN DROP TABLE t; END';",
        "DO LANGUAGE /*x*/ language /*y*/ 'BEGIN TRUNCATE t; END';",
        "CREATE LANGUAGE language HANDLER plpgsql_call_handler; "
        "DO LANGUAGE language 'BEGIN DROP TABLE t; END';",
        "DO LANGUAGE 'plpgsql' 'SELECT 1' LANGUAGE 'plpgsql' 'DROP TABLE t';",
        "DO LANGUAGE 'plpgsql' LANGUAGE 'plpgsql' 'DROP TABLE t';",
        "DO E'BEGIN\nDROP TABLE users;\nEND';",
        "DO U&'BEGIN DROP TABLE users; END';",
        "DO 'BEGIN EXECUTE ''drop table t''; END';",
        "DO 'BEGIN DO ''DROP TABLE t;''; END';",
        "DO 'BEGIN DR'\n'OP TABLE t; END';",
        "ALTER TABLE t DROP CONSTRAINT old_fk CASCADE;",
        "DROP FUNCTION f(a, b) CASCADE;",
        "drop foreign table x",
        "drop extension x",
        "drop function f() cascade",
        "drop sequence x",
        "drop domain x",
        "drop owned by x",
        "DROP TRIGGER trg ON update CASCADE;",
        "\\set v references\nDROP POLICY p ON delete CASCADE;",
        "SELECT 1 \\g\nDROP TRIGGER references ON update CASCADE;",
        "CREATE TABLE x (a INT REFERENCES y(id)) \\g\nDROP TRIGGER trg ON update CASCADE;",
        "DO $$ BEGIN DROP TRIGGER references ON update CASCADE; END $$;",
        "DO 'BEGIN DROP TRIGGER references ON update CASCADE; END';",
        "DO $$ BEGIN DROP POLICY references ON update CASCADE; END $$;",
        "DO $$ BEGIN DROP RULE references ON delete CASCADE; END $$;",
        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM references) THEN DROP TRIGGER trg ON update CASCADE; END IF; END $$;",
        "DO LANGUAGE 'plpgsql' $$ BEGIN DROP TABLE t; END $$;",
        "DO LANGUAGE 'plpgsql' 'BEGIN DROP TABLE t; END';",
        "DO $$ BEGIN DROP TABLE t; END $$ LANGUAGE 'plpgsql';",
        "DO LANGUAGE 'plpgsql' 'SELECT 1' 'DROP TABLE t';",
        "DO 'SELECT 1' LANGUAGE 'plpgsql' 'DROP TABLE t';",
        "DO LANGUAGE E'plpgsql' $$ SELECT 1; $$;",
        "DO LANGUAGE U&'plpgsql' $$ SELECT 1; $$;",
        "DROP TRIGGER references ON update CASCADE;",
        "DROP POLICY p ON update CASCADE;",
        "DROP RULE r ON delete CASCADE;",
        "CREATE TABLE x (a INT REFERENCES y(id)); DROP TRIGGER trg ON update CASCADE;",
        "ALTER TABLE t DROP CONSTRAINT c CASCADE, ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES other(id) ON DELETE CASCADE;",
        "DO /* c /* nested */ */ $$ DROP TABLE t; $$;",
        "DO -- c\n LANGUAGE plpgsql $$ DROP TABLE t; $$;",
        "DO U&'DROP TABLE t;';",
        "DO E'DROP TABLE t;';",
        "DO $$ BEGIN DO $x$ EXECUTE query_text; $x$; END $$;",
        "DO 'DROP '\n'TABLE t;';",
        "drop index x",
        "alter materialized view x rename to y",
        "alter sequence x rename to y",
        "delete from x",
        "truncate x",
        "do language plpgsql $$ begin drop table x; end $$;",
        "do $$ begin execute query_text; end $$;",
        "drop schema s cascade",
        "drop view v",
        "drop materialized view v",
        "drop type t",
        "alter foreign table t drop c",
        "alter table t set schema s",
        "alter view v rename to w",
        "alter index i rename to j",
        "alter table t drop identity",
        "alter table t drop expression",
        "do $$ begin drop table x; end $$;",
        "do $tag$ begin alter table x drop y; end $tag$;",
    ],
)
def test_destructive(sql: str) -> None:
    from shadow_stack.sequence import compatible

    assert not compatible(sql)
    assert compatible("-- shadow-stack: allow-destructive reviewed\n" + sql)


@pytest.mark.parametrize(
    "clause",
    ["alter column x drop not null", "alter x drop identity", "alter column x drop expression"],
)
def test_expand(clause: str) -> None:
    from shadow_stack.sequence import compatible

    assert compatible("alter table t " + clause)


def test_behind_base(tmp_path: Path) -> None:
    repo(tmp_path)
    rule = {"pattern": r"(\d+)_.*", "glob": "*.sql", "check_expand_contract": True}
    commit(tmp_path, "1_a.sql", "select 1")
    git(tmp_path, "branch", "old")
    commit(tmp_path, "2_b.sql", "select 2")
    scan(tmp_path, "main", rule)
    git(tmp_path, "checkout", "old")
    scan(tmp_path, "main", dict(rule, scope="worktrees"))
    (tmp_path / "1_a.sql").unlink()
    with pytest.raises(ValueError, match="deleted migration"):
        scan(tmp_path, "main", dict(rule, scope="worktrees"))


def test_do_limits() -> None:
    from shadow_stack.sequence import compatible

    tags = [f"$tag{i}$" for i in range(2000)]
    sql = "".join(f"do {tag} " for tag in tags) + "select 1; " + "; ".join(reversed(tags))
    assert not compatible(sql)
    assert not compatible("do $$ -- shadow-stack: allow-destructive reviewed\n execute x; $$")
    assert compatible("do $$ begin null; end $$; select $$execute x$$")


@pytest.mark.parametrize(
    "suffix,glob,rename",
    [
        ("sql", "migrations/*.sql", True),
        ("SQL", "migrations/*.sql", False),
        ("sql", "/migrations/*.sql", False),
    ],
)
def test_branch_deletion(tmp_path: Path, suffix: str, glob: str, rename: bool) -> None:
    repo(tmp_path)
    (tmp_path / "migrations").mkdir()
    name = f"migrations/0001_init.{suffix}"
    commit(tmp_path, name, "select 1")
    git(tmp_path, "checkout", "-b", "change")
    if rename:
        git(tmp_path, "mv", name, "migrations/0002_init.sql")
    else:
        git(tmp_path, "rm", name)
    git(tmp_path, "commit", "-m", "change")
    with pytest.raises(ValueError, match="deleted migration"):
        scan(
            tmp_path,
            "main",
            {"pattern": r"(\d+)_.*", "glob": glob, "scope": "branches"},
            compat=True,
        )


def test_orphan(tmp_path: Path) -> None:
    repo(tmp_path)
    commit(tmp_path, "1_init.sql", "select 1")
    git(tmp_path, "checkout", "--orphan", "gh-pages")
    git(tmp_path, "rm", "-f", "1_init.sql")
    rule = {"pattern": r"(\d+)_.*", "glob": "*.sql"}
    scan(tmp_path, "main", dict(rule, scope="all"), compat=True)
    commit(tmp_path, "index.html", "pages")
    scan(tmp_path, "main", dict(rule, scope="branches"), compat=True)


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO messages (id, body) VALUES (1, 'x') ON CONFLICT (id) DO UPDATE SET body = $$It's ready!$$;",
        "INSERT INTO jobs (id, note) VALUES (1, 'x') ON CONFLICT (id) DO UPDATE SET note = $$please execute later$$;",
        "WITH x AS (INSERT INTO t VALUES (1) ON CONFLICT DO NOTHING RETURNING id) SELECT $$It's done$$ FROM x;",
        "CREATE RULE r AS ON INSERT TO t DO INSTEAD SELECT $x$EXECUTE$x$;",
        "ALTER TABLE t ALTER COLUMN x DROP DEFAULT, ADD CONSTRAINT fk FOREIGN KEY (y) REFERENCES z(id) ON DELETE CASCADE;",
        "ALTER TABLE t DROP CONSTRAINT old_fk, ADD CONSTRAINT new_fk FOREIGN KEY (y) REFERENCES z(id) ON UPDATE CASCADE;",
        "ALTER TABLE t ALTER COLUMN x DROP DEFAULT, ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES other(id) ON DELETE CASCADE ON UPDATE CASCADE;",
        "ALTER TABLE t DROP CONSTRAINT old_fk, ADD CONSTRAINT new_fk FOREIGN KEY (a) REFERENCES other(id) ON DELETE CASCADE;",
        "DO $$ SELECT 1; $$; SELECT 'ok';",
        "DO LANGUAGE 'plpgsql' $$ SELECT 1; $$;",
        "DO $$ SELECT 1; $$ LANGUAGE 'plpgsql';",
        "DO LANGUAGE 'plpgsql' 'SELECT 1;';",
        "DO 'SELECT 1' /* c */ LANGUAGE 'plpgsql';",
        "DO $$ BEGIN INSERT INTO t VALUES (1) ON CONFLICT DO UPDATE SET x = $x$please execute later$x$; END $$;",
        "DO 'BEGIN NULL; END'; SELECT 'ok';",
    ],
)
def test_safe_literals_and_actions(sql: str) -> None:
    from shadow_stack.sequence import compatible

    assert compatible(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "\ufeffDO $$ BEGIN DROP TABLE users; END $$;",
        "\ufeffDO 'BEGIN DROP TABLE users; END';",
        "DO LANGUAGE language 'BEGIN DROP TABLE t; END';",
        "\\echo migrating\nDO $$BEGIN DROP TABLE t; END$$;",
        "\\echo references\nDROP TRIGGER trg ON update CASCADE;",
        "\\set ON_ERROR_STOP on\nDO $$BEGIN DROP TABLE t; END$$;",
        "\\if :x\nDO $$BEGIN DELETE FROM t; END$$;\n\\endif",
        "SELECT 1 \\g\nDO $$BEGIN DROP TABLE t; END$$;",
    ],
)
def test_prefixed_destructive_sql(tmp_path: Path, sql: str) -> None:
    from shadow_stack.sequence import compatible

    assert not compatible(sql)
    repo(tmp_path)
    git(tmp_path, "checkout", "-b", "feat")
    commit(tmp_path, "1_new.sql", sql)
    with pytest.raises(ValueError, match="destructive"):
        scan(
            tmp_path,
            "main",
            {"pattern": r"(\d+)_.*", "glob": "*.sql", "scope": "branches"},
            compat=True,
        )


def deleted_branch(root: Path) -> None:
    repo(root)
    commit(root, "1_init.sql", "select 1")
    git(root, "checkout", "-b", "feat")
    commit(root, "trace", "intermediate")
    git(root, "rm", "1_init.sql")
    git(root, "commit", "-m", "delete")


@pytest.mark.parametrize("scope", ["branches", "worktrees", "all"])
def test_missing_parent(tmp_path: Path, scope: str) -> None:
    deleted_branch(tmp_path)
    parent = git(tmp_path, "rev-parse", "HEAD^").strip()
    (tmp_path / ".git" / "objects" / parent[:2] / parent[2:]).unlink()
    with pytest.raises(ValueError, match=parent):
        scan(
            tmp_path, "main", {"pattern": r"(\d+)_.*", "glob": "*.sql", "scope": scope}, compat=True
        )


@pytest.mark.parametrize("scope", ["branches", "worktrees"])
def test_shallow_history(tmp_path: Path, scope: str) -> None:
    source = tmp_path / "source"
    source.mkdir()
    deleted_branch(source)
    git(tmp_path, "clone", "--depth", "1", "--no-single-branch", source.as_uri(), "clone")
    with pytest.raises(ValueError, match="shallow history"):
        scan(
            tmp_path / "clone",
            "origin/main",
            {"pattern": r"(\d+)_.*", "glob": "*.sql", "scope": scope},
            compat=True,
        )
