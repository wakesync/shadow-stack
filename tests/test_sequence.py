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
    assert f.exists()
    f.write_text("DROP /* comment */ TABLE x")
    with pytest.raises(ValueError, match="destructive"):
        scan(r, "main", rule)
    f.write_text("-- shadow-stack: allow-destructive reviewed\nDROP TABLE x")
    scan(r, "main", rule)
    f.rename(r / "0027_c.sql")
    with pytest.raises(ValueError, match="base"):
        scan(r, "main", rule)
