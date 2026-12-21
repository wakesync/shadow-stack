import json
import subprocess
import sys
from pathlib import Path

import pytest

from shadow_stack import docs_check
from shadow_stack.config import ConfigError


def test_links(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "a b.markdown").touch()
    (docs / "a(b).md").touch()
    (tmp_path / "README.md").write_text(r"""[a](docs/a%20b.markdown?q#f "title") [b](docs/a\(b\).md)
[c](docs/a(b).md) [d](<docs/a b.markdown>)
[1](#top) [2](https://example.com) [3](/site) [4](mailto:user)
~~~md
[x](bad)
~~~
```
[x](bad)
```
    [x](bad)
	[x](bad)
`[x](bad)` <!--
[x](bad) -->
[x](missing)
[id]: <also missing> 'title'
""")
    assert docs_check.check(tmp_path, {}) == [
        "README.md:14: broken local link: missing",
        "README.md:15: broken local link: also missing",
    ]


def test_index(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "new.md").touch()
    assert docs_check.check(tmp_path, {}) == [
        "docs/new.md: not linked from README.md, CONTRIBUTING.md"
    ]
    assert docs_check.check(tmp_path, {"indexes": []})
    assert docs_check.check(tmp_path, {"ignore_unindexed": ["docs/*.md"]}) == []
    assert docs_check.check(tmp_path, {"require_indexed": False}) == []
    (tmp_path / "README.md").write_text("[id]: docs/new.md")
    assert docs_check.check(tmp_path, {}) == []


def test_escape(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "link").symlink_to(tmp_path.parent)
    (tmp_path / "README.md").write_text("[a](docs/link)\n[b](%2e%2e/)")
    assert len(docs_check.check(tmp_path, {})) == 3
    assert len(docs_check.check(tmp_path, {"fail_on_symlink": False})) == 2
    with pytest.raises(ConfigError):
        docs_check.settings({"scan_paths": ["docs/link/file"]}, tmp_path)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("unknown", False),
        ("docs_dir", "../docs"),
        ("docs_dir", "/docs"),
        ("scan_paths", "docs"),
        ("indexes", ["C:foo.md"]),
        ("indexes", [1]),
        ("ignore_unindexed", ["../*"]),
        ("ignore_unindexed", ["doc\\*"]),
        ("docs_dir", "a\0b"),
        ("require_indexed", 1),
        ("fail_on_symlink", "false"),
    ],
)
def test_bad_settings(tmp_path: Path, key: str, value: object) -> None:
    with pytest.raises(ConfigError):
        docs_check.settings({key: value}, tmp_path)


def test_cli(tmp_path: Path) -> None:
    cfg = tmp_path / "shadow-stack.toml"
    cfg.write_text("schema_version = 2\n[docs]\n")
    cmd = [
        sys.executable,
        "-m",
        "shadow_stack.cli",
        "--root",
        str(tmp_path),
        "docs",
        "check",
        "--json",
    ]
    assert json.loads(subprocess.check_output(cmd)) == {"ok": True, "violations": []}
    cfg.write_text("schema_version = 2\n[docs]\ninvalid = true\n")
    result = subprocess.run(cmd, capture_output=True)
    assert result.returncode == 1
    assert json.loads(result.stdout)["error"]
