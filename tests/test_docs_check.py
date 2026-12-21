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
    assert docs_check.check(tmp_path, {"indexes": []}) == ["docs/new.md: not linked from any index"]
    assert docs_check.check(tmp_path, {"ignore_unindexed": ["docs/*.md"]}) == []
    assert docs_check.check(tmp_path, {"require_indexed": False}) == []
    (tmp_path / "README.md").write_text("[id]: docs/new.md")
    assert docs_check.check(tmp_path, {}) == []


def test_escape(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "link").symlink_to(tmp_path.parent)
    (tmp_path / "README.md").write_text("[a](docs/link)\n[b](%2e%2e/)")
    expected = [
        "README.md:1: link escapes repository: docs/link",
        "README.md:2: link escapes repository: ../",
    ]
    assert docs_check.check(tmp_path, {}) == [*expected, "docs/link: symlink not allowed"]
    assert docs_check.check(tmp_path, {"fail_on_symlink": False}) == expected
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
    assert json.loads(result.stdout)["error"] == "invalid docs settings"


def test_markdown_blocks(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/real.md").touch()
    (tmp_path / "README.md").write_text("""- Guides
    - [Real](docs/real.md)
1. step

    See [guide](missing.md).
para
    [a](a.md)
```inline``` and [link](x.md)
```
```~
[hidden](bad)
````
<!-- unclosed
[hidden](bad)

[shown](b.md)
""")
    assert docs_check.check(tmp_path, {}) == [
        f"README.md:{line}: broken local link: {name}.md"
        for line, name in [(16, "b"), (5, "missing"), (7, "a"), (8, "x")]
    ]


def test_inline() -> None:
    text = r"""\` [escaped](one) `

` [para](two)

` [three](three)

\\[even](four) \[odd](bad) \\`[hidden](bad)`
[![badge](badge.svg)](docs/guide.md)
[Array[int]](five)
[multi
line](six)
[^n]: footnote
[NOTE]: See the docs below.
[2026-12-21]: Release summary
[id]: seven (title)
[x](docs\a.md)
[not

link](bad)"""
    assert list(docs_check.links(text.replace("\n", "\r\n"))) == [
        (1, "one"),
        (3, "two"),
        (5, "three"),
        (7, "four"),
        (8, "badge.svg"),
        (8, "docs/guide.md"),
        (9, "five"),
        (10, "six"),
        (15, "seven"),
        (16, r"docs\a.md"),
    ]


@pytest.mark.parametrize("pattern", ["*.md", "**", "**/*.md", "[tw]??.md"])
def test_recursive(tmp_path: Path, pattern: str) -> None:
    root = tmp_path / "repo[1]_test"
    folder = root / "docs/slices"
    (folder / "deep").mkdir(parents=True)
    (folder / "top.md").touch()
    if "**" in pattern:
        (folder / "deep/nested.md").touch()
    assert docs_check.check(root, {"ignore_unindexed": ["docs/slices/" + pattern]}) == []


def test_decode(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/guide.md").touch()
    (tmp_path / "docs/bad.md").write_bytes(b"\xff")
    (tmp_path / "README.md").write_text(
        f"[a](../{tmp_path.name}/docs/guide.md)\n[b](%2f{tmp_path.as_posix()[1:]}/docs/guide.md)\n[c](%00)\n[d](C%3A/foo)"
    )
    assert docs_check.check(tmp_path, {"require_indexed": False}) == [
        f"README.md:1: link escapes repository: ../{tmp_path.name}/docs/guide.md",
        f"README.md:2: link escapes repository: {tmp_path}/docs/guide.md",
        "README.md:3: broken local link: \0",
        "README.md:4: link escapes repository: C:/foo",
        "docs/bad.md: invalid UTF-8",
    ]


@pytest.mark.parametrize("key", ["docs_dir", "indexes", "scan_paths"])
def test_missing(tmp_path: Path, key: str) -> None:
    with pytest.raises(ConfigError, match=f"missing docs.{key}: typo.md"):
        docs_check.check(tmp_path, {key: "typo.md" if key == "docs_dir" else ["typo.md"]})


def test_cli_without_docs(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text("schema_version = 2\n")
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
    result = subprocess.run(cmd, capture_output=True)
    assert result.returncode == 1 and b"Traceback" not in result.stderr
    assert json.loads(result.stdout) == {"ok": False, "error": "missing docs.docs_dir: docs"}
    (tmp_path / "docs").mkdir()
    for name in ["README.md", "CONTRIBUTING.md"]:
        (tmp_path / name).touch()
    assert json.loads(subprocess.check_output(cmd)) == {"ok": True, "violations": []}


def test_backslash_span_closers(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/real.md").touch()
    (
        tmp_path / "README.md"
    ).write_text(r"""Avoid `\` in paths; see [missing](docs/missing.md) and `docs_dir`.
See `\` in [real](docs/real.md) and `other`.
See [escape `\`](docs/broken1.md) and [also `x`](docs/broken2.md).""")
    assert docs_check.check(tmp_path, {}) == [
        "README.md:1: broken local link: docs/missing.md",
        "README.md:3: broken local link: docs/broken1.md",
        "README.md:3: broken local link: docs/broken2.md",
    ]


@pytest.mark.parametrize(
    "opening,closing", [("```markdown", "```"), ("~~~md", "~~~"), ("```", "````")]
)
def test_list_fences(opening: str, closing: str) -> None:
    text = f"10. Step:\n\n    {opening}\n    first\n\n    [ex](missing.md)\n    {closing}\n[real](real.md)"
    assert list(docs_check.links(text)) == [(8, "real.md")]


def test_link_boundaries() -> None:
    assert list(docs_check.links("[a](<missing)\n)")) == []
    assert list(docs_check.links('[b](docs/ok.md "see [other](missing.md)")')) == [
        (1, "docs/ok.md")
    ]
    assert list(docs_check.links("[![badge](badge.svg)](docs/guide.md)")) == [
        (1, "badge.svg"),
        (1, "docs/guide.md"),
    ]
