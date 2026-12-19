import json
from pathlib import Path
from typing import Any

import pytest

from shadow_stack import cli, registry
from shadow_stack.extensions.properties_pack import settings
from shadow_stack.properties import catalog
from shadow_stack.properties.harness import verify


def test_catalog(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    entries = catalog()
    assert len(entries) == 5
    assert entries.keys() <= registry.get_property_packs().keys()
    args = ["--root", str(tmp_path), "properties"]
    for command, expected in [
        (["list"], list(entries.values())),
        (["inspect", "review_fsm"], entries["review_fsm"]),
    ]:
        assert cli.main([*args, *command, "--json"]) == 0
        first = capsys.readouterr().out
        assert json.loads(first) == expected
        assert cli.main([*args, *command, "--json"]) == 0
        assert capsys.readouterr().out == first
    assert settings({"enabled": list(entries), "extra_dirs": ["specs"]}, tmp_path)[
        "extra_dirs"
    ] == ["specs"]


@pytest.mark.parametrize(
    "data",
    [
        {"unknown": []},
        {"enabled": ["missing"]},
        {"enabled": "review_fsm"},
        {"extra_dirs": [1]},
        {"extra_dirs": ["../outside"]},
        {"extra_dirs": ["/absolute"]},
    ],
)
def test_invalid(data: dict[str, Any], tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        settings(data, tmp_path)


def test_init(tmp_path: Path) -> None:
    args = ["--root", str(tmp_path), "properties", "init", "exclusive_lease", "--dest"]
    assert cli.main([*args, "../outside"]) == 1
    assert cli.main([*args, "demo"]) == 0
    dest = tmp_path / "demo"
    assert sorted(f.name for f in dest.iterdir()) == [
        "adapter_template.py",
        "pack.toml",
        "spec.qnt",
    ]
    spec = dest / "spec.qnt"
    spec.write_text("edited")
    assert cli.main([*args, "demo"]) == 1 and spec.read_text() == "edited"
    assert cli.main([*args, "demo", "--force"]) == 0 and "invFence" in spec.read_text()
    (tmp_path / "link").symlink_to(dest)
    assert cli.main([*args, "link", "--force"]) == 1
    spec.unlink()
    spec.symlink_to(dest / "pack.toml")
    assert cli.main([*args, "demo", "--force"]) == 1


@pytest.mark.parametrize("name", sorted(catalog()))
def test_live(name: str) -> None:
    manifest = catalog()[name]
    result = verify(name)
    assert result.verdict == "PASSED", result.message
    assert set(result.seen_actions) == set(manifest["actions"])
    assert {r.mutant: r.killed_by for r in result.mutant_results} == manifest["expected_kills"]
    assert all(
        r.phase == "verdict" and r.status == "KILLED" and r.step for r in result.mutant_results
    )
    bad = verify(name, unknown=True)
    assert bad.verdict == "INFRA_FAIL" and bad.mutant_results[0].phase == "setup"
