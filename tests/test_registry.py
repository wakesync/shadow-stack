import argparse
import json
from pathlib import Path
from typing import Any

import pytest

from shadow_stack import cli, registry
from shadow_stack.config import ConfigError, load_config


def register(sub: Any) -> None:
    sub.add_parser("dummy").add_argument("value", type=int)


def handle(args: argparse.Namespace, root: Path) -> int:
    return load_config(root).sections["dummy"] + args.value


SECTION = registry.SectionSpec("dummy", lambda raw, root: raw["number"], lambda: 7)
COMMAND = registry.CommandSpec("dummy", register, handle)
PACK = registry.PropertyPackSpec("dummy", "Example")


def test_extension(tmp_path: Path) -> None:
    path = tmp_path / "shadow-stack.toml"
    path.touch()
    with registry.isolated_registry():
        registry.register_section(SECTION)
        registry.register_command(COMMAND)
        registry.register_property_pack(PACK)
        assert load_config(tmp_path).sections["dummy"] == 7
        path.write_text("schema_version=2\nstrict=true\n[dummy]\nnumber=4")
        assert cli.main(["--root", str(tmp_path), "dummy", "3"]) == 7
        with pytest.raises(ValueError):
            registry.register_section(SECTION)
        with pytest.raises(ValueError):
            registry.register_command(COMMAND)
        with pytest.raises(ValueError):
            registry.register_property_pack(PACK)
    assert "dummy" not in registry.get_sections()
    assert "dummy" not in registry.get_commands()
    assert "dummy" not in registry.get_property_packs()


@pytest.mark.parametrize("header", ["", "strict=true", "schema_version=2"])
def test_unknown(tmp_path: Path, header: str) -> None:
    path = tmp_path / "shadow-stack.toml"
    path.write_text(header + "\n[z]\n[a]")
    assert load_config(tmp_path).warnings == ("Unknown table [a]", "Unknown table [z]")
    path.write_text("schema_version=2\nstrict=true\n[z]\n[a]")
    with pytest.raises(ConfigError, match=r"\[a\].*\[z\]"):
        load_config(tmp_path)


@pytest.mark.parametrize(
    "header", ["schema_version=" + v for v in ("3", '"2"', "0", "true", "2.0")] + ["strict=1"]
)
def test_invalid(tmp_path: Path, header: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(header)
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_plan(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "shadow-stack.toml").write_text("""
[gates.other]
commands=[["unused"]]
[gates.end]
commands=[["tool"]]
depends_on=["mid"]
required_tools=["explicit"]
[gates.mid]
commands=[["check"]]
depends_on=["base"]
[gates.base]
commands=[["bin/z"],["a"]]
inputs=["*.txt"]
""")
    for name in ("z.txt", "a.txt"):
        (tmp_path / name).touch()
    args = ["--root", str(tmp_path), "plan", "--json", "--target", "end"]
    with registry.isolated_registry():
        registry.register_section(SECTION)
        assert cli.main(args) == 0
        output = capsys.readouterr().out
        assert cli.main(args) == 0
        assert capsys.readouterr().out == output
    data = json.loads(output)
    assert data["execution_order"] == ["base", "mid", "end"]
    assert data["sections"] == {"dummy": 7}
    assert data["property_packs"] == []
    assert data["schema_version"] == 1 and data["strict"] is False
    base, mid, end = data["gates"]
    assert base["matched_inputs"] == ["a.txt", "z.txt"]
    assert base["required_tools"] == ["a", "z"]
    assert base["cache_eligible"] and not mid["cache_eligible"]
    assert end["required_tools"] == ["explicit"]
    assert cli.main([*args[:-1], "missing"]) == 1
    assert "Unknown gate target" in capsys.readouterr().err
    assert cli.main(args[:3]) == 0
    assert "other" in capsys.readouterr().out
