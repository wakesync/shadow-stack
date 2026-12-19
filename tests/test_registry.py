import argparse
import importlib.metadata
import json
import os
import subprocess
import sys
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any
from unittest.mock import Mock

import pytest

from shadow_stack import cli, extensions, packs, registry
from shadow_stack.config import ConfigError, load_config


def register(sub: Any) -> None:
    sub.add_parser("dummy").add_argument("value", type=int)


def handle(args: argparse.Namespace, root: Path) -> int:
    return (
        load_config(root, Path(args.config) if args.config else None).sections["dummy"] + args.value
    )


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


@pytest.mark.parametrize("header", ["", "strict=false", "schema_version=2"])
def test_unknown(tmp_path: Path, header: str) -> None:
    path = tmp_path / "shadow-stack.toml"
    path.write_text(header + "\n[z]\n[a]")
    assert load_config(tmp_path).warnings == ("Unknown table [a]", "Unknown table [z]")
    path.write_text("schema_version=2\nstrict=true\n[z]\n[a]")
    with pytest.raises(ConfigError, match=r"\[a\].*\[z\]"):
        load_config(tmp_path)


@pytest.mark.parametrize(
    "header",
    ["schema_version=" + v for v in ("3", '"2"', "0", "true", "2.0")] + ["strict=1", "strict=true"],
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
depends_on=["mid","mid"]
required_tools=[" bin/x ","/abs/x"]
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
    assert end["required_tools"] == ["/abs/x", "bin/x"]
    assert end["depends_on"] == ["mid"] and data["plan_format"] == 1
    assert cli.main([*args[:-1], "missing"]) == 1
    assert "Unknown gate target" in capsys.readouterr().err
    assert cli.main(args[:3]) == 0
    assert "other" in capsys.readouterr().out


GATE = '\n[gates.a]\ncommands=[["true"]]\n'


def test_restore_and_snapshots() -> None:
    with registry.isolated_registry():
        snapshots = registry.get_sections(), registry.get_commands(), registry.get_property_packs()
        registry.register_section(SECTION)
        registry.register_command(COMMAND)
        registry.register_property_pack(PACK)
        assert not any(snapshots)
        with pytest.raises(RuntimeError), registry.isolated_registry():
            assert (
                not registry.get_sections()
                and not registry.get_commands()
                and not registry.get_property_packs()
            )
            raise RuntimeError
        assert registry.get_sections()["dummy"] is SECTION
        assert registry.get_commands()["dummy"] is COMMAND
        assert registry.get_property_packs()["dummy"] is PACK


def test_dropins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with registry.isolated_registry(), monkeypatch.context() as patch:
        patch.setattr(registry, "_DISCOVERED", False)
        for package in (extensions, packs):
            folder = tmp_path / package.__name__
            folder.mkdir()
            monkeypatch.setattr(package, "__path__", [str(folder)])
        for name in ("z_test", "a_test"):
            (
                tmp_path / extensions.__name__ / f"{name}.py"
            ).write_text(f"""from shadow_stack import registry as r
def register():
    r.get_commands()
    r.register_property_pack(r.PropertyPackSpec('{name}', 'test'))
""")
        (tmp_path / packs.__name__ / "test_pack.py").write_text(
            'from shadow_stack import registry as r\ndef register():\n    r.register_property_pack(r.PropertyPackSpec("pack", "test"))'
        )
        modules = [(extensions, "a_test"), (extensions, "z_test"), (packs, "test_pack")]
        try:
            with registry.isolated_registry(clear=False):
                assert list(registry.PROPERTY_PACKS) == ["a_test", "z_test", "pack"]
            assert list(registry.PROPERTY_PACKS) == ["a_test", "z_test", "pack"]
        finally:
            for package, name in modules:
                sys.modules.pop(f"{package.__name__}.{name}", None)
                vars(package).pop(name, None)


def test_missing_register(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with registry.isolated_registry(), monkeypatch.context() as patch:
        patch.setattr(registry, "_DISCOVERED", False)
        patch.setattr(extensions, "__path__", [str(tmp_path)])
        (tmp_path / "invalid_dropin.py").write_text("register = None")
        try:
            with pytest.raises(
                ConfigError, match=r"invalid_dropin failed to load: .*callable register"
            ):
                registry.discover_extensions()
        finally:
            sys.modules.pop("shadow_stack.extensions.invalid_dropin", None)
            if hasattr(extensions, "invalid_dropin"):
                delattr(extensions, "invalid_dropin")


def test_retry_discovery(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    attempts = 0

    def plugin() -> None:
        nonlocal attempts
        registry.register_command(COMMAND)
        registry.register_section(SECTION)
        registry.register_property_pack(PACK)
        attempts += 1
        if attempts == 1:
            raise RuntimeError("not ready")

    with registry.isolated_registry(), monkeypatch.context() as patch:
        patch.setattr(registry, "_DISCOVERED", False)
        ep = importlib.metadata.EntryPoint(
            name="example", value="plugin:register", group="shadow_stack.extensions"
        )
        patch.setattr(importlib.metadata, "entry_points", Mock(return_value=[ep]))
        patch.setattr(importlib.metadata.EntryPoint, "load", Mock(return_value=plugin))
        assert cli.main(["doctor"]) == 1
        assert (
            capsys.readouterr().err == "config error: extension example failed to load: not ready\n"
        )
        assert not (registry.SECTIONS or registry.COMMANDS or registry.PROPERTY_PACKS)
        assert registry.get_commands()["dummy"] is COMMAND
        assert registry.get_sections()["dummy"] is SECTION
        assert registry.get_property_packs()["dummy"] is PACK
        assert attempts == 2


def test_entry_point(tmp_path: Path) -> None:
    dist = tmp_path / "example-1.dist-info"
    dist.mkdir()
    (dist / "entry_points.txt").write_text("[shadow_stack.extensions]\nexample = plugin:register\n")
    (tmp_path / "plugin.py").write_text("""from shadow_stack import registry as r
def register():
    r.register_section(r.SectionSpec('example', lambda raw, root: raw['n'], int))
    r.register_property_pack(r.PropertyPackSpec('example','demo'))
    r.register_command(r.CommandSpec('example', lambda sub: sub.add_parser('example'), lambda args, root: 7))
""")
    (tmp_path / "shadow-stack.toml").write_text(
        "schema_version=2\nstrict=true\n[example]\nn=9" + GATE
    )

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "shadow_stack.cli", *args],
            cwd=tmp_path,
            env={
                **os.environ,
                "PYTHONPATH": os.pathsep.join((str(tmp_path), str(Path(cli.__file__).parents[1]))),
            },
            capture_output=True,
            text=True,
        )

    result = run("plan", "--json")
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["sections"]["example"] == 9 and "example" in data["property_packs"]
    assert run("example").returncode == 7


@pytest.mark.parametrize(
    ("text", "warning"),
    [
        ("schem_version=2", "Unknown key 'schem_version'"),
        ("typo=1", "Unknown key 'typo'"),
        ("[[unknown_items]]", "Unknown table array [[unknown_items]]"),
    ],
)
def test_unknown_keys(
    tmp_path: Path, text: str, warning: str, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "shadow-stack.toml"
    path.write_text("schema_version=2\nstrict=true\n" + text)
    with pytest.raises(ConfigError) as exc:
        load_config(tmp_path)
    assert str(exc.value) == warning
    path.write_text(text + GATE)
    for args in (["plan"], ["doctor"], ["doctor", "--json"], ["plan", "--json"], ["gate", "all"]):
        cli.main(["--root", str(tmp_path), *args])
        captured = capsys.readouterr()
        assert warning in captured.err
        if "--json" in args:
            assert json.loads(captured.out)["warnings"] == [warning]
        else:
            assert warning not in captured.out


@pytest.mark.parametrize("text", ["[dummy]", ""])
def test_invalid_section(tmp_path: Path, text: str, capsys: pytest.CaptureFixture[str]) -> None:
    def fail() -> int:
        raise ValueError("invalid default")

    (tmp_path / "shadow-stack.toml").write_text(text + GATE)
    with registry.isolated_registry():
        registry.register_section(replace(SECTION, default_factory=fail))
        with pytest.raises(ConfigError, match=r"\[dummy\] invalid configuration"):
            load_config(tmp_path)
        assert cli.main(["--root", str(tmp_path), "plan"]) == 1
        err = capsys.readouterr().err
        assert "invalid configuration" in err and "Traceback" not in err


def test_names_and_builtins() -> None:
    with registry.isolated_registry():
        parser = cli.build_parser()
        choices = next(a.choices for a in parser._actions if a.dest == "command")
        assert choices is not None
        assert set(choices) == registry.CORE_COMMANDS
        for name in ["gate", "plan", "-bad", "bad name", "a.b"]:
            with pytest.raises(ValueError):
                registry.register_command(replace(COMMAND, name=name))
        for name in ["-bad", "bad name", "a.b"]:
            with pytest.raises(ValueError):
                registry.register_property_pack(replace(PACK, name=name))
        for name in ["a-b", "replay.v2", "bad name", "-bad"]:
            with pytest.raises(ValueError):
                registry.register_section(replace(SECTION, name=name))


@pytest.mark.parametrize("mode", ["replace", "extra", "missing", "alias", "mutate"])
def test_bad_command(mode: str) -> None:
    def rogue(sub: Any) -> None:
        if mode == "alias":
            sub.choices["dummy"] = sub.choices["gate"]
            return
        if mode == "mutate":
            sub.choices["gate"].set_defaults(func=handle)
        parser = sub.add_parser("dummy")
        if mode == "replace":
            sub.choices["gate"] = parser
        elif mode == "extra":
            sub.add_parser("bar")

    with registry.isolated_registry():
        registry.register_command(
            registry.CommandSpec("dummy", rogue, None if mode == "missing" else handle)
        )
        with pytest.raises(ValueError):
            cli.build_parser()


@pytest.mark.parametrize("tool", ["", "  ", "/", "///"])
def test_tools(tmp_path: Path, tool: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(GATE + f'required_tools=["{tool}"]')
    with pytest.raises(ConfigError, match="required_tools"):
        load_config(tmp_path)


def test_canonical_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Mode(Enum):
        FAST = "fast"

    @dataclass(frozen=True)
    class Options:
        values: MappingProxyType[str, object]

    (tmp_path / "sub").mkdir()
    monkeypatch.chdir(tmp_path / "sub")
    outside = tmp_path.parent / "external"
    options = Options(
        MappingProxyType(
            {
                "relative": Path("docs/file"),
                "file": outside,
                "mode": Mode.FAST,
                "flags": frozenset({"b", "a"}),
            }
        )
    )
    path = tmp_path / "shadow-stack.toml"
    args = ["--root", str(tmp_path), "plan", "--json"]
    b = GATE.replace("gates.a", "gates.b")
    with registry.isolated_registry():
        registry.register_section(replace(SECTION, default_factory=lambda: options))
        outputs: list[str] = []
        for text in (GATE + b, b + GATE):
            path.write_text(text)
            assert cli.main(args) == 0
            outputs.append(capsys.readouterr().out)
        assert outputs[0] == outputs[1]
        assert json.loads(outputs[0])["sections"]["dummy"]["values"] == {
            "relative": "docs/file",
            "file": outside.as_posix(),
            "mode": "fast",
            "flags": ["a", "b"],
        }
        for text in ("", GATE + "required=false"):
            path.write_text(text)
            assert cli.main(args) == 1
            assert "target" in capsys.readouterr().err
