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
            patch.setattr(package, "__path__", [str(folder)])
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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    attempts = 0

    def plugin() -> None:
        nonlocal attempts
        registry.register_hook("drift.remap", handle)
        registry.register_command(COMMAND)
        registry.register_section(SECTION)
        registry.register_property_pack(PACK)
        attempts += 1
        if attempts == 1:
            raise RuntimeError("not ready")

    with registry.isolated_registry(), monkeypatch.context() as patch:
        patch.setattr(registry, "_DISCOVERED", False)
        for package in (extensions, packs):
            folder = tmp_path / package.__name__
            folder.mkdir()
            patch.setattr(package, "__path__", [str(folder)])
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
        assert not registry.CORE_HOOKS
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
    (tmp_path / "alias").symlink_to(tmp_path / "sub")
    options = Options(
        MappingProxyType(
            {
                "relative": Path("docs/file"),
                "linked": tmp_path / "alias" / "file",
                "parent": tmp_path / "sub/../file",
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
            "linked": "sub/file",
            "parent": "file",
            "file": outside.as_posix(),
            "mode": "fast",
            "flags": ["a", "b"],
        }
        for text in ("", GATE + "required=false"):
            path.write_text(text)
            assert cli.main(args) == 1
            assert "target" in capsys.readouterr().err


def test_array_section(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "shadow-stack.toml"
    path.touch()
    with registry.isolated_registry():
        registry.register_section(
            registry.SectionSpec("sequence", lambda rows, root: rows, list, is_array=True)
        )
        assert load_config(tmp_path).sections["sequence"] == []
        for bad in ("[sequence]", "sequence=[1]"):
            path.write_text(bad)
            with pytest.raises(ConfigError, match="array of tables"):
                load_config(tmp_path)
        path.write_text("[[sequence]]\nx=[1]\n[[sequence]]\nx=[2]")
        import tomllib

        raw = tomllib.loads(path.read_text())
        monkeypatch.setattr(tomllib, "loads", Mock(return_value=raw))
        rows = load_config(tmp_path).sections["sequence"]
        assert rows == raw["sequence"]
        rows[0]["x"].append(3)
        assert raw["sequence"][0]["x"] == [1]


def test_hooks() -> None:
    with registry.isolated_registry():
        with pytest.raises(ValueError):
            registry.register_hook("drift", handle)
        with pytest.raises(ValueError):
            registry.register_hook("drift.remap", None)  # type: ignore[arg-type]
        registry.register_hook("drift.remap", handle)
        with pytest.raises(ValueError):
            registry.register_hook("drift.remap", handle)
        with registry.isolated_registry():
            assert registry.get_hook("drift.remap") is None
        assert registry.get_hook("drift.remap") is handle


def test_plugin_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    with registry.isolated_registry(), monkeypatch.context() as patch:
        patch.setattr(registry, "_DISCOVERED", False)
        ep = Mock(value="mod:register")
        ep.name = "mod"
        ep.load.return_value = object()
        patch.setattr(importlib.metadata, "entry_points", Mock(return_value=[ep]))
        with pytest.raises(ConfigError, match="entry point must be callable") as error:
            registry.get_hook("drift.remap")
        assert isinstance(error.value.__cause__, TypeError)
        ep.load.return_value = Mock(side_effect=ConfigError("original"))
        with pytest.raises(ConfigError, match=r"^original$"):
            registry.discover_extensions()


ADAPTER = '\n[[replay.adapters]]\nname="a"\ntrace_glob="*"\ncommand=["run"]\n'


def test_core_fields(tmp_path: Path) -> None:
    path = tmp_path / "shadow-stack.toml"
    path.write_text(GATE + ADAPTER)
    cfg = load_config(tmp_path)
    assert cfg.gates["a"].env_allow is None
    assert cfg.spec_drift.base_ref == "origin/main" and not cfg.spec_drift.require_anchor_on_base
    assert not cfg.replay.adapters[0].strict_kills
    path.write_text(
        GATE
        + 'env_allow=[]\nexclusive_resources=["cpu"]'
        + ADAPTER
        + """
strict_kills=true
expected_kills={m="x",n=["x","y"]}
declared_actions=["go"]
[spec_drift]
base_ref="dev"
require_anchor_on_base=true"""
    )
    cfg = load_config(tmp_path)
    assert cfg.gates["a"].env_allow == () and cfg.gates["a"].exclusive_resources == ("cpu",)
    assert cfg.spec_drift.base_ref == "dev" and cfg.spec_drift.require_anchor_on_base
    adapter = cfg.replay.adapters[0]
    assert adapter.strict_kills and adapter.declared_actions == ("go",)
    assert adapter.expected_kills == {"m": ("x",), "n": ("x", "y")}


@pytest.mark.parametrize(
    "text",
    [
        GATE + "env_allow=[1]",
        GATE + 'exclusive_resources=[""]',
        'spec_drift.base_ref=" "',
        "spec_drift.require_anchor_on_base=1",
        ADAPTER + "strict_kills=1",
        ADAPTER + 'declared_actions=[""]',
        *[
            ADAPTER + "expected_kills=" + v
            for v in ("1", '{""="x"}', '{m=""}', "{m=[]}", '{m=[""]}', "{m=3}")
        ],
    ],
)
def test_bad_fields(tmp_path: Path, text: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(text)
    with pytest.raises(ConfigError):
        load_config(tmp_path)


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("drift.remap", "drift remap a.qnt --base dev"),
        ("drift.remap", "drift remap a.qnt"),
        ("drift.pr_range", "drift --pr-range A..B"),
        ("drift.pr_range", "drift --pr-range A...B"),
        ("plan.explain_cache", "plan --explain-cache --json --target a"),
    ],
)
def test_dispatch(tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, args: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(GATE)
    argv = ["--root", str(tmp_path), *args.split()]
    with registry.isolated_registry():
        assert cli.main(argv) == 1
        assert "not available (extension not registered)" in capsys.readouterr().err
        hook = Mock(return_value=7)
        registry.register_hook(name, hook)
        assert cli.main(argv) == 7
        cfg, opts, *extra = hook.call_args.args
        assert cfg.root == tmp_path
        if name == "drift.remap":
            assert opts.spec == "a.qnt" and opts.base == ("dev" if "--base" in args else None)
        elif name == "drift.pr_range":
            assert opts.pr_range == argv[-1]
        else:
            assert opts.json and extra[0]["execution_order"] == ["a"]

        for result in (None, 0.5, True, False, "0"):
            hook.return_value = result
            assert cli.main(argv) == 1
            assert capsys.readouterr().err.strip() == (
                f"config error: hook {name} must return an int exit code, got {type(result).__name__}"
            )
        hook.side_effect = ConfigError("original")
        assert cli.main(argv) == 1
        assert capsys.readouterr().err.strip() == "config error: original"


@pytest.mark.parametrize("ref", ["--output=/tmp/pwn", " dev ", "a b", "a\nb", "", "a\x7fb", 1])
def test_bad_ref(tmp_path: Path, ref: object) -> None:
    (tmp_path / "shadow-stack.toml").write_text(f"spec_drift.base_ref={json.dumps(ref)}" + GATE)
    with pytest.raises(ConfigError, match=r"spec_drift\.base_ref"):
        load_config(tmp_path)


def test_normalization(tmp_path: Path) -> None:
    path = tmp_path / "shadow-stack.toml"
    values = '[" z", "a ", "z"]\n'
    path.write_text(
        GATE
        + f"env_allow={values}exclusive_resources={values}"
        + ADAPTER
        + f"declared_actions={values}"
        + 'expected_kills={" m "=[" x", "y ", "x"]}'
    )
    cfg = load_config(tmp_path)
    gate = cfg.gates["a"]
    adapter = cfg.replay.adapters[0]
    assert gate.env_allow == gate.exclusive_resources == adapter.declared_actions == ("z", "a")
    assert adapter.expected_kills == {"m": ("x", "y")}
    path.write_text(GATE + ADAPTER + 'expected_kills={" m "="x",m="y"}')
    with pytest.raises(ConfigError, match="duplicate mutant"):
        load_config(tmp_path)


def test_array_parser_error(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(GATE + "[[sequence]]")
    with registry.isolated_registry():
        parser = Mock(side_effect=ValueError("bad row"))
        registry.register_section(registry.SectionSpec("sequence", parser, list, is_array=True))
        with pytest.raises(ConfigError, match=r"\[\[sequence\]\] invalid configuration: bad row"):
            load_config(tmp_path)


def test_plan_loop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    loop = tmp_path / "loop"
    loop.symlink_to(loop)
    (tmp_path / "shadow-stack.toml").write_text(GATE)
    with registry.isolated_registry():
        registry.register_section(registry.SectionSpec("loop", Mock(), lambda: loop))
        assert cli.main(["--root", str(tmp_path), "plan", "--target", "a", "--json"]) == 0
        # Python 3.13+ can leave loops unresolved in non-strict mode.
        assert json.loads(capsys.readouterr().out)["sections"]["loop"] in ("loop", loop.as_posix())
        for error in (RuntimeError, OSError):
            with monkeypatch.context() as patch:
                patch.setattr(Path, "resolve", Mock(side_effect=error))
                assert cli.encode_plan_value(loop, tmp_path) == loop.as_posix()


def test_invalid_drift(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "shadow-stack.toml").write_text("[")
    argv = ["--root", str(tmp_path), "drift"]
    for bad in (
        "",
        " ",
        "A",
        "A..",
        "..B",
        "--upload-pack=x..B",
        "A..--bad",
        "A..B..C",
        "A B..C",
        "A....B",
        "A..B\x01",
    ):
        assert cli.main([*argv, "--pr-range", bad]) == 1
        assert "--pr-range" in capsys.readouterr().err
    assert cli.main([*argv, "remap", "   "]) == 1
    assert "spec must not be blank" in capsys.readouterr().err
    for base in ("--bad", " ", "", "a b"):
        assert cli.main([*argv, "remap", "a.qnt", "--base", base]) == 1
        assert "--base" in capsys.readouterr().err


def test_drift_modes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "shadow-stack.toml").write_text(GATE)
    argv = ["--root", str(tmp_path), "drift"]
    assert cli.main(argv) == cli.main([*argv, "--print-digests"]) == 0
    (tmp_path / "shadow-stack.toml").write_text("[")
    for flags in (
        "--print-digests remap a",
        "--pr-range A..B remap a",
        "--print-digests --pr-range A..B",
    ):
        assert cli.main([*argv, *flags.split()]) == 1
        assert "mutually exclusive" in capsys.readouterr().err
