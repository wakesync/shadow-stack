from pathlib import Path

from shadow_stack import arch

MATRIX: dict[str, list[str]] = {
    "__init__": [],
    "arch": ["config"],
    "attest": ["config", "patch_guard"],
    "cache": ["config", "receipts", "toolchain"],
    "cli": [
        "__init__",
        "cache",
        "config",
        "doom_loop",
        "hygiene",
        "patch_guard",
        "registry",
        "replay",
        "runner",
        "scaffold",
        "spec_drift",
        "vacuity",
    ],
    "config": ["registry"],
    "contract_lock": ["cache", "config", "dafny_expr", "dafny_vacuity", "patch_guard"],
    "dafny_expr": ["dafny_vacuity"],
    "dafny_vacuity": ["dafny_expr"],
    "doom_loop": ["config", "runner"],
    "extensions": [
        "arch",
        "attest",
        "cli",
        "config",
        "contract_lock",
        "lanes",
        "properties",
        "receipts",
        "registry",
        "review_fsm",
        "runner",
        "sequence",
        "spec_drift",
        "structural",
        "toolchain",
        "wave",
    ],
    "hygiene": ["config"],
    "lanes": ["wave"],
    "packs": [],
    "patch_guard": ["config"],
    "properties": ["config", "replay"],
    "receipts": ["cache", "config"],
    "registry": ["config"],
    "replay": ["cache", "config"],
    "review_fsm": [],
    "runner": ["cache", "config", "receipts", "toolchain", "vacuity"],
    "scaffold": ["config", "runner"],
    "schemas": [],
    "sequence": ["patch_guard", "wave"],
    "spec_drift": ["cache", "config"],
    "structural": ["arch", "config", "patch_guard"],
    "toolchain": ["config", "receipts"],
    "vacuity": ["cache", "config", "dafny_vacuity"],
    "wave": ["config", "patch_guard"],
}


def test_package_matrix() -> None:
    assert arch.check(Path(__file__).resolve().parents[1], {"layers": MATRIX}) == []


def test_two_sides(tmp_path: Path) -> None:
    base = tmp_path / "src/shadow_stack"
    base.mkdir(parents=True)
    (base / "runner.py").touch()
    source = base / "vacuity.py"
    source.write_text("from shadow_stack.runner import check")
    layers: dict[str, list[str]] = {"runner": [], "vacuity": []}
    config = {"layers": layers}
    assert arch.check(tmp_path, config) == [
        "src/shadow_stack/vacuity.py:1: forbidden vacuity -> runner"
    ]
    layers["vacuity"] = ["runner"]
    source.write_text("")
    assert arch.check(tmp_path, config) == ["unused vacuity -> runner"]
    source.write_text("if TYPE_CHECKING:\n from . import runner")
    (base / "extra.py").touch()
    assert arch.check(tmp_path, config) == ["unknown module extra"]
    (base / "sub").mkdir()
    (base / "sub/module.py").write_text(
        "def f():\n from ..runner import run\n import shadow_stack.extra"
    )
    layers.update(extra=[], sub=["runner"])
    assert arch.check(tmp_path, config) == [
        "src/shadow_stack/sub/module.py:3: forbidden sub -> extra"
    ]


def test_unknown_stub_layers(tmp_path: Path) -> None:
    base = tmp_path / "src/shadow_stack"
    for name in [".hidden", "Bad-Name", "__pycache__"]:
        (base / name).mkdir(parents=True)
        (base / name / "a.pyi").touch()
    (base / "a.pyi").write_text("import shadow_stack.b")
    (base / "b.py").touch()
    assert arch.check(tmp_path, {"layers": {"a": [], "b": [], "ghost": []}}) == [
        "missing layer ghost",
        "src/shadow_stack/a.pyi:1: forbidden a -> b",
        "unknown module .hidden",
        "unknown module Bad-Name",
    ]
