import tomllib
from pathlib import Path

import pytest

from shadow_stack import arch
from shadow_stack.config import ConfigError

MATRIX: dict[str, list[str]] = tomllib.loads(
    (Path(__file__).resolve().parents[1] / "shadow-stack.toml").read_text(encoding="utf-8")
)["arch"]["layers"]


def test_package_matrix() -> None:
    assert all("*" not in edges for edges in MATRIX.values())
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


def test_layer_guards(tmp_path: Path) -> None:
    pkg = tmp_path / "src/shadow_stack"
    pkg.mkdir(parents=True)
    (pkg / "peer.py").touch()
    (pkg / "core.py").write_text("""import os.path
from asyncio import subprocess
from . import peer
import json
import requests.api
open = eval
open('x')
import time as t
t.time()
from datetime import datetime as dt
dt.now()
from time import time
time()
from time import time as now
now()
import uuid
uuid.uuid4()
""")
    result = arch.check(
        tmp_path,
        dict(
            layers={"core": ["peer"], "peer": []},
            forbidden_imports={"core": ["os", "asyncio.subprocess", "shadow_stack.peer"]},
            allowed_external_imports={"core": ["time", "datetime", "uuid", "json"]},
            forbidden_loads={"core": ["open", "eval"]},
            forbidden_calls={"core": ["time.time", "datetime.datetime.now", "uuid.uuid4"]},
        ),
    )
    assert result == sorted(
        f"src/shadow_stack/core.py:{msg}"
        for msg in [
            "1: forbidden import core -> os",
            "2: forbidden import core -> asyncio.subprocess",
            "3: forbidden import core -> shadow_stack.peer",
            "5: unapproved external import core -> requests",
            "6: forbidden load core -> eval",
            "7: forbidden load core -> eval",
            "9: forbidden call core -> time.time",
            "11: forbidden call core -> datetime.datetime.now",
            "13: forbidden call core -> time.time",
            "15: forbidden call core -> time.time",
            "17: forbidden call core -> uuid.uuid4",
        ]
    )


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("unknown", {}),
        ("forbidden_calls", {"other": []}),
        ("forbidden_calls", {"core": ["a..b"]}),
        ("forbidden_imports", {"core": ["os", "os"]}),
        ("forbidden_loads", {"core": ["a.b"]}),
        ("allowed_external_imports", {"core": [""]}),
        ("forbidden_imports", {"core": "os"}),
        ("forbidden_calls", []),
    ],
)
def test_guard_validation(tmp_path: Path, key: str, value: object) -> None:
    with pytest.raises(ConfigError):
        arch.settings({"layers": {"core": []}, key: value}, tmp_path)


def test_scoped_calls(tmp_path: Path) -> None:
    pkg = tmp_path / "src/shadow_stack"
    pkg.mkdir(parents=True)
    (pkg / "core.py").write_text("""import datetime; datetime.datetime.now()
import datetime as dt; dt.datetime.now()
from datetime import datetime; datetime.now()
from datetime import datetime as dt; dt.now()
from my_pure_clock import datetime as clk; clk.now()
def pure(datetime): return datetime.now()
def f1(): from time import time as x
def f2(): x = lambda: 1; x()
import time; fn = time.time; fn()
mod = time; mod.time()
async def f(time): time.time()
(lambda time: time.time())(None)
[time.time() for time in objects]
class C:
 time = clock
 time.time()
 def method(self): time.time()
def local():
 for time in objects: time.time()
 with ctx as dt: dt.now()
 try: pass
 except Exception as datetime: datetime.now()
 def eval(): pass
 eval()
eval()
import builtins as b; b.eval()
from builtins import eval as e; e()
""")
    assert arch.check(
        tmp_path,
        dict(
            layers={"core": []},
            forbidden_calls={"core": ["datetime.datetime.now", "time.time", "eval"]},
        ),
    ) == sorted(
        f"src/shadow_stack/core.py:{i}: forbidden call core -> {target}"
        for target, lines in [
            ("datetime.datetime.now", [1, 2, 3, 4]),
            ("time.time", [9, 10, 17]),
            ("eval", [25, 26, 27]),
        ]
        for i in lines
    )


def test_star_and_builtins(tmp_path: Path) -> None:
    pkg = tmp_path / "src/shadow_stack"
    pkg.mkdir(parents=True)
    (pkg / "core.py").write_text("""from __future__ import annotations
import builtins; builtins.open
import builtins as b; b.open
from builtins import open as f
from builtins import *
from time import *
from asyncio import *
""")
    assert arch.check(
        tmp_path,
        dict(
            layers={"core": []},
            forbidden_calls={"core": ["time.time"]},
            forbidden_imports={"core": ["asyncio.subprocess"]},
            forbidden_loads={"core": ["open"]},
            allowed_external_imports={"core": ["builtins", "time"]},
        ),
    ) == [
        "src/shadow_stack/core.py:" + msg
        for msg in [
            "2: forbidden load core -> open",
            "3: forbidden load core -> open",
            "4: forbidden load core -> open",
            "5: forbidden load core -> *",
            "6: forbidden import core -> time.time",
            "7: forbidden import core -> asyncio.subprocess",
            "7: unapproved external import core -> asyncio",
        ]
    ]


def test_deleted_bindings_and_canonical_calls(tmp_path: Path) -> None:
    pkg = tmp_path / "src/shadow_stack"
    pkg.mkdir(parents=True)
    (pkg / "core.py").write_text("""open = lambda x: x; del open; open('x')
try: del eval
except NameError: pass
eval('1')
import builtins
builtins.eval('2')
""")
    assert arch.check(
        tmp_path,
        dict(
            layers={"core": []},
            forbidden_loads={"core": ["open"]},
            forbidden_calls={"core": ["builtins.eval"]},
        ),
    ) == [
        "src/shadow_stack/core.py:1: forbidden load core -> open",
        "src/shadow_stack/core.py:4: forbidden call core -> builtins.eval",
        "src/shadow_stack/core.py:6: forbidden call core -> builtins.eval",
    ]


@pytest.mark.parametrize("pattern", ["time", "[*time]", "{**time}"])
def test_pattern_bindings(tmp_path: Path, pattern: str) -> None:
    pkg = tmp_path / "src/shadow_stack"
    pkg.mkdir(parents=True)
    (pkg / "core.py").write_text(f"import time\nmatch x:\n    case {pattern}: time.time()\n")
    assert (
        arch.check(tmp_path, dict(layers={"core": []}, forbidden_calls={"core": ["time.time"]}))
        == []
    )
