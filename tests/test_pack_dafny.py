import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.packs import dafny


@pytest.mark.parametrize(
    "case", ["audit", "count", "unknown", "timeout", "drift", "pass", "garbage"]
)
def test_solver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str):
    p = tmp_path / "specs/a.dfy"
    p.parent.mkdir()
    p.write_text(
        "lemma L() { assume {:axiom} false; }" if case == "audit" else "lemma L() {} // method M()"
    )
    calls: list[list[str]] = []

    def fake(root: Path, c: dict[str, Any], cmd: list[str]) -> tuple[str, str]:
        calls.append(cmd)
        text = (Path(__file__).parent / "fixtures/dafny_pack/output.txt").read_text()
        if "verify" in cmd:
            log = Path(cmd[-2].split("=", 1)[1])
            log.write_text((Path(__file__).parent / "fixtures/dafny_pack/results.csv").read_text())
        if "audit" in cmd:
            text = (
                "warning: assumption"
                if case == "audit"
                else "Dafny auditor completed with 0 findings"
            )
        elif case == "timeout":
            return "timeout", ""
        elif case == "count":
            text = text.replace("1 verified", "0 verified")
        elif case in ("unknown", "garbage") or (case == "drift" and "/randomSeed:2" in cmd):
            text = case
        return "", text.strip()

    monkeypatch.setattr(dafny, "run", fake)
    c = dafny.defaults()
    c.update(run_static_precheck=False, stability_reruns=2)
    r = dafny.check(tmp_path, c)
    assert bool(r["findings"]) == (case != "pass")
    assert any("audit" in cmd for cmd in calls)
    assert ("stability-drift" in str(r)) == (case == "drift")


@pytest.mark.parametrize(
    "bad",
    [
        {"other": 1},
        {"resource_limit": True},
        {"resource_limit": 0},
        {"stability_reruns": -1},
        {"spec_globs": ["../x"]},
    ],
)
def test_config(tmp_path: Path, bad: dict[str, Any]):
    with pytest.raises(ValueError):
        dafny.parse(bad, tmp_path)


LIVE = bool(os.getenv("LIVE_PROOFS") and shutil.which("dafny"))


@pytest.mark.parametrize("case", ["include", "absolute", "cycle", "pure", "witness", "skipped"])
@pytest.mark.parametrize(
    "live", [False, pytest.param(True, marks=pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS"))]
)
def test_evidence(tmp_path: Path, case: str, live: bool, monkeypatch: pytest.MonkeyPatch):
    specs = tmp_path / "specs"
    specs.mkdir()
    source = "lemma L(x:int) ensures x + 1 > x {}"
    if case in {"include", "absolute", "cycle"}:
        cheat = specs / "cheat.dfy"
        cheat.write_text("lemma {:axiom} Cheat() ensures false")
        target = str(cheat) if case == "absolute" else "cheat.dfy"
        if case == "cycle":
            cheat.write_text('include "a.dfy"')
        source = f'include "{target}"\nlemma L() ensures false {{ Cheat(); }}'
    if case == "pure":
        source = "function F(): int { 1 } predicate P() { true }"
    if case in {"witness", "skipped"}:
        source = "type Pos = x:int | x > 0 witness 1\n" + source
    if case == "skipped":
        source = source.replace("lemma L", "lemma {:verify false} L")
    (specs / "a.dfy").write_text(source)
    if not live:

        def fake(root: Path, c: dict[str, Any], cmd: list[str]) -> tuple[str, str]:
            if "audit" in cmd:
                return "", "Dafny auditor completed with 0 findings"
            rows = (
                (Path(__file__).parent / "fixtures/dafny_pack/witness.csv").read_text().splitlines()
            )
            if case == "pure":
                rows = rows[:1]
            if case == "skipped":
                rows.pop(1)
            Path(cmd[-2].split("=", 1)[1]).write_text("\n".join(rows))
            return "", f"Dafny program verifier finished with {len(rows) - 1} verified, 0 errors"

        monkeypatch.setattr(dafny, "run", fake)
    r = dafny.check(tmp_path, dafny.defaults())
    assert bool(r["findings"]) == (case not in {"pure", "witness"}), r


def test_unmatched(tmp_path: Path):
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a.dfy").write_text(
        'include "../bad.dfy"\nlemma L() ensures false { Cheat(); }'
    )
    (tmp_path / "bad.dfy").write_text("lemma {:axiom} Cheat() ensures false")
    assert "unmatched include" in str(dafny.check(tmp_path, dafny.defaults()))


@pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS")
@pytest.mark.parametrize(
    "source,issue",
    [
        ("method M() ensures false { expect false; }", "expect"),
        ("class C { constructor() ensures false { expect false; } }", "expect"),
        ("function F(): int { 1 } by method { expect false; return 1; }", "expect"),
        (
            'method M(expected:int) ensures expected == expected { print "expect"; } // expect false;',
            "",
        ),
        ("greatest lemma GL(x:int) ensures x == x {}", ""),
        (
            "module M1 { function F(): int { 1 } by method { return 1; } } trait T { method F() ensures false }",
            "count-mismatch",
        ),
        ("module M1 { function F(): int { 1 } by method { return 1; } }", ""),
    ],
)
def test_scoped(tmp_path: Path, source: str, issue: str):
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a.dfy").write_text(source)
    root = tmp_path / "alias"
    root.symlink_to(tmp_path, target_is_directory=True)
    result = dafny.check(tmp_path, dafny.defaults())
    assert issue in str(result["findings"]) if issue else not result["findings"], result
    if "expected" in source:
        assert not dafny.check(root, dafny.defaults())["findings"]


@pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS")
@pytest.mark.parametrize(
    "source",
    [
        "module A.B { lemma L(x: int) ensures x == x {} }",
        "lemma {:trigger {1}} L(x: int) ensures x == x {}",
        "newtype Small = x: int | x in {1, 2} witness 1 { lemma L() ensures (this as int) > 0 {} }",
        "newtype Small = x: int | x in {var y := 1; y, 2} witness 1 { lemma L() ensures (this as int) > 0 {} }",
        "newtype Small = x: int | var y := 1; x in {y, 2} witness 1 { lemma L() ensures (this as int) > 0 {} }",
        "newtype Small = x: int | x in {1, 2} witness 1 { twostate lemma L() ensures (this as int) > 0 {} }",
        "newtype Small = x: int | x in {1, 2} witness 1 { @IsolateAssertions lemma L() ensures (this as int) > 0 {} }",
        "type Empty = x: int | false witness *\nconst {:extern} c: Empty\nlemma L() ensures false { var x := c; }",
    ],
)
def test_round4(tmp_path: Path, source: str):
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a.dfy").write_text(source)
    c = dafny.defaults()
    if "extern" in source:
        c["run_static_precheck"] = False
    result = dafny.check(tmp_path, c)
    if "extern" in source:
        assert all(x in str(result["findings"]) for x in ("extern", "witness")), result
    else:
        assert not result["findings"], result
