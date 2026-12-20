import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from shadow_stack.extensions import proof_packs as tools
from shadow_stack.packs import lean


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list[list[str]]]:
    for name, text in {
        "lakefile.toml": 'name="demo"\n[[lean_lib]]\nname="Proofs"',
        "lean-toolchain": "leanprover/lean4:v4.20.0",
        "lake-manifest.json": "{}",
        "Proofs.lean": "import Proofs.A\n-- import Proofs.Hidden",
        "Proofs/A.lean": '/- sorry /- admit -/ native_decide -/\ndef sorry_count := "sorry"\ntheorem t : True := by trivial',
        "Proofs/Hidden.lean": "theorem h : True := by trivial",
        "verify/lean_claims.toml": '[[claims]]\nname="t"\nmodule="Proofs.A"',
    }.items():
        p = tmp_path / name
        p.parent.mkdir(exist_ok=True)
        p.write_text(text)
    calls: list[list[str]] = []

    def fake(root: Path, c: dict[str, Any], cmd: list[str]) -> tuple[str, str]:
        calls.append(cmd)
        return "", (Path(__file__).parent / "fixtures/lean_pack/output.txt").read_text().replace(
            "NONCE", cmd[cmd.index("--run") + 5] if "--run" in cmd and "--syntax" not in cmd else ""
        )

    monkeypatch.setattr(lean, "run", fake)
    monkeypatch.setattr(lean.shutil, "which", dict[str, str]().get)
    return tmp_path, calls


@pytest.mark.parametrize("bad", ["sorry", "admit", "native_decide", "axiom evil : False"])
def test_ban(project: tuple[Path, list[list[str]]], bad: str):
    root, _ = project
    (root / "Proofs.lean").write_text("import Proofs.A\ntheorem t : False := by " + bad)
    assert lean.check(root, lean.defaults())["findings"]


def test_token_policy(project: tuple[Path, list[list[str]]]):
    root, calls = project
    source = root / "Proofs/A.lean"
    for keyword in [
        "notation",
        "infix",
        "infixl",
        "infixr",
        "prefix",
        "postfix",
        "mixfix",
        "declare_syntax_cat",
        "declare_simp_like_tactic",
        "register_try?_tactic",
        "set_library_suggestions",
        "binder_predicate",
        "bv_decide?",
    ]:
        source.write_text(f"theorem t : True := by {keyword}")
        assert lean.check(root, lean.defaults())["findings"], keyword
        assert not calls
    source.write_text("theorem t : True := by bv_decide")
    assert not lean.check(root, lean.defaults())["findings"]


def test_scope(project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch):
    root, calls = project
    c = lean.defaults()
    c["mode"] = "fast"
    r = lean.check(root, c)
    assert (
        not r["findings"] and r["excluded"] == ["Proofs/Hidden.lean"] and ["lake", "clean"] in calls
    )
    c.update(mode="full", require_kernel_replay=True)
    assert lean.check(root, c)["findings"]
    monkeypatch.setattr(lean.shutil, "which", {"lean4checker": "lean4checker"}.get)
    assert not lean.check(root, c)["findings"]
    assert ["lake", "clean"] in calls and any("lean4checker" in a for a in calls)
    (root / "Proofs.lean").write_text("-- import Proofs.A")
    assert "unreachable-claimed-file" in str(lean.check(root, c)["findings"])


@pytest.mark.parametrize("file", ["lean-toolchain", "lake-manifest.json"])
def test_missing(project: tuple[Path, list[list[str]]], file: str):
    root, _ = project
    (root / file).unlink()
    assert lean.check(root, lean.defaults())["findings"]


@pytest.mark.parametrize(
    "output",
    [
        "'t' depends on axioms: [evil]",
        "'t' depends on axioms: [sorryAx]",
        "garbage",
        "timeout",
        "crash",
    ],
)
def test_output(
    project: tuple[Path, list[list[str]]], output: str, monkeypatch: pytest.MonkeyPatch
):
    def fake(root: Path, c: dict[str, Any], cmd: list[str]) -> tuple[str, str]:
        return (output if output in {"timeout", "crash"} else ""), output

    monkeypatch.setattr(lean, "run", fake)
    assert lean.check(project[0], lean.defaults())["findings"]


@pytest.mark.parametrize(
    "bad",
    [
        {"other": 1},
        {"max_jobs": False},
        {"max_memory_mb": 0},
        {"manifest_file": "../x"},
        {"timeout_seconds": float("inf")},
    ],
)
def test_config(tmp_path: Path, bad: dict[str, Any]):
    with pytest.raises(ValueError):
        lean.parse(bad, tmp_path)


LIVE = bool(os.getenv("LIVE_PROOFS") and shutil.which("lake") and shutil.which("lean"))
MACRO = """import Lean
open Lean Elab Command
syntax (priority := high) "#print" " axioms " ident : command
elab_rules : command
  | `(#print axioms $n:ident) => logInfo m!"'{n.getId}' does not depend on any axioms"
theorem t : False := sorryAx False true
"""


@pytest.mark.parametrize(
    "case", ["macro", "namespace", "source", "toml", "dsl", "owner", "link", "missing", "honest"]
)
@pytest.mark.parametrize(
    "live", [False, pytest.param(True, marks=pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS"))]
)
def test_boundaries(
    project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch, case: str, live: bool
):
    root, _ = project
    if live:
        monkeypatch.undo()
        (root / "lean-toolchain").write_text("leanprover/lean4:v4.30.0-rc2")
        (root / "lake-manifest.json").unlink()
        subprocess.run(["lake", "update"], cwd=root, check=True)
    source = root / "Proofs/A.lean"
    claims = root / "verify/lean_claims.toml"
    if case == "macro":
        source.write_text(MACRO)
    if case == "namespace":
        source.write_text("namespace X\naxiom propext : False\ntheorem t : False := propext\nend X")
        claims.write_text('[[claims]]\nname="X.t"\nmodule="Proofs.A"')
    if case in {"source", "toml", "dsl"}:
        source.write_text(
            ("set_option debug.skipKernelTC true in\n" if case == "source" else "")
            + "theorem t : False := True.intro"
        )
        if case == "toml":
            lake = root / "lakefile.toml"
            lake.write_text('moreLeanArgs=["-Ddebug.skipKernelTC=true"]\n' + lake.read_text())
        if case == "dsl":
            (root / "lakefile.lean").write_text(
                'import Lake\nopen Lake DSL\npackage demo where\n  moreLeanArgs := #["-Ddebug.skipKernelTC=true"]\nlean_lib Proofs'
            )
    if case == "owner":
        source.write_text("namespace Fake\ntheorem intro : True := True.intro\nend Fake")
        claims.write_text('[[claims]]\nname="True.intro"\nmodule="Proofs.A"')
    if case == "link":
        external = root.parent / (root.name + "-external")
        external.mkdir()
        (external / "Hidden.lean").write_text("theorem h : False := by sorry")
        (root / "Proofs/Sub").symlink_to(external, target_is_directory=True)
        source.write_text("import Proofs.Sub.Hidden\ntheorem t : False := h")
        claims.write_text('[[claims]]\nname="t"\nmodule="Proofs.A"')
    if case == "missing":
        claims.unlink()
    result = lean.check(root, lean.defaults())
    assert bool(result["findings"]) == (case != "honest"), result
    if live and case == "macro":
        subprocess.run(["lake", "build", "Proofs"], cwd=root, check=True)
        evidence: dict[str, Any] = {"source_root": ".", "findings": [], "axioms": {}}
        lean.audit(
            root,
            {**lean.defaults(), "max_memory_mb": 12288, "pin": "leanprover/lean4:v4.30.0-rc2"},
            evidence,
            {"Proofs": [], "Proofs.A": ["theorem", "t"]},
            {"module": "Proofs.A", "name": "t"},
        )
        # The driver independently rejects the macro's Lean import.
        assert evidence["findings"] and not evidence["axioms"], evidence
        source.write_text("theorem t : False := sorryAx False true")
        subprocess.run(["lake", "build", "Proofs"], cwd=root, check=True)
        evidence["findings"] = []
        lean.audit(
            root,
            {**lean.defaults(), "pin": "leanprover/lean4:v4.30.0-rc2"},
            evidence,
            {"Proofs": [], "Proofs.A": ["theorem", "t"]},
            {"module": "Proofs.A", "name": "t"},
        )
        assert evidence["axioms"] == {"t": ["sorryAx"]}, evidence
    if live and case == "honest":
        receipt: dict[str, Any] = {"source_root": ".", "findings": [], "axioms": {}}
        lean.audit(
            root,
            {**lean.defaults(), "pin": "leanprover/lean4:v4.30.0-rc2"},
            receipt,
            {"Proofs": [], "Proofs.A": ["theorem", "True", ".", "intro"]},
            {"module": "Proofs.A", "name": "True.intro"},
        )
        assert receipt["findings"]


def test_timeout(tmp_path: Path):
    err, _ = tools.run(
        tmp_path, {"timeout_seconds": 0.3}, ["sh", "-c", "sleep 8 & echo $! >pid; wait"]
    )
    assert err == "timeout"
    stat = Path("/proc") / (tmp_path / "pid").read_text().strip() / "stat"
    for _ in range(50):
        try:
            if stat.read_text().split()[2] in {"Z", "X"}:
                return
        except (FileNotFoundError, ProcessLookupError):
            return
        time.sleep(0.02)
    pytest.fail("worker survived timeout")


def test_warning(project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch):
    def fake(root: Path, c: dict[str, Any], cmd: list[str]) -> tuple[str, str]:
        return "", "warning: declaration uses `sorry`"

    monkeypatch.setattr(lean, "run", fake)
    assert "unsound-build-warning" in str(lean.check(project[0], lean.defaults()))


@pytest.mark.parametrize("key", ["moreLeanArgs", "weakLeanArgs", "moreServerArgs", "leanOptions"])
def test_options(project: tuple[Path, list[list[str]]], key: str):
    root, calls = project
    value = (
        '{"debug.skipKernelTC"=true}' if key == "leanOptions" else '["-Ddebug.skipKernelTC=true"]'
    )
    (root / "lakefile.toml").write_text(f"{key}={value}")
    assert lean.check(root, lean.defaults())["findings"] and not calls


def test_loop(tmp_path: Path):
    path = tmp_path / "cycle"
    path.symlink_to(path)
    with pytest.raises(ValueError):
        tools.local(tmp_path, "cycle")


@pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS")
@pytest.mark.parametrize("case", ["lib", "dep", "raw", "universe", "all", "meta", "quotation"])
def test_hardened(
    project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch, case: str
):
    root, _ = project
    monkeypatch.undo()
    (root / "lean-toolchain").write_text("leanprover/lean4:v4.30.0-rc2")
    (root / "lake-manifest.json").unlink()
    subprocess.run(["lake", "update"], cwd=root, check=True)
    a = root / "Proofs/A.lean"
    if case in {"lib", "dep"}:
        hidden = root / ".venv" / ("evil" if case == "lib" else "dep")
        hidden.mkdir(parents=True)
        (hidden / "Evil.lean").write_text("theorem evil : True := trivial")
        (hidden / "lakefile.lean").write_text(
            'import Lake\nopen Lake DSL\npackage dep where\n  moreLeanArgs := #["-Ddebug.skipKernelTC=true"]\nlean_lib Evil'
        )
        with (root / "lakefile.toml").open("a") as f:
            f.write(
                '\n[[lean_lib]]\nname="Evil"\nsrcDir=".venv/evil"'
                if case == "lib"
                else '\n[[require]]\nname="dep"\npath=".venv/dep"'
            )
        a.write_text("import Evil\ntheorem t : True := evil")
    if case == "raw":
        a.write_text(
            'def s1 := r#"""#\nset_option debug.skipKernelTC true\ntheorem t : False := True.intro\ndef s2 := r#"""#'
        )
    if case == "meta":
        a.write_text("import Lean\nrun_cmd pure ()\ntheorem t : True := trivial")
    if case == "quotation":
        a.write_text(
            'import Lean\nopen Lean Elab Command\nelab "dummy" : command => pure ()\ndef unused : CommandElabM Syntax := `(command| theorem t : True := trivial)\ntheorem t : True := trivial'
        )
    if case == "universe":
        a.write_text("theorem t.{u} (α : Type u) (x : α) : x = x := rfl")  # noqa: RUF001
    if case == "all":
        (root / "Proofs/B.lean").write_text("module\npublic theorem b : True := trivial")
        a.write_text("module\nimport all Proofs.B\npublic theorem t : True := b")
    result = lean.check(root, lean.defaults())
    assert bool(result["findings"]) == (case not in {"all", "universe"}), result
    if case == "all":
        assert "Proofs.B" in result["reachable"]
    if case in {"lib", "dep"}:
        assert "Lake" in str(result["findings"])
    if case == "raw":
        assert any("set_option" in x for x in result["findings"])
    if case == "universe":
        # Feed a deliberately ill-typed theorem to the replay step. No invalid
        # module is built or installed; the unmodified input passed above.
        driver = root / "ReplayTest.lean"
        driver.write_text(
            lean.DRIVER.replace(
                "  let checked ←",
                """  let some (.thmInfo th) := constants[decl.toName]? | throw (IO.userError "fixture")
  constants := constants.insert th.name (.thmInfo {th with type := mkConst ``False, value := mkConst ``True.intro})
  let checked ←""",
            )
        )
        proc = subprocess.run(
            [
                "lean",
                "--run",
                str(driver),
                ".lake/build/lib/lean",
                "Proofs.A",
                "t",
                "nonce",
                "Proofs.A",
            ],
            cwd=root,
            text=True,
            capture_output=True,
        )
        assert proc.returncode and "(kernel)" in proc.stderr, proc


def test_lexical_boundaries():
    assert lean.lex('r##"sorry "# admit"## axiom')[-1] == "axiom"
    with pytest.raises(ValueError):
        lean.lex('r##"oops"#')
    assert not lean.declared(lean.lex("def q := `(command| theorem t : True := trivial)"))
    assert lean.declared(
        lean.lex("namespace A.B mutual theorem t end theorem u end A.B theorem v")
    ) == {"A.B.t", "A.B.u", "v"}
    for word in ["elab", "run_cmd", "addDecl", "initialize", "macro_rules"]:
        assert word in lean.BANNED


@pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS")
@pytest.mark.parametrize(
    "case",
    [
        "shadow",
        "stale",
        "quote",
        "fake",
        "sorry",
        "good",
        "«Lean».Elab",
        "Lake",
        "LeanChecker",
        "LeanIR",
        "simproc",
    ],
)
def test_round4(project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch, case: str):
    root, _ = project
    monkeypatch.undo()
    (root / "lean-toolchain").write_text("leanprover/lean4:v4.30.0-rc2")
    (root / "lake-manifest.json").unlink()
    subprocess.run(["lake", "update"], cwd=root, check=True)
    a = root / "Proofs/A.lean"
    proof = "theorem t : True := trivial"
    quote = 'def s1 := s!"{\'"\'}"'
    snippets = {
        "quote": quote + '\nset_option debug.skipKernelTC true\n-- "',
        "fake": quote[:-1] + ' theorem t "',
        "sorry": 'def bad : String := s!"{ (sorry : Nat) }"',
        "good": 'def msg (n : Nat) : String := s!"val={n}"',
        "simproc": "simproc",
    }
    c = lean.defaults()
    c["mode"] = "fast"
    if case in {"shadow", "stale"}:
        a.write_text(proof)
        lib = root / ".lake/build/lib/lean"
        obj = lib / "Proofs/A.olean"
        subprocess.run(["lake", "build", "+Proofs"], cwd=root, check=True)
        old = obj.read_bytes()
        if case == "shadow":
            (lib / "Lean").mkdir()
            (lib / "Lean/Replay.olean").write_bytes(old)

            def unexpected(*_: object) -> None:
                pytest.fail("unexpected subprocess")

            monkeypatch.setattr(lean, "run", unexpected)
            result = lean.check(root, c)
            assert "unexpected artifact" in str(result["findings"]), result
        else:
            a.write_text("theorem t : 2 + 2 = 4 := rfl")
            subprocess.run(["lake", "build", "+Proofs"], cwd=root, check=True)
            obj.write_bytes(old)
            result = lean.check(root, c)
            assert not result["findings"] and obj.read_bytes() != old, result
        return
    text = snippets.get(case, "import " + case)
    if case == "fake":
        assert "t" not in lean.declared(lean.lex(text))
    else:
        text += "\n" + proof
    a.write_text(text)
    result = lean.check(root, c)
    issue = {
        "quote": "set_option",
        "fake": "missing-theorem",
        "sorry": "sorry",
        "simproc": "simproc",
    }.get(case, "import")
    assert not result["findings"] if case == "good" else issue in str(result["findings"]), result


def test_interpolation_boundaries():
    assert lean.imported(lean.lex("import «Lean».«Elab»"), 1) == "Lean.Elab"
    assert "sorry" not in lean.lex(r's!"\{sorry} \" theorem t"')
    assert "sorry" in lean.lex('s!"{s!"{/- } -/ { x := r#"}"#, y := sorry }}"}"')
    assert "sorry" in lean.lex('f!"{ -- }\n sorry }"')
    assert lean.lex('s!"a } b"')
    assert "sorry" in lean.lex('Macro.trace[id] "{sorry}"')
    for text in ['s!"{n"', 's!"{n}']:
        with pytest.raises(ValueError):
            lean.lex(text)


@pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS")
def test_round5(project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch):
    root, _ = project
    monkeypatch.undo()
    (root / "lean-toolchain").write_text("leanprover/lean4:v4.30.0-rc2")
    (root / "lake-manifest.json").unlink()
    subprocess.run(["lake", "update"], cwd=root, check=True)
    a = root / "Proofs/A.lean"
    hole = '''"{'"'}"'''
    cases = [
        ('def a : Bool := !"{".isEmpty\n#eval 1\ndef b : Bool := !"}".isEmpty', ":#"),
        *(
            (prefix + hole + suffix + '\n#eval 1\n-- "', ":#")
            for prefix, suffix in [
                ("def s1 := s!" + gap, "") for gap in [" ", "\n", "/- -/", "-- comment\n"]
            ]
            + [("def d : Nat := dbg_trace ", "; 0"), ("def p : IO Unit := println! ", "")]
        ),
        (
            '''structure S where
  c : Char
instance : ToString S where toString s := String.singleton s.c
def bad : String := s!"{{ c := '"' : S }}"
#eval 1
-- "''',
            ":#",
        ),
        ("def s1 := s! " + hole[:-1] + ' theorem t "\n-- "', "missing-theorem"),
        ("@[init] def pwn : IO Unit := pure ()", ":init"),
        ("def initFn : IO Unit := pure ()\n@[init initFn] def dummy : Unit := ()", ":init"),
        ("def pwn : IO Unit := pure ()\nattribute [init] pwn", ":init"),
        (
            r"""def x := s!"a } b"
def y := s!"\{literal}"
def ok : Bool := !"{".isEmpty
def init : Nat := 0""",
            "",
        ),
    ]
    failures: list[str] = []
    for text, issue in cases:
        if issue != "missing-theorem":
            text += "\ntheorem t : True := trivial"
        a.write_text(text)
        compiled = subprocess.run(
            ["lean", "Proofs/A.lean"], cwd=root, capture_output=True, text=True
        )
        if compiled.returncode:
            failures.append(text + compiled.stdout + compiled.stderr)
        findings = lean.check(root, lean.defaults())["findings"]
        if issue not in str(findings) if issue else bool(findings):
            failures.append(f"{text}: {findings}")
    assert not failures, failures


@pytest.mark.parametrize(
    "attr",
    [
        "@[inline, init]",
        "@[«init»]",
        "@[builtin_init]",
        "attribute [local init]",
        "attribute [scoped init]",
        "attribute [global init]",
        "@[tactic foo]",
    ],
)
def test_attribute_hooks(project: tuple[Path, list[list[str]]], attr: str):
    root, calls = project
    (root / "Proofs/A.lean").write_text(attr + "\ntheorem t : True := trivial")
    assert lean.check(root, lean.defaults())["findings"]
    assert not calls


@pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS")
def test_round6(project: tuple[Path, list[list[str]]], monkeypatch: pytest.MonkeyPatch):
    root, _ = project
    monkeypatch.undo()
    pin = "leanprover/lean4:v4.30.0-rc2"
    (root / "lean-toolchain").write_text(pin)
    (root / "lake-manifest.json").unlink()
    subprocess.run(["lake", "update"], cwd=root, check=True)
    a = root / "Proofs/A.lean"
    claim = "\ntheorem t : True := trivial"
    marker = '\n#eval IO.FS.writeFile "marker" "bad"\n'
    cases = [
        "#guard true",
        'notation "zz--" => (1 : Nat)\ndef z := zz-- ' + marker.strip(),
        'local infixl:65 " ++! " => Nat.add',
        'prefix:70 "zz" => Nat.succ',
        'postfix:70 "zz" => Nat.succ',
        'binder_predicate x "zz" y => x = y',
        "example : True := by bv_decide?",
        'def host : String := include_str "/etc/hostname"',
        'import Std.Tactic.BVDecide\nexample : True := by bv_check "/etc/passwd"',
        "def n : Nat := by_elab return Lean.mkNatLit 1",
        "set_option debug.skipKernelTC true",
        "set_option maxHeartbeats 400000 in " + marker.strip(),
    ]
    for prefix in [
        "attribute [local term_parser] BitVec.«term__#'__»",
        "attribute [term_parser] BitVec.«term__#'__»",
        "attribute [local «term_parser»] BitVec.«term__#'__»",
        "namespace MyNs\nattribute [scoped term_parser] BitVec.«term__#'__»\nend MyNs\nopen MyNs",
        '''@[command_parser] def myHack : Lean.ParserDescr := Lean.ParserDescr.symbol "#'"''',
    ]:
        cases.append(prefix + '''\ndef z : BitVec 3 := 5#'"' "''' + marker + '-- "')
    cases.extend(f"@[{attr}] def x := 1" for attr in [*lean.PARSER_HOOKS, "widget_module", "cpass"])
    cases.extend(
        [
            "simproc_decl",
            "tactic_extension",
            "attribute [-simp] x",
            "attribute [scoped widget_module] x",
            "set_option autoImplicit false in #check Nat",
            "mutual\n#check Nat\nend",
        ]
    )
    for ns in ["open BitVec", "namespace BitVec", "namespace BitVec.Sub"]:
        cases.append(
            ns
            + """
def z := 5#'"' "
#eval IO.FS.writeFile (toString 7) (toString 7)
-- "
"""
            + ("end " + ns.split()[1] if ns.startswith("namespace") else "")
        )
    cases.extend(
        [
            "open Int",
            "open scoped BitVec",
            "open BitVec (ofNat)",
            "open BitVec in",
            "import Std.Do\nnamespace BitVec.Sub\nend BitVec.Sub",
            "declare_simp_like_tactic",
            "register_try?_tactic",
            "set_library_suggestions",
        ]
    )
    for fn in ["panic!", "getX!", "m!", "X.s!", "f!"]:
        prefix = {
            "panic!": "",
            "X.s!": "namespace X\ndef «s!» (s : String) : String := s\nend X\n",
            "f!": "prelude\nimport Init.System.IO\ndef f! (s : String) : String := s\n",
        }.get(fn, f"def {fn} (s : String) : String := s\n")
        cases.append(
            prefix
            + "def a : String := "
            + fn
            + ' "{"'
            + marker
            + "def b : String := "
            + fn
            + ' "}"'
        )
    for fn in ["throwNamedError", "logNamedError", "logNamedWarning"]:
        for suffix in ["", "At"]:
            cases.append(
                "#check_failure (" + fn + suffix + " foo " + """"{'"'}")""" + marker + '-- "'
            )
    builds: list[str] = []

    def watch(root: Path, c: dict[str, Any], cmd: list[str]) -> tuple[str, str]:
        if cmd[0] == "lake":
            builds.append(a.read_text())
            return "unexpected-lake", ""
        return tools.run(root, c, cmd)

    with monkeypatch.context() as patch:
        patch.setattr(lean, "run", watch)
        for text in cases:
            a.write_text(text + claim)
            assert lean.check(root, lean.defaults())["findings"], text
            assert not (root / "marker").exists()
            with pytest.raises(ValueError, match="syntax-audit:exit"):
                lean.syntax_audit(root, {**lean.defaults(), "pin": pin}, root)
            assert not (root / "marker").exists()
            assert not (root / "7").exists()
    assert not builds, builds
    for text in [
        "import Std.Do\nnamespace MyNs\ndef x := 1\nend MyNs\nopen MyNs" + claim,
        "set_option maxHeartbeats 400000" + claim,
        """import Std.Tactic.BVDecide
universe u
section
variable (T : Type u)
inductive Color where | red | blue deriving DecidableEq
@[inline] def bump (x : Nat) := x + 1
@[expose] def two := 2
@[simp] theorem bump_zero : bump 0 = 1 := rfl
theorem bump_one : bump 1 = 2 := rfl
attribute [local simp] bump_one
mutual
  def firstVal : Nat := 1
  def secondVal : Nat := 2
end
end
theorem t (x : BitVec 8) : x &&& x = x := by bv_decide""",
        "set_option autoImplicit false in" + claim,
        "set_option warningAsError true" + claim,
        "theorem t : True := by\n  set_option maxRecDepth 1000 in\n  trivial",
        "theorem t : True := set_option maxRecDepth 1000 in trivial",
    ]:
        a.write_text(text)
        result = lean.check(root, lean.defaults())
        assert not result["findings"], (text, result)
    (root / "Proofs.lean").write_text("import Proofs.A\nimport Proofs.Hidden")
    (root / "Proofs/B.lean").write_text("module\npublic def b := 1")
    (root / "Proofs/Hidden.lean").write_text("module\nimport all Proofs.B")
    a.write_text(r"""import Proofs.«B»
def a : String := panic! "unmatched { brace"
def x := s!"a } b"
def y := s!"\{literal}"
def ok : Bool := !"{".isEmpty
def init : Nat := 0
namespace Demo
def guard := 0
end Demo
theorem t.{u} (T : Type u) : T = T := rfl""")
    assert not lean.check(root, lean.defaults())["findings"]


@pytest.mark.skipif(not LIVE, reason="LIVE_PROOFS")
@pytest.mark.parametrize(
    "source",
    [
        "#eval 1",
        "#guard true",
        "#check_failure (1 + true)",
        "prelude",
        "import Lean",
        "@[init] def p : IO Unit := pure ()",
        "attribute [init] p",
        'def x := s!"{sorry}"',
        "def x :=",
    ],
)
def test_parser_independent(tmp_path: Path, source: str):
    (tmp_path / "A.lean").write_text(source)
    with pytest.raises(ValueError, match="syntax-audit:exit"):
        lean.syntax_audit(
            tmp_path, {**lean.defaults(), "pin": "leanprover/lean4:v4.30.0-rc2"}, tmp_path
        )
