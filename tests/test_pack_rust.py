import json
import shutil
import subprocess
from pathlib import Path

import pytest

from shadow_stack.config import ConfigError
from shadow_stack.packs import rust
from shadow_stack.replay import _verdict  # pyright: ignore[reportPrivateUsage]

F = Path(__file__).parent / "fixtures/rust_pack"
T = F.parents[2] / "templates/rust-itf-adapter"


def test_outputs():
    for tool in ("test", "clippy", "verus", "kani", "dst"):
        text = (F / ("dst.json" if tool == "dst" else tool + ".txt")).read_text()
        assert rust.validate(tool, text) > 0
        with pytest.raises(ValueError):
            rust.validate(tool, text, 1)
        for bad in {
            "test": [
                text.splitlines()[0],
                text.replace("0 failed", "1 failed"),
                text + "test result: bad",
            ],
            "clippy": ["warning: suspicious"],
            "verus": [
                text.replace("2 verified", "0 verified"),
                text.replace("0 errors", "1 errors"),
            ],
            "kani": [
                "0 harnesses",
                text.replace("SUCCESSFUL", "FAILED", 1),
                text.replace("2 total", "3 total"),
            ],
            "dst": [
                text.replace("42", "NaN"),
                text.replace("PASS", "FAIL"),
                text.replace(":2", ":0"),
                text.replace("42", "0"),
            ],
        }[tool] + [""]:
            with pytest.raises(ValueError):
                rust.validate(tool, bad)


@pytest.mark.parametrize(
    "code",
    [
        "assume(false)",
        "admit ()",
        "#[verifier::external_body]",
        "#[ verifier \n :: external ]",
        "kani :: assume ((false))",
        "#[kani::unwind(0)]",
    ],
)
def test_scan(code: str):
    tool = "kani" if "kani" in code else "verus"
    with pytest.raises(ValueError):
        rust.scan(tool, code)
    rust.scan(tool, f'/* /* nested */ {code} */ "{code}" r##"{code}"## // admit()')


def test_matrix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    cfg = rust.parse({"features": ["fast,io"], "no_default_features": True}, tmp_path)
    with pytest.raises(ValueError):
        rust.check(tmp_path, cfg, "test", "logs")
    (tmp_path / "Cargo.toml").touch()
    logs = tmp_path / "logs"
    logs.mkdir()
    for i in range(3):
        with pytest.raises(OSError):
            rust.check(tmp_path, cfg, "test", "logs")
        shutil.copy(F / "test.txt", logs / f"test-{i}.txt")
    assert rust.check(tmp_path, cfg, "test", "logs") == [2, 2, 2]
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path.parent / "shared"))
    with pytest.raises(ValueError):
        rust.check(tmp_path, cfg, "test", "logs")
    for raw in (
        {"timeout": float("nan")},
        {"timeout": 0},
        {"args": ["--cheat"]},
        {"features": ["--foo"]},
        {"entry": "../x.rs"},
    ):
        with pytest.raises(ConfigError):
            rust.parse(raw, tmp_path)


def test_template():
    for f in ("Cargo.toml", "README.md", "src/lib.rs", "src/main.rs"):
        assert (T / f).is_file()
    for key in ("ss_verdict", "phase", "mutant", "trace", "step", "timed_out", "killed_by"):
        assert key in (T / "src/main.rs").read_text()


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
def test_empty_home_rust_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    home = tmp_path / "empty"
    tmp_path = tmp_path / "repo"
    tmp_path.mkdir()
    home.mkdir()
    (home / ".rustup").mkdir()
    (home / ".cargo").mkdir()
    (home / ".cargo/config.toml").write_text("invalid")
    monkeypatch.setenv("RUSTC", "missing")
    monkeypatch.setenv("HOME", str(home))
    for key in ("CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("RUSTC_WRAPPER", "must-not-be-inherited")
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname="probe"\nversion="0.1.0"\nedition="2021"\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/lib.rs").write_text("#[test] fn probe() { assert_eq!(1+1, 2); }")
    assert rust.check(tmp_path, rust.Policy(), "test") == [1]


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
def test_adapter(tmp_path: Path):
    """Registry proc macros and build scripts must survive both live gates."""
    shutil.copytree(T, tmp_path, dirs_exist_ok=True)
    shutil.copy(T.parents[1] / "specs/traces/step_cache.itf.json", tmp_path / "real.json")
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests/trace.rs").write_text(
        '#[test] fn real(){rust_itf_adapter::Trace::load(&std::fs::read("real.json").unwrap()).unwrap();}'
    )
    env = rust.tool_env(tmp_path / "target/adapter-home")
    p = subprocess.run(
        ["cargo", "test", "--offline"], env=env, cwd=tmp_path, capture_output=True, text=True
    )
    if p.returncode and "offline" in p.stderr:
        pytest.skip("uncached dependencies")
    p.check_returncode()
    assert rust.check(tmp_path, rust.Policy(), "test") == [2]
    assert rust.check(tmp_path, rust.Policy(), "clippy") == [1]
    (tmp_path / "t").write_text(
        '{"vars":["count"],"params":[],"loop":0,"#meta":{},"states":[{"count":1}]}'
    )

    for name, rc in [("baseline", 0), ("increment", 1), ("bad", 127)]:
        p = subprocess.run(
            ["cargo", "run", "--offline", "--quiet", "--", "t"],
            env=dict(env, REPLAY_MUTANT=name),
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        assert p.returncode == rc
        assert _verdict(p.stdout, name, tmp_path, "t")["phase"] == (
            "setup" if rc == 127 else "verdict"
        )

    (tmp_path / "t").write_text('{"states":[{"count":9223372036854775807}]}')
    killed = subprocess.run(
        [str(tmp_path / "target/debug/rust-itf-adapter"), "t"],
        cwd=tmp_path,
        env=dict(env, REPLAY_MUTANT="increment"),
        capture_output=True,
        text=True,
    )
    assert killed.returncode == 1 and json.loads(killed.stdout)["killed_by"] == "CountMatches"
    for raw in [
        '{"states":[{"count":{"#bigint":"1","extra":2}}]}',
        '{"states":[{"count":1,"count":999}]}',
        '{"states":[{"count":{"#bigint":"1","#bigint":"999"}}]}',
        '{"states":[{"count":1}],"extra":0}',
        None,
    ]:
        if raw:
            (tmp_path / "t").write_text(raw)
        result = subprocess.run(
            [str(tmp_path / "target/debug/rust-itf-adapter"), "t" if raw else "\udcff"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 127 and json.loads(result.stdout)["phase"] == "setup"


def test_incomplete_evidence():
    kani = (F / "kani.txt").read_text()
    receipt = (F / "dst.json").read_text()
    assert rust.validate("dst", receipt + receipt.replace("42", "43")) == 2
    for tool, text in [
        ("kani", kani.replace("SUCCESSFUL", "UNDETERMINED", 1)),
        ("kani", kani.replace("Checking harness b...", "")),
        ("dst", receipt.replace("42", "1e999")),
        ("dst", receipt + "{"),
        ("dst", receipt * 2),
        ("dst", "[]"),
        ("dst", receipt.replace('"seed"', '"failed_invariants":["balance"],"seed"')),
        ("test", "running 1 test\nrunning 1 test\n" + (F / "test.txt").read_text().splitlines()[1]),
        ("clippy", "warning: unused\nFinished dev profile"),
    ]:
        with pytest.raises(ValueError):
            rust.validate(tool, text)


def test_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    root = tmp_path / "repo"
    root.mkdir()
    external = tmp_path / "Cargo.toml"
    external.touch()
    manifest = root / "Cargo.toml"
    manifest.symlink_to(external)
    with pytest.raises(ValueError):
        rust.check(root, rust.Policy(), "test", "logs")
    manifest.unlink()
    manifest.touch()
    (root / "target").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        rust.check(root, rust.Policy(), "test", "logs")


@pytest.mark.parametrize(
    "tool,patterns",
    [
        (
            "verus",
            [
                "#[verifier(external)]",
                "external_fn_specification",
                "external_trait_specification",
                "external_type_specification",
                "assume_specification[x]",
                "assume_termination",
                "exec_allows_no_decreases_clause",
                "assume::<>(false)",
                "admit::<>()",
                "use vstd::prelude::assume as ok; ok(false)",
                "let g = assume;",
            ],
        ),
        (
            "kani",
            [
                "use kani::assume; assume(false)",
                "use kani as k; k::assume(false)",
                "kani::assume(1 == 2)",
                "kani::assume(!true)",
                "kani::assume({false})",
                "kani::assume(false && true)",
                "kani::assume::<>(false)",
                "#[kani::stub(a,b)]",
                "#[kani::stub_verified(a,b)]",
                "#[kani::should_panic]",
            ],
        ),
    ],
)
def test_constructs(tool: str, patterns: list[str]):
    for code in [*patterns, '#[path="outside"]', 'include!("x")', 'include_str!("x")']:
        with pytest.raises(ValueError):
            rust.scan(tool, code)


def test_bounds():
    for bound in ["0x0", "0_u32", "0b0", "0o0", "0_0", "{ 0 }", "1 - 1"]:
        with pytest.raises(ValueError):
            rust.scan("kani", f"#[kani::unwind({bound})]")
    rust.scan("kani", "#[kani::unwind(0x10_u32)] fn proof(){ kani::assume(x > 0); }")


def test_bad_evidence():
    for path in F.glob("kani-*.txt"):
        with pytest.raises(ValueError):
            rust.validate("kani", path.read_text())
    for line in ["0 of 3 failed (3 unreachable)", "0 of 1 cover properties satisfied", "FAILURE"]:
        with pytest.raises(ValueError):
            rust.validate("kani", line + "\n" + (F / "kani.txt").read_text())
    text = (F / "test.txt").read_text()
    for bad in [
        text.replace("0 filtered", "1 filtered"),
        text.replace("running 2", "running 5"),
        text.split("\n", 1)[1],
        text + "running 2 tests\n",
    ]:
        with pytest.raises(ValueError):
            rust.validate("test", bad)


@pytest.mark.parametrize("folder", ["target", ".git", ".venv"])
def test_nested(tmp_path: Path, folder: str, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    (tmp_path / "Cargo.toml").touch()
    src = tmp_path / "src" / folder
    src.mkdir(parents=True)
    (src.parent / "lib.rs").write_text("mod target;")
    for tool, code in [("kani", "kani::assume(false)"), ("verus", "admit()")]:
        (src / "mod.rs").write_text(code)
        with pytest.raises(ValueError, match="forbidden"):
            rust.check(tmp_path, rust.Policy(), tool, "logs")
    (tmp_path / "target").symlink_to("target")
    with pytest.raises(ValueError):
        rust.local(tmp_path, "target")
    rust.parse({}, Path("."))


@pytest.fixture
def crate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname="probe"\nversion="0.1.0"\nedition="2021"\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/lib.rs").write_text("#[test] fn good() {}")
    return tmp_path


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
@pytest.mark.parametrize(
    "case",
    [
        "harness",
        "exit",
        "ignored",
        "disabled",
        "member",
        "lint",
        "runner",
        "flags",
        "wrapper",
        "toolchain",
        "hidden",
        "kani",
    ],
)
def test_gate_rejects(crate: Path, case: str):
    manifest = crate / "Cargo.toml"
    src = crate / "src/lib.rs"
    tools = ["test"]
    summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    if case == "harness":
        manifest.write_text(
            manifest.read_text() + '[[test]]\nname="fake"\npath="fake.rs"\nharness=false\n'
        )
        (crate / "fake.rs").write_text('fn main(){println!("running 2 tests\\n' + summary + '");}')
    elif case == "exit":
        src.write_text(
            '#[test] fn a(){use std::io::Write; writeln!(std::io::stdout(),"\\n'
            + summary
            + '").unwrap(); std::process::exit(0)} #[test] fn z(){panic!()}'
        )
    elif case == "ignored":
        src.write_text(src.read_text() + " #[test] #[ignore] fn bad(){panic!()}")
    elif case == "disabled":
        manifest.write_text(manifest.read_text() + "[lib]\ntest=false\n")
        (crate / "tests").mkdir()
        (crate / "tests/good.rs").write_text(src.read_text())
    elif case == "member":
        manifest.write_text(manifest.read_text() + '[workspace]\nmembers=["other"]\n')
        (crate / "other/src").mkdir(parents=True)
        (crate / "other/Cargo.toml").write_text(
            '[package]\nname="other"\nversion="0.1.0"\nedition="2021"'
        )
        (crate / "other/src/lib.rs").write_text("#[test] fn bad(){let unused=2; panic!()}")
        tools.append("clippy")
    elif case == "lint":
        tools = ["clippy"]
        src.write_text(
            "#![allow(forbidden_lint_groups)]\n#![allow(dead_code, unused_variables, clippy::all)]\nfn unused(){let x=1;}"
        )
    elif case == "toolchain":
        (crate / "rust-toolchain.toml").write_text('[toolchain]\nchannel="stable"')
    elif case == "hidden":
        (crate / "target").mkdir()
        src.rename(crate / "target/hidden.rs")
        manifest.write_text(manifest.read_text() + '[lib]\npath="target/hidden.rs"')
    elif case == "kani":
        manifest.write_text(
            manifest.read_text() + "[package.metadata.kani.flags]\ndefault-unwind=0"
        )
        tools = ["kani"]
        shutil.copy(F / "kani.txt", crate / "kani-0.txt")
    else:
        (crate / ".cargo").mkdir()
        (crate / ".cargo/config.toml").write_text(
            {
                "runner": "[target.'cfg(all())']\nrunner='env'",
                "flags": '[build]\nrustflags=["--cap-lints=allow"]',
                "wrapper": '[build]\nrustc-wrapper="env"',
            }[case]
        )
    for tool in tools:
        with pytest.raises(ValueError):
            rust.check(crate, rust.Policy(), tool, "." if tool == "kani" else None)


@pytest.mark.parametrize(
    "line",
    [
        "(1 undetermined)",
        "0 of 0 failed",
        "verification failed",
        "0 of 0 cover property satisfied",
        "0 of 0 cover properties satisfied",
        "error: bad",
    ],
)
def test_negative_diagnostics(line: str):
    tool = "verus" if line.startswith("error") else "kani"
    with pytest.raises(ValueError):
        rust.validate(tool, line + "\n" + (F / f"{tool}.txt").read_text())


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
def test_live_inventory(crate: Path):
    (crate / "src/lib.rs").write_text(
        "/// ```\n/// assert_eq!(2, 2);\n/// ```\npub fn documented(){} #[test] fn good(){}"
    )
    (crate / "tests").mkdir()
    dst = crate / "tests/dst.rs"
    dst.write_text(
        '#[test] fn good(){let receipt=r#"'
        + (F / "dst.json").read_text().strip()
        + '"#;println!("SS_DST {receipt}");}'
    )
    assert rust.check(crate, rust.Policy(), "test") == [3]
    assert rust.check(crate, rust.Policy(), "dst") == [1]
    assert rust.check(crate, rust.Policy(), "clippy") == [1]
    dst.write_text("#[test] fn exit(){std::process::exit(0)}")
    with pytest.raises(ValueError):
        rust.check(crate, rust.Policy(), "dst")


def test_binary(crate: Path):
    (crate / "src/lib.rs").unlink()
    (crate / "src/main.rs").write_text("fn main() {}")
    assert rust.check(crate, rust.Policy(), "clippy") == [1]
    (crate / "tests").mkdir()
    (crate / "tests/main.rs").write_text("#[test] fn good() {}")
    assert rust.check(crate, rust.Policy(), "test") == [1]


def test_suffixes(crate: Path):
    (crate / "src/lib.rs").write_text("""/// ```no_run
/// panic!();
/// ```
/// ```compile_fail
/// missing();
/// ```
pub fn docs() {}
#[test] #[should_panic] fn sp(){panic!()}""")
    assert rust.check(crate, rust.Policy(), "test") == [3]


@pytest.mark.parametrize(
    "attr",
    [
        "allow(warnings)",
        "allow(clippy::all)",
        "allow(forbidden_lint_groups)",
        "allow(clippy::all, warnings)",
        "cfg_attr(clippy, allow(clippy::all))",
        "expect(unused)",
        "cfg_attr(clippy, expect(dead_code))",
    ],
)
def test_inner(crate: Path, attr: str):
    (crate / "src/lib.rs").write_text(f"#![{attr}]\n")
    with pytest.raises(ValueError, match="suppression"):
        rust.check(crate, rust.Policy(), "clippy")


@pytest.mark.parametrize(
    "extra",
    [
        '[lints.rust]\nwarnings="allow"\nunused="allow"',
        '[lints.clippy]\nall={level="allow"}',
        '[workspace.lints.rust]\nunused="allow"\n[lints]\nworkspace=true',
        "[lib]\ndoctest=false",
        "[lib]\ntest=false",
        '[[bin]]\nname="probe"\ntest=false',
        '[[test]]\nname="extra"\ntest=false',
        '[[bin]]\nname="probe"\nrequired-features=["never"]',
        '[[test]]\nname="extra"\nrequired-features=["extra"]',
        '[dependencies]\nh={path="target/hidden_dep"}',
        '[dependencies]\nh={path="../outside_dep"}',
    ],
)
def test_manifest_policy(crate: Path, extra: str):
    m = crate / "Cargo.toml"
    m.write_text(m.read_text() + extra)
    with pytest.raises(ValueError, match=r"suppression|disabled Cargo|dependency"):
        rust.check(crate, rust.Policy(), "clippy" if "lints" in extra else "test")


def test_parent_flags(crate: Path):
    root = crate / "nested"
    root.mkdir()
    for name in ("src", "Cargo.toml"):
        (crate / name).rename(root / name)
    (crate / ".cargo").mkdir()
    (crate / ".cargo/config.toml").write_text(
        '[build]\nrustflags=["--cap-lints=allow"]\nrustc-wrapper="missing-wrapper"\nrustc-workspace-wrapper="missing-wrapper"'
    )
    assert rust.check(root, rust.Policy(), "clippy") == [1]
    (root / "src/lib.rs").write_text("fn unused(){}")
    with pytest.raises(ValueError):
        rust.check(root, rust.Policy(), "clippy")


@pytest.mark.parametrize(
    "tool,target", [("test", "src/lib.rs"), ("test", "tests/dst.rs"), ("dst", "tests/dst.rs")]
)
def test_isolated(crate: Path, tool: str, target: str):
    (crate / "tests").mkdir()
    (crate / target).write_text(
        r'''#[test] fn a(){use std::io::Write;
    writeln!(std::io::stdout(),"ok\ntest z ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\nSS_DST {}",r#"'''
        + (F / "dst.json").read_text().strip()
        + r""""#).unwrap();std::process::exit(0)}
    #[test] fn z(){panic!()}"""
    )
    with pytest.raises(ValueError, match="exit 101"):
        rust.check(crate, rust.Policy(), tool)


@pytest.mark.parametrize("table", ["package", "project"])
@pytest.mark.parametrize("flag", ["autotests", "autobins", "autolib"])
def test_disabled_discovery(crate: Path, table: str, flag: str):
    manifest = crate / "Cargo.toml"
    manifest.write_text(manifest.read_text().replace("[package]", f"[{table}]") + f"{flag}=false")
    with pytest.raises(ValueError, match="disabled Cargo tests"):
        rust.check(crate, rust.Policy(), "test")


_BAD = "pub fn bad() { let x = 1; if x == x {} }"
_HIDDEN = "mod hidden { fn unused() {} " + _BAD + " }"


@pytest.mark.parametrize(
    "source",
    [
        "#[allow(warnings)] fn unused() {}",
        "# [ allow (warnings) ] fn unused() {}",
        "#[allow(clippy::all)] " + _BAD,
        "#[allow(warnings, clippy::all)] " + _HIDDEN,
        "#[cfg_attr(all(), allow(warnings, clippy::all))] " + _HIDDEN,
        "#[expect(clippy::eq_op)] " + _BAD,
        "#[derive(Copy)] struct CopyType; #[automatically_derived] "
        "impl Clone for CopyType { fn clone(&self) -> Self { CopyType } }",
        '#[clippy::msrv = "1.31"] pub mod m { '
        "pub fn in_range(x: i32) -> bool { x >= 0 && x <= 10 } }",
        '#[cfg_attr(all(), clippy::msrv = "1.31")] pub mod m {}',
        "#[cfg(not(clippy))] pub mod real;",
        "#[cfg(clippy)] pub mod fake {}",
        "#[cfg_attr(clippy, cfg(any()))] " + _BAD,
    ],
)
def test_outer_suppression(crate: Path, source: str):
    (crate / "src/lib.rs").write_text(source)
    with pytest.raises(ValueError, match="lint suppression"):
        rust.check(crate, rust.Policy(), "clippy")


@pytest.mark.parametrize(
    "source",
    [
        '#[path = "../target/evil.rs"] mod evil;',
        '#[path = "inner.txt"] mod inner;',
        '#[cfg_attr(all(), path = "../target/evil.rs")] mod evil;',
        'use core::include as inc; inc!("../target/evil.rs");',
        'use core::include_str as s; pub const S: &str = s!("inner.txt");',
        'use core::include_bytes as b; pub const B: &[u8] = b!("inner.txt");',
        'macro_rules! m { ($i:path) => { $i!("inner.txt"); }; } m!(core::include);',
        'macro_rules! m { ($i:ident) => { $i!("inner.txt"); }; } m!(include);',
        "macro_rules! m { ($k:ident, $p:expr) => { #[$k = $p] pub mod evil; }; } "
        'm!(path, "../target/evil.rs");',
        "macro_rules! m { ($a:ident) => { #[$a(warnings, clippy::all)] fn f() {} }; } m!(allow);",
        "macro_rules! n { ($a:meta) => { #[$a] fn unused() {} }; } n!(allow(warnings));",
        "macro_rules! m { ($($t:tt)*) => { #[cfg_attr(all(), $($t)*)] fn f() {} }; } "
        "m!(allow(warnings));",
        "macro_rules! m { ($a:meta) => { mod inner { #![$a] fn f() {} } }; } m!(allow(warnings));",
        'macro_rules! m { ($b:tt) => { #$b pub mod evil; }; } m!([path = "../target/evil.rs"]);',
        "macro_rules! m { ($b:tt) => { #$b pub fn bad() { let x = 1; } }; } "
        "m!([allow(warnings, clippy::all)]);",
        "macro_rules! m { ($b:tt) => { pub mod inner { #!$b fn unused() {} } }; } "
        "m!([allow(warnings, clippy::all)]);",
        "macro_rules! m { ($h:tt, $b:tt) => { $h $b fn unused() {} }; } "
        "m!(#, [allow(warnings, clippy::all)]);",
        "macro_rules! m { ($h:tt, $a:ident) => { $h [$a(warnings)] fn unused() {} }; } m!(#, allow);",
        "macro_rules! m { ($h:tt) => { $h [allow(warnings)] fn unused() {} }; } m!(#);",
        "macro_rules! m { ($h:tt) => { mod x { $h ! [allow(warnings)] fn unused() {} } }; } m!(#);",
        'macro_rules! m { ($h:tt) => { $h [path = "../target/evil.rs"] mod inner; }; } m!(#);',
        'include!("../target/evil.rs");',
        'pub const TEXT: &str = include_str!("inner.txt");',
        'pub const DATA: &[u8] = include_bytes!("inner.txt");',
    ],
)
@pytest.mark.parametrize("tool", ["clippy", "verus", "kani"])
def test_unscanned_input(crate: Path, source: str, tool: str):
    (crate / "target").mkdir()
    for path in ("target/evil.rs", "src/inner.txt"):
        (crate / path).write_text("#[allow(warnings)] fn unused() {}")
    (crate / "src/lib.rs").write_text(source)
    with pytest.raises(ValueError, match="unscanned Rust input"):
        rust.check(crate, rust.Policy(), tool)


@pytest.mark.parametrize("name", ["clippy.toml", ".clippy.toml", "src/clippy.toml"])
def test_clippy_config(crate: Path, name: str):
    (crate / name).write_text('too-many-arguments-threshold = 100\nmsrv = "1.0.0"')
    with pytest.raises(ValueError, match="local Rust configuration"):
        rust.check(crate, rust.Policy(), "clippy")


@pytest.mark.parametrize("tool", ["clippy", "verus", "kani"])
def test_local_macros(crate: Path, tool: str):
    def reject(source: str):
        (crate / "src/lib.rs").write_text(source)
        with pytest.raises(ValueError, match="unscanned Rust input: macro_rules!"):
            rust.check(crate, rust.Policy(), tool)

    for attr in (
        "allow(warnings, clippy::all)",
        'clippy::msrv = "1.31"',
        "cfg(not(clippy))",
        'path = "evil.txt"',
        'path = "../target/evil.rs"',
    ):
        item = "mod evil;" if attr.startswith("path") else "fn unused() {}"
        for comment in ("/// hi", "//! hi", "/** hi */"):
            reject(
                "macro_rules! m { ($h:tt $($rest:tt)*) => { "
                f"$h [{attr}] {item} }}; }} m!({comment}\n);"
            )
        for bang in ("", "!"):
            reject(
                f"macro_rules! m {{ ($h:tt {bang}[x] $b:tt) => {{ $h $b {item} }}; }} "
                f"m!(#{bang}[x] [{attr}]);"
            )
    reject(
        "macro_rules! m { ($h:tt [x] $a:ident $p:literal) => { $h [$a = $p] mod evil; }; } "
        'm!(#[x] path "../target/evil.rs");'
    )
    reject("macro_rules! make { ($frag:ident) => { macro_rules! inner { () => {} } }; }")


@pytest.mark.parametrize("folder", ["vendor", "target"])
def test_git_dependency(crate: Path, folder: str):
    pm = crate / folder / "pm"
    (pm / "src").mkdir(parents=True)
    (pm / "src/lib.rs").touch()
    flag = 'crate-type=["proc-macro"]' if folder == "vendor" else "proc-macro=true"
    (pm / "Cargo.toml").write_text(f'[package]\nname="pm"\nversion="0.1.0"\n[lib]\n{flag}')
    manifest = crate / "Cargo.toml"
    manifest.write_text(manifest.read_text() + f'[dependencies]\npm={{git="{pm.as_uri()}"}}')
    for tool in ("clippy", "test", "verus", "kani"):
        with pytest.raises(ValueError, match="unscanned Cargo dependency: git"):
            rust.check(crate, rust.Policy(), tool)


@pytest.mark.parametrize(
    "extra",
    [
        '[lib]\ncrate-type=["proc-macro"]',
        '[lib]\ncrate_type=["proc-macro"]',
        '[dependencies]\npm={version="0.1.0", registry-index="file:///vendor/idx"}',
        '[workspace.dependencies]\npm={version="0.1.0", registry_index="file:///vendor/idx"}',
        '[dependencies]\npm={version="0.1.0", registry="x"}',
        '[patch."file:///vendor/idx"]\npm="0.1.0"',
        '[patch.my-reg]\npm="0.1.0"',
        '[patch.crates-io]\npm={version="0.1.0", registry="x"}',
        '[replace]\n"itoa:1.0.19"={path="../outside_pm"}',
        '[replace]\n"itoa:1.0.19"={git="https://example.invalid/pm"}',
    ],
)
def test_static_manifest_rejection(crate: Path, extra: str):
    manifest = crate / "Cargo.toml"
    manifest.write_text(manifest.read_text() + extra)
    for tool in ("clippy", "test", "verus", "kani"):
        error = "local proc-macro" if extra.startswith("[lib]") else "unscanned Cargo dependency"
        with pytest.raises(ValueError, match=error):
            rust.audit(crate, tool)
        with pytest.raises(ValueError, match=error):
            rust.check(crate, rust.Policy(), tool)


@pytest.mark.parametrize(
    "source", ["registry+file:///vendor/idx", "sparse+https://attacker.example/"]
)
def test_metadata_rejects_registry(crate: Path, monkeypatch: pytest.MonkeyPatch, source: str):
    info = json.dumps({"workspace_root": str(crate), "packages": [{"source": source}]})

    def invoke(*args: object):
        return info, ""

    monkeypatch.setattr(rust, "invoke", invoke)
    with pytest.raises(ValueError, match="unscanned Cargo source"):
        rust.metadata(crate, {}, 60, {crate / "Cargo.toml"})


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
def test_bounded_metadata(crate: Path, monkeypatch: pytest.MonkeyPatch):
    pm = crate / "pm"
    (pm / "src").mkdir(parents=True)
    (pm / "src/lib.rs").touch()
    nested = pm / "Cargo.toml"
    nested.write_text('[package]\nname="pm"\nversion="0.1.0"\n')
    manifest = crate / "Cargo.toml"
    manifest.write_text(manifest.read_text() + '[dependencies]\npm={path="pm"}\n')
    calls: list[list[str]] = []
    invoke = rust.invoke

    def record(cmd: list[str], root: Path, env: dict[str, str], timeout: float):
        calls.append(cmd)
        if "--no-deps" not in cmd:
            return "x" * 65537, ""
        return invoke(cmd, root, env, timeout)

    env = rust.tool_env(crate / "target/home")
    env["CARGO_NET_OFFLINE"] = "true"
    manifests = rust.audit(crate, "test")
    with monkeypatch.context() as patch:
        patch.setattr(rust, "invoke", record)
        assert rust.metadata(crate, env, 60, manifests)
    cmd = ["cargo", "metadata", "--no-deps", "--format-version", "1"]
    assert calls == [cmd, [*cmd, "--manifest-path", str(nested)]]
    (pm / "build.rs").write_text("fn main() {}")
    with pytest.raises(ValueError, match="custom-build"):
        rust.metadata(crate, env, 60, manifests)
    for tool in ("clippy", "test", "verus", "kani"):
        with pytest.raises(ValueError, match="custom-build"):
            rust.check(crate, rust.Policy(), tool)


@pytest.mark.parametrize("workspace", [True, False])
@pytest.mark.parametrize("key", ["proc-macro", "proc_macro"])
def test_local_proc_macro(crate: Path, workspace: bool, key: str):
    manifest = crate / "Cargo.toml"
    pm = crate / "pm"
    (pm / "src").mkdir(parents=True)
    (pm / "Cargo.toml").write_text(
        f'[package]\nname="pm"\nversion="0.1.0"\nedition="2021"\n[lib]\n{key}=true\n'
    )
    (pm / "src/lib.rs").write_text(
        "use proc_macro::TokenStream; #[proc_macro_attribute] "
        "pub fn clean(_: TokenStream, item: TokenStream) -> TokenStream { item }"
    )
    manifest.write_text(
        manifest.read_text()
        + '[dependencies]\npm={path="pm"}\n'
        + ('[workspace]\nmembers=["pm"]\n' if workspace else "")
    )
    (crate / "src/lib.rs").write_text("#[pm::clean] pub fn f() {}")
    for tool in ("test", "clippy", "verus", "kani"):
        with pytest.raises(ValueError, match="local proc-macro"):
            rust.check(crate, rust.Policy(), tool)
    if key == "proc-macro" and shutil.which("cargo"):
        with pytest.raises(ValueError, match="local proc-macro"):
            rust.metadata(
                crate, rust.tool_env(crate / "target/home"), 60, set(crate.rglob("Cargo.toml"))
            )


@pytest.mark.parametrize("build", ["", 'build="custom_build.rs"', "build=true"])
def test_local_build(crate: Path, build: str):
    manifest = crate / "Cargo.toml"
    manifest.write_text(manifest.read_text() + build)
    script = crate / ("custom_build.rs" if "custom" in build else "build.rs")
    script.write_text(
        'fn main() { if std::env::var_os("RUSTC_WORKSPACE_WRAPPER").is_some() {'
        'println!("cargo:rustc-cfg=is_clippy"); } }'
    )
    for tool in ("test", "clippy"):
        with pytest.raises(ValueError, match="local custom-build"):
            rust.check(crate, rust.Policy(), tool)
    if shutil.which("cargo"):
        with pytest.raises(ValueError, match="custom-build"):
            rust.metadata(crate, rust.tool_env(crate / "target/home"), 60, {manifest})
        manifest.write_text(manifest.read_text().removesuffix(build) + "build=false")
        assert rust.check(crate, rust.Policy(), "clippy") == [1]


@pytest.mark.parametrize("table", ["package", "project", "workspace.package"])
def test_clippy_msrv(crate: Path, table: str):
    manifest = crate / "Cargo.toml"
    text = manifest.read_text().replace('edition="2021"', 'edition="2018"')
    if table == "workspace.package":
        text += "[workspace.package]\n"
    else:
        text = text.replace("[package]", f"[{table}]")
    manifest.write_text(text + 'rust-version = "1.31"\n')
    with pytest.raises(ValueError, match="manifest rust-version"):
        rust.check(crate, rust.Policy(), "clippy")


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
def test_clippy_hash_literals(crate: Path):
    source = """#[deny(clippy::all)]
pub fn f() {
    let r#type = (r#"#"#, br#"#"#, cr#"#"#, '#', b'#');
    let _ = r#type;
    let mut values = vec![1];
    values.push(2);
    assert!(!values.is_empty());
    assert_eq!(format!("{values:?}"), "[1, 2]");
}"""
    for tool in ("clippy", "verus", "kani"):
        rust.scan(tool, "fn main() {}")
        rust.scan(tool, source)
    (crate / "src/lib.rs").write_text(source)
    assert rust.check(crate, rust.Policy(), "clippy") == [1]


@pytest.mark.skipif(not shutil.which("cargo"), reason="no cargo")
def test_clippy_path_assignments(crate: Path):
    (crate / "src/lib.rs").write_text(
        'pub fn f() -> usize { let path = "abc"; path.len() }\n'
        "pub fn g(mut path: u32) -> u32 { if path == 0 { path = 2; } path }\n"
        "pub struct S { path: u32 } pub fn h(s: &mut S) { s.path = 1; }"
    )
    assert rust.check(crate, rust.Policy(), "clippy") == [1]
