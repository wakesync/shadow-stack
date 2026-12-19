import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from shadow_stack import contract_lock, registry
from shadow_stack.cli import main
from shadow_stack.extensions.drift_contracts import register


def test_registration() -> None:
    with registry.isolated_registry():
        register()
        assert registry.get_hook("drift.remap")
        assert registry.get_hook("drift.pr_range")
        assert "contract" in registry.get_commands()
        assert "contracts" in registry.get_sections()


@pytest.mark.parametrize(
    "setting",
    [
        'languages=["unknown"]',
        "globs=[]",
        'lock_file="../outside"',
        'globs={lean=[""]}',
        'languages=["dafny"]\nglobs={quint=["specs/**/*.qnt"]}',
        'require_postcondition=["../bad"]',
        "unknown=true",
    ],
)
def test_invalid_config(tmp_path: Path, setting: str, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        "[contracts]\n" + setting + '\n[gates.a]\ncommands=[["true"]]'
    )
    assert main(["--root", str(tmp_path), "contract", "lock"]) == 1
    assert "config error:" in capsys.readouterr().err


def test_config_warnings_surfaced(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[unknown_table]\nx=1\n[contracts]\nlanguages=["dafny"]\n[gates.a]\ncommands=[["true"]]'
    )
    assert main(["--root", str(tmp_path), "contract", "lock"]) == 0
    assert "Warning: Unknown table [unknown_table]" in capsys.readouterr().err


def test_lock_integrity_and_crlf_and_policy_drift(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    cfg = root / "shadow-stack.toml"
    cfg.write_text('[contracts]\nglobs={quint=["custom/**/*.qnt"]}\n[gates.a]\ncommands=[["true"]]')
    (root / "custom").mkdir()
    source = root / "custom/test.qnt"
    source.write_text("module M { temporal ok = always(x) /* val invFake = false */ }")
    cmd = ["--root", str(root), "contract"]
    (root / "verify").symlink_to(tmp_path, target_is_directory=True)
    assert main([*cmd, "lock"]) == 1
    assert not (tmp_path / "contracts.lock").exists()
    (root / "verify").unlink()
    assert main([*cmd, "lock"]) == 0
    lock = root / "verify/contracts.lock"
    data = lock.read_bytes()
    assert b"always" in data and b"invFake" not in data and data.endswith(b"\n")
    assert main([*cmd, "lock"]) == 0 and data == lock.read_bytes()
    assert (os.stat(lock).st_mode & 0o777) == 0o644

    # CRLF checkout normalization must pass contract check.
    lock.write_bytes(data.replace(b"\n", b"\r\n"))
    assert main([*cmd, "check"]) == 0

    # Shrinking policy metadata (e.g. dropping dafny or require_postcondition) must fail check.
    cfg.write_text(
        '[contracts]\nlanguages=["quint"]\nglobs={quint=["custom/**/*.qnt"]}\n'
        '[gates.a]\ncommands=[["true"]]'
    )
    assert main([*cmd, "check"]) == 1

    lock.write_text("{")
    assert main([*cmd, "check"]) == 1


@pytest.mark.parametrize(
    ("suffix", "source", "old", "new"),
    [
        (
            "dfy",
            "method M(x:nat,y:nat) decreases x decreases y {}",
            "x decreases y",
            "y decreases x",
        ),
        (
            "lean",
            "theorem t (b : Bool) : match b with | true => True | false => True := by trivial",
            "false => True",
            "false => False",
        ),
        ("rs", "impl Foo<u8> { proof fn f() ensures true {} }", "u8", "u16"),
        (
            "rs",
            "impl<T> Trait<T> for Foo<T> where T: Copy { proof fn f() ensures true {} }",
            "Copy",
            "Clone",
        ),
        ("rs", "impl a::Foo { proof fn f() ensures true {} }", "a::", "b::"),
        ("rs", "proof fn f() -> Foo<{ 1 }> ensures true {}", "1", "2"),
        ("rs", "proof fn f() -> Foo<{ 1 }> ensures true {}", "true", "false"),
        ("dfy", "method M() ensures true { assert true; }", "ensures true", ""),
        ("qnt", "module A { val invSafe = x and y // val invFake = true\n}", " and y", ""),
        ("lean", "/- /- theorem fake -/ -/ theorem t : True := by trivial", "True", "False"),
        ("rs", "proof fn f() requires x > 1, ensures x > 0, { assert(true); }", "> 1", ">= 0"),
        ("rs", "spec fn f() ensures x > 0 { true }", "> 0", ">= 0"),
    ],
)
def test_lock(tmp_path: Path, suffix: str, source: str, old: str, new: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[contracts]\nlanguages=["dafny","lean","verus","quint"]\n[gates.a]\ncommands=[["true"]]'
    )
    folder = tmp_path / "specs"
    folder.mkdir()
    path = folder / f"a.{suffix}"
    path.write_text(source)
    cmd = ["--root", str(tmp_path), "contract"]
    assert main([*cmd, "check"]) == 1
    assert main([*cmd, "lock"]) == 0
    path.write_text(
        source.replace("trivial", "exact True.intro")
        .replace("assert true", "assert false")
        .replace("assert(true)", "assert(false)")
        .replace("{ true }", "{ false }")
    )
    assert main([*cmd, "check"]) == 0
    path.write_text(source.replace(old, new))
    assert main([*cmd, "check"]) == 1


def test_postcondition_and_attribute_bypass_and_qnt_isolation(tmp_path: Path) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[contracts]\nlanguages=["dafny","quint"]\n'
        'require_postcondition=["specs/**"]\n[gates.a]\ncommands=[["true"]]'
    )
    cmd = ["--root", str(tmp_path), "contract"]
    (tmp_path / "specs").mkdir()
    # A .qnt file matched by require_postcondition=["specs/**"] must NOT be parsed as Dafny.
    (tmp_path / "specs/model.qnt").write_text("module M { val safety = x >= 0 }")
    assert main([*cmd, "lock"]) == 0

    # {:ensures} attribute MUST NOT satisfy require_postcondition.
    dfy = tmp_path / "specs/a.dfy"
    dfy.write_text("method {:ensures} Fake() { }")
    assert main([*cmd, "check"]) == 1

    dfy.write_text('method Missing() { print "ensures true"; }')
    assert main([*cmd, "check"]) == 1

    # Removing require_postcondition from config must break check against lockfile policy.
    dfy.write_text("method Ok() ensures true { }")
    assert main([*cmd, "lock"]) == 0
    (tmp_path / "shadow-stack.toml").write_text(
        '[contracts]\nlanguages=["dafny","quint"]\n[gates.a]\ncommands=[["true"]]'
    )
    assert main([*cmd, "check"]) == 1


def test_dafny_complex_expressions_and_clauses(tmp_path: Path) -> None:
    source = """
include "prelude.dfy"

module Core refines Base {
  trait T {
    method Bodyless(x: int)
      requires x > 0
    ghost method AfterBodyless()
      ensures true
  }

  class Box extends T {
    var v: int
    constructor (init: int)
      requires init >= 0
      modifies this
      ensures v == init
    {
      var i := 0;
      while i < init
        invariant 0 <= i <= init
        invariant {1, 2} * {2, 3} == {2}
      {
        i := i + 1;
      }
      v := init;
    }

    method Complex(s: set<int>, m: multiset<int>, b: bool, x: int) returns (r: int)
      requires s !! {1, 2}
      requires x !in {3, 4}
      requires s * {1} == {}
      requires (if b then {1} else {2}) == {1}
      requires multiset{1, 2} == m
      requires b && {1} == s
      requires b ==> {1} == s
      requires |{1, 2}| == 2
      requires forall k :: k in {1, 2} ==> k > 0
      requires Label: match x { case 0 => true case _ => x > 0 }
      requires var tmp := x + 1; tmp > 0
      requires reveal Helper(); Helper() > 0
      requires assert x >= 0; x >= 0
      requires calc { 1; == 1; } true
      requires (z requires z > 0 => z + 1)(1) == 2;
      reads this
      modifies this
      decreases x
      ensures r >= 0;
    {
      r := x;
    }
  }

  class Other {
    method Complex()
      ensures true
    { }
  }

  function {:opaque} method LegacyFn(x: int): int
    reads {}
    ensures LegacyFn(x) == x
  { x }

  iterator Iter(n: int) yields (y: int)
    requires n >= 0
    yield ensures y >= 0
  {
    y := 0;
    yield;
  }

  twostate lemma TwoState(x: int)
    ensures x == x
  { }

  least lemma LeastL(x: int)
    ensures x == x
  { }

  greatest predicate GreatP(x: int)
  { true }

  @Axiom
  lemma Attributed()
    ensures true
  { }
}
"""
    stmts = contract_lock.extract_statements(source, "dafny", require=False)
    by_sym_kind = {(s, k): st for s, k, st in stmts}

    assert ('"prelude.dfy"', "include") in by_sym_kind
    assert ("Core", "module") in by_sym_kind
    assert ("Core.Box", "class") in by_sym_kind
    # Bodyless trait method must NOT swallow `ghost` of the next declaration.
    assert "ghost" not in by_sym_kind[("Core.T.Bodyless", "requires")]
    assert by_sym_kind[("Core.T.AfterBodyless", "method")].startswith("ghost method AfterBodyless")
    # Loop invariants inside constructor bind to Core.Box.constructor.
    ctor_invs = [st for s, k, st in stmts if s == "Core.Box.constructor" and k == "invariant"]
    assert len(ctor_invs) == 2 and any("{ 1 , 2 } * { 2 , 3 }" in inv for inv in ctor_invs)
    # Same-name methods in different classes are distinctly qualified.
    assert ("Core.Box.Complex", "method") in by_sym_kind
    assert ("Core.Other.Complex", "method") in by_sym_kind
    # reads, modifies, decreases are all locked.
    assert ("Core.Box.Complex", "reads") in by_sym_kind
    assert ("Core.Box.Complex", "modifies") in by_sym_kind
    assert ("Core.Box.Complex", "decreases") in by_sym_kind
    # Lambda `requires` does NOT create a bogus extra clause.
    complex_reqs = [st for s, k, st in stmts if s == "Core.Box.Complex" and k == "requires"]
    assert len(complex_reqs) == 15
    assert any("match x { case 0 => true case _ => x > 0 }" in r for r in complex_reqs)
    assert any("var tmp := x + 1 ; tmp > 0" in r for r in complex_reqs)
    assert any("reveal Helper ( ) ; Helper ( ) > 0" in r for r in complex_reqs)
    assert any("assert x >= 0 ; x >= 0" in r for r in complex_reqs)
    assert any("calc { 1 ; == 1 ; } true" in r for r in complex_reqs)
    # function {:opaque} method keeps real name and is not duplicated.
    legacy = [s for s, k, _ in stmts if k == "function" and "LegacyFn" in s]
    assert legacy == ["Core.LegacyFn"]
    assert not any(k == "method" and "LegacyFn" in s for s, k, _ in stmts)
    # Iterator, twostate, least, greatest, @Axiom are locked with modifiers/attrs.
    assert ("Core.Iter", "yield ensures") in by_sym_kind
    assert by_sym_kind[("Core.TwoState", "lemma")].startswith("twostate lemma")
    assert by_sym_kind[("Core.LeastL", "lemma")].startswith("least lemma")
    assert by_sym_kind[("Core.GreatP", "predicate")].startswith("greatest predicate")
    assert "@Axiom" in by_sym_kind[("Core.Attributed", "lemma")]

    # Flipping least <-> greatest or removing @Axiom changes locked statements.
    flipped = contract_lock.extract_statements(
        source.replace("least lemma", "greatest lemma"), "dafny", False
    )
    assert flipped != stmts
    unattr = contract_lock.extract_statements(source.replace("@Axiom", ""), "dafny", False)
    assert unattr != stmts


def test_dafny_state_label_adjacency() -> None:
    s1 = contract_lock.extract_statements("lemma L() ensures K@L() == 1 { }", "dafny", False)
    s2 = contract_lock.extract_statements("lemma L() ensures K @L () == 1 { }", "dafny", False)
    assert s1 != s2


def test_quint_comments_scope_and_definitions() -> None:
    source = """
module Bank {
  var balance: int
  /* /* */ val afterUnnested = balance >= 0
  val safetyProperty = balance >= 0
  pure val invBound = balance < 100
  def invZero = balance >= 0
  pure def invSafe = balance >= 0
  pure def invParens() = balance >= 0
  def helper(a: int): int = {
    val invalid = a + 1
    invalid
  }
  action step = {
    val invalid = balance + 1
    balance' = invalid
  }
}
"""
    stmts = contract_lock.extract_statements(source, "quint")
    syms = {(s, k) for s, k, _ in stmts}
    assert ("Bank.afterUnnested", "val") in syms
    assert ("Bank.safetyProperty", "val") in syms
    assert ("Bank.invBound", "val") in syms
    assert ("Bank.invZero", "def") in syms
    assert ("Bank.invSafe", "def") in syms
    assert ("Bank.invParens", "def") in syms
    assert not any("invalid" in s or "invalid" in st for s, _, st in stmts)
    assert not any("helper" in s for s, _, _ in stmts)
    assert not any("step" in s for s, _, _ in stmts)


def test_lean_tokenizer_scoping_and_statements() -> None:
    source = """
namespace Demo
section Sec
universe u
variable (h : True)

@[simp] private lemma l1 (a : List Nat) (i : Nat) :
    let y := a[i]; y = y ∧ '{' ≠ '\'' ∧ '\n' ≠ 'a' := by
  exact ⟨rfl, by decide, by decide⟩

protected theorem pat : Nat → Nat = Nat
  | 0 => rfl
  | n + 1 => rfl

noncomputable axiom ax (x : Nat) : have h : x = x := rfl; x = x

end Sec
end Demo
"""
    stmts = contract_lock.extract_statements(source, "lean")
    by_sym = {(s, k): st for s, k, st in stmts}
    assert ("Demo", "universe") in by_sym
    assert ("Demo", "variable") in by_sym
    assert ("Demo.l1", "lemma") in by_sym
    assert "@[ simp ] private lemma l1" in by_sym[("Demo.l1", "lemma")]
    assert "let y := a[ i ] ; y = y" in by_sym[("Demo.l1", "lemma")]
    assert ("Demo.pat", "theorem") in by_sym
    assert "| 0" not in by_sym[("Demo.pat", "theorem")]
    assert ("Demo.ax", "axiom") in by_sym
    assert "have h : x = x := rfl ; x = x" in by_sym[("Demo.ax", "axiom")]

    # Editing pattern-match proof body passes; adding variable (h : False) fails.
    edited_proof = contract_lock.extract_statements(
        source.replace("| 0 => rfl", "| 0 => Eq.refl _"), "lean"
    )
    assert edited_proof == stmts
    poisoned = contract_lock.extract_statements(source.replace("(h : True)", "(h : False)"), "lean")
    assert poisoned != stmts

    # Adjacency and internal primes are preserved distinctly.
    assert contract_lock.extract_statements(
        "theorem t : a[i] = 0 := rfl", "lean"
    ) != contract_lock.extract_statements("theorem t : a [i] = 0 := rfl", "lean")
    assert contract_lock.extract_statements(
        "theorem t : a'b = 0 := rfl", "lean"
    ) != contract_lock.extract_statements("theorem t : a' b = 0 := rfl", "lean")


def test_verus_tokenizer_clauses_modifiers_and_scopes() -> None:
    source = r"""
verus! {
mod core {
    trait Check {
        spec fn ok(&self) -> bool
            requires if self.x > 0 { true } else { false };
    }

    impl Check for Item {
        #[verifier::external_body]
        pub(crate) open spec fn check<'a>(s: &'a str, p: Point, x: int) -> (r: int)
            requires
                if x > 0 { x < 10 } else { x > -10 },
                match x { 0 => true, _ => x > 0 },
                p == Point { x: 1, y: 0 },
                { let z = x + 1; z > 0 },
                s != r#"{"a": "}"# && b'{' != b'}' && '{' != '\'',
            ensures
                r >= 0,
            recommends
                x < 100,
            decreases
                x,
            opens_invariants none,
            no_unwind
        {
            let _raw = r##"unbalanced { "# still string"##;
            0
        }
    }
}
}
"""
    stmts = contract_lock.extract_statements(source, "verus")
    by_sym_kind = {(s, k): st for s, k, st in stmts}
    assert ("core::Check::ok", "requires") in by_sym_kind
    assert "else { false }" in by_sym_kind[("core::Check::ok", "requires")]

    sym = "core::Item::Check::check"
    assert (sym, "fn") in by_sym_kind
    assert (
        "# [ verifier :: external_body ] pub ( crate ) open spec fn check"
        in by_sym_kind[(sym, "fn")]
    )
    req = by_sym_kind[(sym, "requires")]
    assert "if x > 0 { x < 10 } else { x > - 10 }" in req
    assert "match x { 0 => true , _ => x > 0 }" in req
    assert "Point { x : 1 , y : 0 }" in req
    assert "{ let z = x + 1 ; z > 0 }" in req
    assert (sym, "ensures") in by_sym_kind
    assert (sym, "recommends") in by_sym_kind
    assert (sym, "decreases") in by_sym_kind
    assert (sym, "opens_invariants") in by_sym_kind
    assert (sym, "no_unwind") in by_sym_kind

    # Editing body passes; removing #[verifier::external_body] fails.
    body_edit = contract_lock.extract_statements(
        source.replace("\n            0\n", "\n            1\n"), "verus"
    )
    assert body_edit == stmts
    attr_edit = contract_lock.extract_statements(
        source.replace("#[verifier::external_body]", ""), "verus"
    )
    assert attr_edit != stmts


def test_symlinked_spec_dir_and_skip_dirs(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "shadow-stack.toml").write_text(
        '[contracts]\nlanguages=["dafny"]\n[gates.a]\ncommands=[["true"]]'
    )
    real_specs = root / "real_specs"
    real_specs.mkdir()
    (real_specs / "a.dfy").write_text("method M() ensures true { }")
    (root / "specs").symlink_to(real_specs, target_is_directory=True)

    # Files in node_modules / target / .flows must be skipped.
    for skip in ("node_modules", "target", ".flows"):
        d = real_specs / skip
        d.mkdir()
        (d / "ignored.dfy").write_text("method Ignored() ensures true { }")

    cmd = ["--root", str(root), "contract"]
    assert main([*cmd, "lock"]) == 0
    payload = json.loads((root / "verify/contracts.lock").read_text())
    syms = {row["symbol"] for row in payload["contracts"]}
    assert "M" in syms and "Ignored" not in syms
    assert payload["policy"]["languages"] == ["dafny"]

    # Symlink cycle inside spec dir fails closed.
    (real_specs / "loop").symlink_to(real_specs, target_is_directory=True)
    assert main([*cmd, "check"]) == 1
    (real_specs / "loop").unlink()

    # Symlinked dir escaping repository fails closed.
    outside = tmp_path / "outside"
    outside.mkdir()
    (real_specs / "escape").symlink_to(outside, target_is_directory=True)
    assert main([*cmd, "check"]) == 1


def test_lean_equation_proof() -> None:
    statement = contract_lock.extract_statements(
        "theorem foo : Nat -> Nat | 0 => 0 | n + 1 => n", "lean"
    )[0][2]
    assert "|" not in statement and statement.endswith("Nat")


@pytest.mark.parametrize(
    "source", ["impl Foo<T { }", "proof fn f<T() {}", "impl Foo(", "impl Foo[", "impl Foo{"]
)
def test_malformed_verus(tmp_path: Path, source: str) -> None:
    (tmp_path / "shadow-stack.toml").write_text(
        '[contracts]\nlanguages=["verus"]\n[gates.a]\ncommands=[["true"]]'
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/a.rs").write_text(source)
    start = time.monotonic()
    assert main(["--root", str(tmp_path), "contract", "lock"]) == 1
    assert time.monotonic() - start < 1


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("|x| ≥ 0", "|x| ≥ 1"),
        ("|x+y| ≤ |x| + |y|", "|x+y| ≤ |x| * |y|"),
        ("a ||| b = b ||| a", "a ||| c = b ||| a"),
        ("x |> f = 1", "x |> g = 999"),
        ("P <| x = 1", "P <| False"),
        ("f <|> g", "f <|> h"),
        ("s.end ≥ s.start", "s.end ≥ s.start + 1"),
        ("s.class = 1", "s.class = 2"),
        ("x.open = 1", "x.open = 2"),
        ("{x | P x} = S", "{x | Q x} = S"),
    ],
)
def test_lean_statement_change(tmp_path: Path, before: str, after: str) -> None:
    _check_edit(
        tmp_path,
        "lean",
        f"theorem foo : {before} := by sorry",
        f"theorem foo : {after} := by sorry",
    )


def _check_edit(root: Path, language: str, before: str, after: str, expected: int = 1) -> None:
    (root / "shadow-stack.toml").write_text(
        f'[contracts]\nlanguages=["{language}"]\n[gates.a]\ncommands=[["true"]]'
    )
    path = root / "specs" / ("a.lean" if language == "lean" else "a.rs")
    path.parent.mkdir()
    path.write_text(before)
    cmd = ["--root", str(root), "contract"]
    assert main([*cmd, "lock"]) == 0
    assert main([*cmd, "check"]) == 0
    path.write_text(after)
    assert main([*cmd, "check"]) == expected


def test_equation_body_edit(tmp_path: Path) -> None:
    src = "theorem foo : Nat → Nat | 0 => 0 | n + 1 => n"
    _check_edit(tmp_path, "lean", src, src + " + 1", 0)


def test_impl_alias(tmp_path: Path) -> None:
    src = "type Alias = impl Trait;\nproof fn g() ensures true {}"
    assert contract_lock.extract_statements(src, "verus")[0][0] == "g"
    _check_edit(tmp_path, "verus", src, src.replace("true", "false"))


@pytest.mark.parametrize(("old", "new"), [("Clone", "Send"), ("Copy", "Default")])
def test_trait_header(tmp_path: Path, old: str, new: str) -> None:
    body = " { proof fn f() ensures true; }"
    assert contract_lock.extract_statements("trait Tr" + body, "verus")[0][0] == "Tr::f"
    src = "trait Tr<A>: Clone where A: Copy" + body
    _check_edit(tmp_path, "verus", src, src.replace(old, new))


@pytest.mark.parametrize("header", ["Foo<T { }", "Foo<T, { }", "Foo<{ }", "Foo<N = { }", "Foo<T"])
def test_unclosed_impl_before_comparison(header: str) -> None:
    with pytest.raises(ValueError, match="unclosed generic angle group"):
        contract_lock.extract_statements(
            "impl " + header + "\nproof fn bar(x: u8) ensures x > 0 {}", "verus"
        )


@pytest.mark.parametrize(
    "header",
    [
        "Foo<{ 1 } + 1>",
        "Box<fn(u32) -> u32>",
        "Option<impl Trait>",
        "Foo<{ 1 }>",
        "Foo<T, { N + 1 }>",
        "Foo<[(); { N + 1 }]>",
        "Foo::<{ 1 }>",
    ],
)
def test_generic_impl(header: str) -> None:
    assert contract_lock.extract_statements(
        "impl " + header + " { proof fn f() ensures true {} }", "verus"
    )[0][0].endswith("::f")


@pytest.mark.parametrize(
    "src",
    [
        "theorem t : |x| = Finset.sum s fun i => f i := by simp",
        "theorem t : |x| ≤ g λ i => f i := by simp",
        "theorem t : |x| ≤ |y| ∧ P fun i => i := h",
        "theorem f : |x| = fun y => y := rfl",
        "theorem t (x : Int) : |x| ≥ 0 → ∀ f, f = fun y => y := by sorry",
        "theorem t (x : Int) : |x| ≥ 0 → P <| fun y => y := by sorry",
        "theorem t : P λ | 0 => 1 := h",
    ],
)
def test_lean_lambda_body_locked(src: str) -> None:
    statement = contract_lock.extract_statements(src, "lean")[0][2]
    assert statement.replace(" ", "") == src.split(":=")[0].replace(" ", "")
    changed = src.replace("=>", "=> g")
    assert statement != contract_lock.extract_statements(changed, "lean")[0][2]


@pytest.mark.parametrize("pattern", ["0", ".where"])
def test_lean_abs_before_equation(pattern: str) -> None:
    src = f"theorem t (x : Int) : |x| ≥ 0\n| {pattern} => 0"
    assert (
        contract_lock.extract_statements(src, "lean")[0][2] == "theorem t ( x : Int ) : | x | ≥ 0"
    )


@pytest.mark.parametrize(
    "field",
    ["x |>.end", "x |>.class", "x |>.open", "s.where", "s.let", "s.have", "s.match", "s.fun"],
)
def test_lean_keyword_field(field: str) -> None:
    for value in (1, 999):
        signature = f"theorem t : {field} = {value}"
        statement = contract_lock.extract_statements(signature + " := by sorry", "lean")[0][2]
        assert statement.replace(" ", "") == signature.replace(" ", "")


@pytest.mark.parametrize(
    ("prop", "body"), [("s.end = 1", "s.end"), ("True", "s.theorem"), ("True", "x |>.end")]
)
def test_lean_proof_field_preserves_scope(prop: str, body: str) -> None:
    src = f"namespace NS\ntheorem a : {prop} := by exact {body}\ntheorem b : True := by trivial\nend NS"
    assert [s[0] for s in contract_lock.extract_statements(src, "lean")] == ["NS.a", "NS.b"]


@pytest.mark.parametrize(
    ("prefix", "before", "after"),
    [
        (
            "theorem t (s : Finset Nat) (x : Int) : |x| = Finset.sum s λi =>",
            "(i : Int)",
            "(2 * i : Int)",
        ),
        ("theorem t (x : Int) : |x| ≥ 0 ∧ ∀ g : Nat → Nat, g = λn =>", "n", "n + 1"),
        ("theorem t : |x| = g λ⟨a, b⟩ =>", "a", "b"),
        ("theorem t : |x| = g λi =>", "f i", "h i"),
        ("theorem t : |x| = g <| do try pure 1 catch _ =>", "pure 2", "pure 3"),
        ("theorem t : |x| = g <| by conv =>", "simp", "simp_all"),
        ("theorem t : |x| = g <| by case _ =>", "trivial", "exact h"),
        ("theorem t : x = by cases b with | true => exact 1 | false =>", "exact 2", "exact 3"),
        ("theorem t : x |>. end =", "1", "2"),
    ],
)
def test_lean_type_tail_locked(prefix: str, before: str, after: str) -> None:
    hashes: set[bytes] = set()
    for tail in (before, after):
        signature = f"{prefix} {tail}"
        statement = contract_lock.extract_statements(signature + " := by sorry", "lean")[0][2]
        assert statement.replace(" ", "") == signature.replace(" ", "")
        hashes.add(hashlib.sha256(statement.encode()).digest())
    assert len(hashes) == 2


@pytest.mark.parametrize(
    ("signature", "rhs"),
    [
        ("theorem t (x : Int) : |x| ≥ 0", "by simp"),
        ("theorem t (x : Int) : |x| ≥ 0", "do pure 0"),
        ("theorem t (x : Foo) : bar = { x with a := 1 }", "0"),
    ],
)
def test_lean_real_equation_boundary(signature: str, rhs: str) -> None:
    statement = contract_lock.extract_statements(f"{signature}\n| 0 => {rhs}", "lean")[0][2]
    assert statement.replace(" ", "") == signature.replace(" ", "")


@pytest.mark.parametrize(
    ("projection", "modifier"), [("s.unsafe", "unsafe"), ("x |>.private", "private")]
)
def test_lean_projection_not_modifier(projection: str, modifier: str) -> None:
    src = f"theorem a : True := by exact {projection}\ntheorem b : P := by exact h"
    modified = (
        f"theorem a : True := by exact trivial\n{modifier} theorem b : P := by exact unsafeCast h"
    )
    assert contract_lock.extract_statements(src, "lean")[1][2] == "theorem b : P"
    assert contract_lock.extract_statements(modified, "lean")[1][2] == f"{modifier} theorem b : P"
