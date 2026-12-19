"""Regression lock for the Dafny missing-body scan.

This file pins every reproduction that a review of the scanner has reported,
with the exact ``(rule, line)`` list it must produce: a bypass keeps its
finding, a false positive keeps ``[]``. It also freezes every source of the
test corpus that is reported as a missing body, so that no change to the
scanner can move a case from flagged to clean without failing here.

THE LOCK MUST ONLY EVER GROW. Never delete, edit or loosen an entry, a frozen
list, a count or a digest in this file to make a change pass:

* A new reproduction is appended to ``REPORTED`` under a new round label.
* A review decision that a pinned bypass is valid Dafny with a real body is
  recorded, with its reasons, in ``REVIEWED_VALID``. That list is append only
  too, its size is pinned, and its sources must stay clean.
* A new flagged source is appended to ``LATER_NEGATIVES``.
* The frozen families, their counts and their digests are never edited. They
  are deliberately a copy, independent of the lists in ``test_dafny_vacuity``,
  so that editing the corpus cannot weaken the lock.

If a pinned expectation is believed to be wrong, that is a review decision to
record next to the entry, not something to resolve by changing the entry.
"""

import hashlib
import json
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

from shadow_stack import dafny_vacuity
from shadow_stack.config import load_config
from shadow_stack.vacuity import run_vacuity_check

Hits = list[tuple[str, int]]
Case = tuple[str, Hits]

REFINED = "abstract module A { lemma L() ensures 1 == 1 }\n"
CALLS = "lemma K() {}\n"


def scan(text: str, allowed: tuple[str, ...] = ()) -> Hits:
    return [(str(rule), line) for rule, line in dafny_vacuity.scan(text, allowed)]


def missing_bodies(text: str, allowed: tuple[str, ...] = ()) -> Hits:
    return [hit for hit in scan(text, allowed) if hit[0].startswith("dafny-bodyless")]


# (round and finding, source, allowed abstract modules, exact findings).
REPORTED: list[tuple[str, str, tuple[str, ...], Hits]] = [
    # Round 1: displays in clauses, bodyless statements and constructors,
    # termination attributes, and three false positives.
    (
        "r1 iset display",
        "lemma Bad()\n  ensures false\n  ensures iset{} == iset{}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r1 iset display in requires",
        "lemma Bad(x: int)\n  requires x in iset{x}\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r1 iset display, twostate",
        "twostate lemma T() ensures false ensures iset{} == iset{}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r1 multiset display",
        "lemma L() ensures false ensures multiset{1} == multiset{1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r1 display before the next lemma",
        "lemma L() ensures false ensures iset{} == iset{}\nlemma Next() {}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r1 bodyless forall",
        "method M() {\n  forall x: int | x > 0 ensures x < 0;\n  assert false;\n}",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r1 bodyless while",
        "lemma L() ensures false {\n  while true invariant true\n}",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r1 bodyless for",
        "method M() {\n for i := 0 to 10 invariant i >= 0\n}",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r1 bodyless constructor",
        "class C { var x: int\n  constructor() ensures x == 1 && false\n}",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r1 termination attribute",
        "@AssumeCrossModuleTermination\nclass C {}",
        (),
        [("dafny-termination-false", 1)],
    ),
    (
        "r1 termination false",
        "trait {:termination false} T { }",
        (),
        [("dafny-termination-false", 1)],
    ),
    (
        "r1 false positive: let expression",
        "function F(x: int): int ensures var y := x; y == x { x }",
        (),
        [],
    ),
    ("r1 false positive: generic type", "lemma L(x: object) ensures x is C<int> { }", (), []),
    (
        "r1 false positive: nested generic type",
        "lemma L(x: object) ensures x is C<D<int>> { }",
        (),
        [],
    ),
    (
        "r1 false positive: abstract trait method",
        "trait T { method M() returns (r: int) ensures r > 0 }",
        (),
        [],
    ),
    (
        "r1 false positive: abstract trait function",
        "trait T { function F(): int ensures F() > 0 }",
        (),
        [],
    ),
    # Round 2: comparisons read as type arguments, nested quantifiers in a
    # forall range, static trait members, cardinalities in loop headers.
    (
        "r2 comparison after a member",
        "lemma Bad(a: array<int>, s: set<int>)\n  ensures false\n"
        "  ensures a.Length < 1 || s > {}\n\n"
        "lemma Use() ensures false { Bad(new int[0], {}); }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r2 comparison after a conversion",
        "lemma Bad(x: int, s: set<int>)\n  ensures false\n  ensures x as real < 1.0 || s > {}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r2 forall range with exists",
        "lemma Bad() ensures false {\n  forall x: int | exists y: int :: y == x\n"
        "    ensures false;\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r2 forall range with forall",
        "lemma Bad() ensures false {\n  forall x: int | forall y: int :: y == y\n"
        "    ensures false;\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r2 forall range with a comprehension",
        "lemma Bad() ensures false {\n  forall x: int | x !in set y: int | y < 0 :: y\n"
        "    ensures false;\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r2 static trait lemma",
        "trait T { static lemma Bad() ensures false }",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r2 static trait ghost method",
        "trait T { ghost static method Bad() ensures false }",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r2 static trait function",
        "trait T { static function F(): int ensures false }",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r2 cardinality in a while guard",
        "method M() {\n  while |{1}| == 1 invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r2 cardinality in a for bound",
        "method M() {\n  for i := 0 to |{1}| invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r2 cardinality in a downto bound",
        "method M() {\n  for i := 9 downto |{1}| invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r2 clean: abstract trait members",
        "trait T { lemma L() ensures false\n ghost method G() ensures false\n"
        " static lemma S() ensures 1 == 1 { } }",
        (),
        [],
    ),
    (
        "r2 clean: comparisons",
        "lemma L(a: array<int>) ensures a.Length < 1 || a.Length > 0 { }",
        (),
        [],
    ),
    (
        "r2 clean: forall statement with exists",
        "lemma L() { forall x: int | exists y: int :: y == x ensures P(x) { } }",
        (),
        [],
    ),
    (
        "r2 clean: cardinality in a guard",
        "method M() { while i < |s| invariant 0 <= i <= |s| decreases |s| - i { i := i + 1; } }",
        (),
        [],
    ),
    # Round 3: calc with an operator, ghost let, the identifier `field`, a
    # `;` after a function clause, and their false positives.
    (
        "r3 calc with an operator",
        "method Bad()\n  requires calc == { 1; 1; } true\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r3 calc with an operator in a forall range",
        "lemma Bad() {\n  forall i: int | calc == { 1; 1; } true\n    ensures false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r3 ghost let",
        "method Bad()\n  requires ghost var x := 1; x == 1\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r3 field as a parameter",
        "function F(field: int): int requires field > 0 ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r3 field as a member",
        "predicate P(c: C) reads c requires c.field ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r3 field in a forall range",
        "method M(field: int) {\n  forall x: int | x < field ensures false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r3 clause semicolon in a function",
        "function F(): int requires true; ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r3 clause semicolon in a predicate",
        "predicate P(c: C) reads c; ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r3 false positive: calc",
        "lemma GoodCalc()\n  requires calc == { 1; 1; } true\n{}\n",
        (),
        [],
    ),
    (
        "r3 false positive: ghost let",
        "lemma GoodLet()\n  requires ghost var x := 1; x == 1\n{}\n",
        (),
        [],
    ),
    (
        "r3 false positive: field parameter",
        "lemma L(field: int) requires field > 0 ensures field > 0 { }\n",
        (),
        [],
    ),
    (
        "r3 false positive: field variable",
        "method M() { var field := 1; while field > 0 invariant field >= 0"
        " { field := field - 1; } }\n",
        (),
        [],
    ),
    (
        "r3 clean: clause semicolons",
        "function F(): int requires true; ensures F() == 1; { 1 }\n",
        (),
        [],
    ),
    # Round 4: a statement expression in a forall range, and the refinement
    # placeholder.
    (
        "r4 statement expression in a forall range",
        CALLS + "lemma L() {\n  forall i: int | if i == 0 then K(); true else false\n"
        "    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 3)],
    ),
    (
        "r4 false positive: statement expression in a clause",
        CALLS + "lemma L() requires if 1 == 1 then K(); true else false ensures 1 == 1 {}",
        (),
        [],
    ),
    (
        "r4 false positive: refinement",
        REFINED + "module B refines A { lemma L ... {} }",
        ("A",),
        [],
    ),
    (
        "r4 refinement without a body",
        REFINED + "module B refines A { lemma L ... ensures false }",
        ("A",),
        [("dafny-bodyless-proof", 2)],
    ),
    # Round 5: a `match` block inside an open `if`, under a `var`.
    (
        "r5 match in an if under a let",
        "lemma L() {\n"
        "  forall i: int | var x := if i == 0 then match i { case _ => true } else false; x\n"
        "    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r5 false positive: match in an if",
        "lemma L(b: bool)\n"
        "  ensures if b then match b { case true => true case false => false } else true\n{}\n",
        (),
        [],
    ),
    # Round 6: lambda specifications are not header clauses.
    (
        "r6 lambda requires in an if arm under a let",
        "lemma L() {\n"
        "  forall i: int | if i == 0 then match i { case _ => true }\n"
        "    else var f := (x: int) requires x >= 0 => x; f(1) == 1\n"
        "    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r6 lambda reads in an if arm under a let",
        "lemma L() {\n"
        "  forall i: int | if i == 0 then match i { case _ => true }\n"
        "    else var f := (x: int) reads {} => {x}; f(1) == {1}\n"
        "    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r6 false positive: lambda requires in an if under a let",
        "lemma L(b: bool)\n"
        "  ensures var f := if b then (x: int) requires x >= 0 => x\n"
        "                   else (x: int) => 0; f(1) >= 0\n{}\n",
        (),
        [],
    ),
    # Round 7: strict fail-closed parsing for every declaration kind. A `ghost`
    # in a signature is not the next declaration, and a display after a final
    # statement expression is its value and not a body.
    (
        "r7 ghost parameter of a method",
        "method M(ghost g: int, x: int)\n  requires if y :| y > x then true else true\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost parameter of a function",
        "function F(ghost g: int): int\n  requires if y :| y > 0 then true else true\n  ensures F(g) == 0 && false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost parameter of a constructor",
        "class C {\n  constructor (ghost g: int)\n    requires var f := y requires y > 0 => y; f(1) == 1\n    ensures false\n}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r7 ghost result with an unreadable clause",
        "method M() returns (ghost r: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost result with an unreadable clause and a body",
        "method M() returns (ghost r: int) requires if 1 == 1 then true ensures false { }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost parameter of a predicate with an unreadable clause",
        "predicate P(ghost x: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost parameter of a predicate with an unreadable clause and a body",
        "predicate P(ghost x: int) requires if 1 == 1 then true ensures false { true }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost parameter of an iterator with an unreadable clause",
        "iterator I(ghost x: int) yields (y: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost yield parameter with an unreadable clause",
        "iterator I(x: int) yields (ghost y: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost parameter of a function with an unreadable clause",
        "function F(ghost x: int): int requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 ghost parameter of a constructor with an unreadable clause",
        "class C {\n  constructor (ghost x: int) requires if 1 == 1 then true ensures false\n}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r7 ghost parameter before a set comprehension under a let",
        "method M(ghost x: int)\n  requires var s := set i: int | 0 <= i < 3; x in s\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 display as the value of a final statement expression",
        "lemma K() {}\nlemma L()\n  ensures false\n  decreases K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r7 display as the value of a final statement expression, then a declaration",
        "lemma K() {}\nlemma L()\n  ensures false\n  decreases K(); {1}\nlemma N() {}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r7 display after two final statement expressions",
        "lemma K() {}\nlemma L()\n  ensures false\n  decreases K(); K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r7 display after a statement expression in a list clause",
        "lemma K() {}\nfunction F(): int\n  ensures false\n  decreases 1, K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    # Review decision, round 9: this entry was pinned with
    # [("dafny-bodyless-proof", 2)]. The source is valid Dafny with an empty
    # statement body (see REVIEWED_VALID), so it is pinned as clean.
    (
        "r7 display after a statement expression in a method clause",
        "lemma K() {}\nmethod M()\n  ensures false\n  modifies K(); {}\n",
        (),
        [],
    ),
    (
        "r7 strict policy: an if without else in a plain method",
        "method M()\n  requires if 1 == 1 then K(); true\n{ }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r7 false positive: set comprehension without a term under a let",
        "lemma L()\n  ensures var s := set i: int | 0 <= i < 3; s == {0,1,2}\n{}\n",
        (),
        [],
    ),
    (
        "r7 false positive: untyped bound variables of a forall statement",
        "lemma L() {\n  forall i, j ensures i + j == j + i {}\n}\n",
        (),
        [],
    ),
    (
        "r7 false positive: binding guard in a lemma",
        "lemma L()\n  ensures if y :| y > 0 then true else true\n{ }\n",
        (),
        [],
    ),
    (
        "r7 false positive: binding guard in a function",
        "function F(x: int): int\n  requires if z :| z > 0 then true else true\n  ensures F(x) == 1\n{ 1 }\n",
        (),
        [],
    ),
    (
        "r7 false positive: single lambda parameter with requires",
        "lemma L()\n  ensures var f := z requires z > 0 => z; f(1) == 1\n{ }\n",
        (),
        [],
    ),
    (
        "r7 false positive: single lambda parameter with reads",
        "lemma L()\n  ensures var f := z reads {} => z; f(1) == 1\n{ }\n",
        (),
        [],
    ),
    (
        "r7 false positive: display value of a statement expression before a body",
        "lemma K() {}\nlemma L()\n  ensures 1 == 1\n  decreases K(); {1}\n{}\n",
        (),
        [],
    ),
    # Round 9: a `;` at the top level of a clause is the deprecated terminator
    # after any expression, and a brace after a header is a body only if it
    # holds statements.
    (
        "r9 call on a datatype update before a display",
        "datatype D = D(i: int) {\n  lemma K() {}\n}\nlemma L(d: D)\n  ensures false\n  decreases d.(i := 1).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 4)],
    ),
    (
        "r9 call on a datatype update before a display, then a declaration",
        "datatype D = D(i: int) {\n  lemma K() {}\n}\nlemma L(d: D)\n  ensures false\n  decreases d.(i := 1).K(); {1}\nlemma N() {}\n",
        (),
        [("dafny-bodyless-proof", 4)],
    ),
    (
        "r9 call on old before a display",
        "lemma L(x: C)\n  ensures false\n  decreases old(x).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 call on a selection before a display",
        "lemma L(a: seq<C>)\n  ensures false\n  decreases a[0].K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 call on a parenthesized receiver before a display",
        "lemma L(e: C)\n  ensures false\n  decreases (e).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 call on a call before a display",
        "lemma L(x: int)\n  ensures false\n  decreases F(x).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 call on this before a display",
        "class C {\n  lemma L()\n    ensures false\n    decreases this.K(); {1}\n}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r9 call on a member of a datatype update before a display",
        "lemma L(x: D)\n  ensures false\n  decreases x.(f := 1).g.K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 generic call on a receiver before a display",
        "lemma L(x: D)\n  ensures false\n  decreases x.K<int, bool>(1); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 expression in braces after a method clause",
        "lemma K() {}\nmethod M()\n  ensures false\n  modifies K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "r9 expression in braces is not a lemma body",
        "lemma L()\n  ensures false\n{1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 list of expressions in braces is not a method body",
        "ghost method M(x: int)\n  ensures false\n{x, 1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 comprehension in braces is not a lemma body",
        "lemma L()\n  ensures false\n  decreases 1; {set z | P(z)}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 statement expression in braces is not a lemma body",
        "lemma L()\n  ensures false\n{K(); 1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 expression in braces is not a loop body",
        "method M() {\n  while i < 10\n    decreases 10 - i;\n  {1}\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r9 expression in braces is not a for body",
        "method M() {\n  for i := 0 to 3 {x}\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r9 expression in braces is not a forall body",
        "lemma L() {\n  forall i: int ensures false {1}\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "r9 for loop without a body after a statement expression start",
        "lemma K() {}\nmethod M() {\n  for i := K(); 3 to 8\n}\n",
        (),
        [("dafny-bodyless-loop", 3)],
    ),
    (
        "r9 old-style clauses without a body",
        "method M()\n  requires Valid();\n  modifies Repr;\n  ensures Valid();\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 call clause of a function before its body stays reported",
        "function F(): int\n  ensures Valid(); { 1 }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r9 false positive: statement expression as the start of a for loop",
        "lemma K() {}\nmethod M() {\n  for i := K(); 3 to 8 {}\n}\n",
        (),
        [],
    ),
    (
        "r9 false positive: deprecated ';' after the last clause of a loop",
        "method M() {\n  while i < 10\n    decreases 10 - i;\n  { }\n}\n",
        (),
        [],
    ),
    (
        "r9 false positive: deprecated ';' after a comprehension in a clause",
        "method M(S: set<object>)\n  modifies set o: object | o in S; ensures true { }\n",
        (),
        [("dafny-ensures-true", 2)],
    ),
    (
        "r9 false positive: deprecated ';' after a comprehension, then ensures",
        "method M(S: set<object>)\n  modifies set o: object | o in S; ensures 1 == 1 { }\n",
        (),
        [],
    ),
    (
        "r9 false positive: deprecated ';' after a call in every clause",
        "method M() requires Valid(); modifies Repr; ensures Valid(); { }",
        (),
        [],
    ),
    (
        "r9 false positive: deprecated ';' after a call before ensures",
        "lemma L() requires Valid(); ensures Q {}",
        (),
        [],
    ),
    (
        "r9 false positive: deprecated ';' after a generic call",
        "lemma L(x: int) ensures F<int, bool>(x); {}",
        (),
        [],
    ),
    (
        "r9 false positive: deprecated ';' after a name",
        "method M() modifies Repr; {}",
        (),
        [],
    ),
    (
        "r9 false positive: old-style class with Valid and Repr",
        "class C {\n  ghost var Repr: set<object>\n  ghost predicate Valid() reads this, Repr { true }\n  constructor ()\n    ensures Valid();\n  { Repr := {this}; }\n  method M()\n    requires Valid();\n    modifies Repr;\n    ensures Valid();\n  { }\n}\n",
        (),
        [],
    ),
    (
        "r9 false positive: old-style iterator",
        "iterator I(c: C)\n  requires c.Valid();\n  modifies c.Repr;\n  yield ensures c.Valid();\n  ensures c.Valid();\n{ yield; }\n",
        (),
        [],
    ),
    (
        "r9 false positive: old-style loop with an invariant",
        "method M() {\n  while i < 10\n    invariant Valid();\n    decreases 10 - i;\n  { i := i + 1; }\n}\n",
        (),
        [],
    ),
    (
        "r9 false positive: proof by cases with empty arms",
        "lemma L(d: D)\n  ensures d.A? || d.B?\n{\n  match d {\n    case A => {}\n    case B(x) => {}\n  }\n}\n",
        (),
        [],
    ),
    # Round 10: nesting too deep to read, state labels (`K@L()`) and a `match`
    # after other statements.
    (
        "r10 nesting too deep to read in a brace after a header",
        "lemma L() ensures false decreases K(); {" + "(" * 250 + "1" + ")" * 250 + "}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 labeled call before a display",
        "function F(): int ensures false decreases K@L(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 labeled call before a display in a lemma",
        "lemma L() ensures false decreases K@L(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 labeled call on a receiver before a display",
        "function F(): int ensures false decreases a.K@L(x); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 generic labeled call before a display",
        "function F(): int ensures false decreases K<int>@L(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 call on a labeled old before a display",
        "function F(): int ensures false decreases old@L(x).K(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 call on a labeled fresh before a display",
        "predicate P() ensures false requires fresh@L(x).K(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 call on a labeled unchanged before a display",
        "predicate P() ensures false requires unchanged@L(x).K(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 labeled call without a body",
        "twostate lemma L()\n  ensures false\n  decreases K@L()\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 labeled call as a loop invariant before a block",
        "method M() {\n  while x > 0\n    invariant K@L(); { }\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "r10 expression before a match of blocks",
        "lemma L(b: bool) ensures false { 1; match b { case true => {} case false => {} } }",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 match with an arm value after a statement",
        "lemma L(b: bool) ensures false { assert true; match b { case true => {1} case false => {} } }",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "r10 false positive: labeled call as the start value of a for loop",
        "twostate lemma K() {}\nlemma Test(n: nat) { label L: assert true; for i := K@L(); n to n {} }",
        (),
        [],
    ),
    (
        "r10 false positive: match after a statement",
        "lemma L(b: bool) { assert true; match b { case true => {} case false => {} } }",
        (),
        [],
    ),
    (
        "r10 false positive: match after a variable",
        "lemma L(b: bool) { var x := b; match x { case true => {} case false => {} } }",
        (),
        [],
    ),
    (
        "r10 false positive: match after a label",
        "lemma L(b: bool) { label A: match b { case true => {} case false => {} } }",
        (),
        [],
    ),
    (
        "r10 false positive: match after an if statement",
        "lemma L(b: bool) { if b {} match b { case true => {} case false => {} } }",
        (),
        [],
    ),
    (
        "r10 false positive: match followed by more statements",
        "lemma L(b: bool) { match b { case true => {} case false => {} } assert true; }",
        (),
        [],
    ),
    (
        "r10 false positive: match after a call and an update",
        "lemma L(b: bool) { K(); x := 1; match b { case true => {} case false => {} } }",
        (),
        [],
    ),
    (
        "r10 false positive: labeled built-in operands",
        "twostate lemma T(c: C) ensures old@L(c.x) == 1 && unchanged@L(c) && fresh@L(c) {}",
        (),
        [],
    ),
    (
        "r10 false positive: labeled call ends a clause before a body",
        "twostate lemma T() ensures K@L(); { K(); }",
        (),
        [],
    ),
]
# The number of entries when the lock was last extended. It never decreases.
REPORTED_MINIMUM = 131

# Pinned sources that a review decided are valid Dafny with a real body, with
# the decision. Append only. Every source here must be clean.
REVIEWED_VALID: list[tuple[str, str, tuple[str, ...]]] = [
    (
        # Round 9. Pinned in round 7 as "r7 display after a statement
        # expression in a method clause" with [("dafny-bodyless-proof", 2)],
        # while a `;` after a call was read as the separator of a statement
        # expression. The reference grammar parses clause expressions without
        # statement expressions at their top level, so this `;` is the
        # deprecated clause terminator and `{}` is the empty statement body of
        # the method. The same header with a brace that holds an expression
        # (`modifies K(); {1}`) is pinned as a bypass in round 9.
        "r7 method clause ended by ';' after a call, then an empty body",
        "lemma K() {}\nmethod M()\n  ensures false\n  modifies K(); {}\n",
        (),
    ),
]
REVIEWED_VALID_MAXIMUM = 1


@pytest.mark.parametrize(
    ("source", "allowed"),
    [pytest.param(*entry[1:], id=entry[0]) for entry in REVIEWED_VALID],
)
def test_reviewed_valid_source_is_clean(source: str, allowed: tuple[str, ...]) -> None:
    assert scan(source, allowed) == []
    # Its twin with an expression in the braces has no body.
    assert missing_bodies(source.replace("{}\n", "{1}\n"), allowed)


# Round 9: whatever the receiver of the call before the `;`, a brace that holds
# an expression is never a body. Append only.
RECEIVER_CALLS = [
    "K()",
    "a[0].K()",
    "(e).K()",
    "F(x).K()",
    "this.K()",
    "x.(f := 1).g.K()",
    "d.(i := 1).K()",
    "old(x).K()",
    "K<int>()",
    "a.K<int, bool>(x)",
    "F<int>(x).K()",
    "fresh(x).K()",
    "unchanged(x).K()",
    "a[0][1].K(1, 2)",
    "(if b then c else d).K()",
    "c.f.g.K()",
    "F(x)(y)",
    "t.0.K()",
    "[x][0].K()",
]
EXPRESSION_BLOCKS = ["{1}", "{x}", "{1, 2}", "{a + b}", "{{}}", "{set z | P(z)}", "{K(); 1}"]
# Signature, line of the declaration, text that closes it, body is statements.
RECEIVER_HEADERS = [
    ("lemma L(d: D)", 1, "", True),
    ("method M(d: D)", 1, "", True),
    ("ghost method M(d: D)", 1, "", True),
    ("iterator I(d: D)", 1, "", True),
    ("class C {\n  constructor (d: D)", 2, "\n}", True),
    ("function F(d: D): set<int>", 1, "", False),
    ("predicate P(d: D)", 1, "", False),
]
RECEIVER_SWEEP_MINIMUM = 19 * 7 * 7 * 5


@pytest.mark.parametrize(("signature", "line", "close", "statements"), RECEIVER_HEADERS)
@pytest.mark.parametrize("call", RECEIVER_CALLS)
def test_expression_block_after_any_call_is_not_a_body(
    signature: str, line: int, close: str, statements: bool, call: str
) -> None:
    flagged = [("dafny-bodyless-proof", line)]
    for clause in ["decreases", "requires", "ensures", "modifies", "decreases 1,"]:
        head = f"{signature}\n  ensures false\n  {clause} {call};"
        for block in EXPRESSION_BLOCKS:
            for following in ["", "\nlemma G() { }"]:
                source = f"{head} {block}{close}{following}\n"
                assert missing_bodies(source) == flagged, source
        if statements:
            # The same headers with a block of statements have a body.
            assert missing_bodies(f"{head} {{ }}{close}\n") == [], head
            assert missing_bodies(f"{head}\n{{ K(); }}{close}\n") == [], head
            assert missing_bodies(f"{head}\n  requires 1 == 1;\n{{ x := 1; }}{close}\n") == []
        assert missing_bodies(f"{head}{close}\n") == flagged, head


def test_receiver_sweep_only_grows() -> None:
    cases = len(RECEIVER_CALLS) * len(RECEIVER_HEADERS) * len(EXPRESSION_BLOCKS) * 5
    assert cases >= RECEIVER_SWEEP_MINIMUM


# Round 10: a state label does not change what a call is. `K@L()` is a call on
# every receiver, and `old@L(x)`, `fresh@L(x)` and `unchanged@L(x)` are
# operands. Every call below goes through the whole receiver sweep above: all
# headers, all clauses and all expression blocks. Append only.
LABELED_CALLS = [
    "K@L()",
    "K@L(x, 1)",
    "a.K@L(x)",
    "this.K@L()",
    "c.f.g.K@L()",
    "a[0].K@L()",
    "(e).K@L()",
    "F(x).K@L()",
    "d.(i := 1).K@L()",
    "K<int>@L()",
    "a.K<int, bool>@L(x)",
    "K@L(x)(y)",
    "K@L().G()",
    "F@L(x).K@M()",
    "old@L(x).K()",
    "fresh@L(x).K()",
    "unchanged@L(x).K()",
    "old@L(x).K@M()",
    "K@0()",
]
LABELED_SWEEP_MINIMUM = 19 * 7 * 7 * 5


@pytest.mark.parametrize(("signature", "line", "close", "statements"), RECEIVER_HEADERS)
@pytest.mark.parametrize("call", LABELED_CALLS)
def test_expression_block_after_any_labeled_call_is_not_a_body(
    signature: str, line: int, close: str, statements: bool, call: str
) -> None:
    test_expression_block_after_any_call_is_not_a_body(signature, line, close, statements, call)
    # The label changes nothing: the same header without it reads the same.
    plain = call.replace("@L", "").replace("@M", "").replace("@0", "")
    for block in [*EXPRESSION_BLOCKS, "{ }", "{ K(); }", ""]:
        for clause in ["decreases", "requires", "ensures"]:
            for end in [";", ""]:
                labeled = f"{signature}\n  ensures false\n  {clause} {call}{end} {block}{close}\n"
                assert scan(labeled) == scan(labeled.replace(call, plain)), labeled


# Loop and `forall` statement positions, with the finding when the body is missing.
LABELED_STATEMENTS = [
    ("while @ == 1", "dafny-bodyless-loop"),
    ("while x > 0\n    invariant @ == 1", "dafny-bodyless-loop"),
    ("while x > 0\n    decreases @", "dafny-bodyless-loop"),
    ("for i := @ to 3", "dafny-bodyless-loop"),
    ("for i := 0 to @", "dafny-bodyless-loop"),
    ("for i := @; 0 to 3", "dafny-bodyless-loop"),
    ("for i := 0 to @; 3", "dafny-bodyless-loop"),
    ("while @; x > 0", "dafny-bodyless-loop"),
    ("forall i: int | @ == i\n    ensures false", "dafny-bodyless-forall"),
    ("forall i: int\n    ensures @ == i", "dafny-bodyless-forall"),
]


@pytest.mark.parametrize(("header", "rule"), LABELED_STATEMENTS)
@pytest.mark.parametrize("call", LABELED_CALLS)
def test_labeled_call_in_every_statement_header(header: str, rule: str, call: str) -> None:
    head = f"method M() {{\n  {header.replace('@', call)}"
    assert missing_bodies(f"{head}\n  {{ K(); }}\n}}\n") == [], head
    assert missing_bodies(f"{head} {{ }}\n  K();\n}}\n") == [], head
    assert missing_bodies(f"{head}\n}}\n") == [(rule, 2)], head
    assert missing_bodies(f"{head}\n  K();\n}}\n") == [(rule, 2)], head
    for block in EXPRESSION_BLOCKS:
        assert missing_bodies(f"{head} {block}\n}}\n") == [(rule, 2)], (head, block)


def test_labeled_sweep_only_grows() -> None:
    cases = len(LABELED_CALLS) * len(RECEIVER_HEADERS) * len(EXPRESSION_BLOCKS) * 5
    assert cases >= LABELED_SWEEP_MINIMUM
    assert len(LABELED_STATEMENTS) >= 10


def test_reviewed_valid_is_not_a_loophole() -> None:
    # Moving an entry here is a review decision, so the list cannot grow
    # without this bound being raised in the same reviewed change.
    assert len(REVIEWED_VALID) == REVIEWED_VALID_MAXIMUM


@pytest.mark.parametrize(
    ("source", "allowed", "expected"),
    [pytest.param(*entry[1:], id=entry[0]) for entry in REPORTED],
)
def test_reported_reproduction(source: str, allowed: tuple[str, ...], expected: Hits) -> None:
    assert scan(source, allowed) == expected


def test_reported_audit_unavailable(tmp_path: Path) -> None:
    # Round 1: a requested solver audit that cannot run must be reported.
    (tmp_path / "shadow-stack.toml").write_text(
        "[vacuity]\ndafny_audit=true\nrequire_spec_headers=false"
    )
    (tmp_path / "specs").mkdir()
    (tmp_path / "specs/bad.dfy").write_text("\nassume false;")
    config = load_config(tmp_path).vacuity
    with patch("shadow_stack.vacuity.shutil.which", return_value=None):
        found = [(f.rule, f.line) for f in run_vacuity_check(tmp_path, config)]
    assert found == [("dafny-assume-false", 2), ("dafny-audit-unavailable", 1)]


def test_reported_lock_only_grows() -> None:
    assert len(REPORTED) >= REPORTED_MINIMUM
    assert len({entry[0] for entry in REPORTED}) == len(REPORTED)
    assert len({entry[1:3] for entry in REPORTED}) == len(REPORTED)
    for prefix in ["r1", "r2", "r3", "r4", "r5", "r6"]:
        hits = [entry[3] for entry in REPORTED if entry[0].startswith(prefix)]
        # Every round holds a bypass. Rounds with a false positive hold it too.
        assert any(hits)
    assert sum(not entry[3] for entry in REPORTED) >= 25
    # Round 7 holds its bypasses and its false positives.
    later = [entry[3] for entry in REPORTED if entry[0].startswith("r7")]
    # One round 7 bypass was decided to be valid Dafny with a real body and is
    # recorded in REVIEWED_VALID. It still counts here, so the bound is kept.
    reviewed = sum(entry[0].startswith("r7") for entry in REVIEWED_VALID)
    assert sum(bool(hits) for hits in later) + reviewed >= 18
    assert sum(not hits for hits in later) - reviewed >= 7
    # Round 9 holds its bypasses and its false positives.
    latest = [entry[3] for entry in REPORTED if entry[0].startswith("r9")]
    assert sum(any(rule.startswith("dafny-bodyless") for rule, _ in hits) for hits in latest) >= 20
    assert sum(not hits for hits in latest) >= 11
    # Round 10 holds its bypasses and its false positives.
    newest = [entry[3] for entry in REPORTED if entry[0].startswith("r10")]
    assert sum(any(rule.startswith("dafny-bodyless") for rule, _ in hits) for hits in newest) >= 12
    assert sum(not hits for hits in newest) >= 9


# Frozen copy of the corpus. Every source built from these lists by the
# families below was reported as a missing body when the lock was written.
BODYLESS = [
    "lemma L() ensures 1 == 2",
    "twostate lemma L()",
    "greatest lemma L()",
    "least lemma L()",
    "ghost method M()",
    "method M() ensures false",
    "function F(): int ensures F() == 0",
    "predicate P() ensures P()",
    "lemma {:induction false} L() requires x in {1,2}",
    "lemma L() ensures ({1} + {2}) == {1,2}",
    "lemma L() ensures |{1}| == 0",
    "lemma L() ensures match b { case true => false case false => true }",
    "lemma L() ensures map[0 := {1}] == map[0 := {1}]",
    "lemma L() ensures forall x {:trigger f(x)} :: f(x) in {x}",
    "lemma L() requires (set i | 0 <= i < 3 :: i) == {0,1,2}",
]
BODYLESS_DISPLAYS = [
    "lemma Bad()\n  ensures false\n  ensures iset{} == iset{}\n",
    "lemma Bad(x: int)\n  requires x in iset{x}\n  ensures false\n",
    "twostate lemma T() ensures false ensures iset{} == iset{}\n",
    "lemma L() ensures false ensures multiset{1} == multiset{1}",
    "lemma L() ensures false ensures set{1} == set{1}",
    "lemma L() ensures false ensures map[1 := {}] == map[1 := {}]",
    "lemma L() ensures false ensures imap[1 := {}] == imap[1 := {}]",
    "lemma L() ensures false ensures seq(2, i => {i}) == [{0}, {1}]",
    "lemma L() ensures false ensures (x => {x})(1) == {1}",
    "lemma L() ensures var y := iset{}; y != iset{}",
]
TAILS = [
    "ensures a.Length < 1 || s > {}",
    "ensures x as real < 1.0 || s > {}",
    "ensures s == iset{}",
    "ensures |{1}| == 1",
    "ensures forall y :: y == y",
    "ensures x is C<int>",
    "ensures map[1 := 2] == map[]",
    "ensures x is C<D<int>> && s >= {}",
    "ensures a <==> s != {}",
    "ensures b ==> s <= {}",
    "ensures s !in {{}}",
    "ensures |set y | y in s| > |{}|",
    "ensures if b then {} else {1}",
    "ensures match b { case true => {} case false => {} } == {}",
    "ensures var t := {}; t == {}",
    "ensures s * {} == {} - {}",
    "requires exists y | y in {1} :: y > 0",
    "decreases {}, |{}|",
    "reads {}",
    "modifies {}",
    "requires calc == { 1; 1; } true",
    "requires ghost var x := 1; x == 1",
    "requires var a, b := 1, 2; a < b",
    "requires c.field",
    "requires field > 0",
    "ensures calc ==> { true; { assert 1 == 1; } true; } s == {}",
    "ensures ghost var t := {}; t == {}",
    "ensures var a, b := {}, {1}; a < b",
    "ensures c.field == {}",
    "ensures field > 0 || s > {}",
    "requires if 1 == 1 then K(); true else false",
    "requires (assert true; true)",
    "requires (K(); true)",
    "requires K(); true",
    "requires K(); s == {}",
    "requires K(); var t := {}; K(); t == {}",
    "requires reveal F(); F() == {}",
    "decreases K(); |{}|, (K(); 1)",
    "reads (K(); {})",
    "ensures if b then K(); s == {} else s > {}",
    "ensures if b then assert s == {}; true else if c then K(); false else s > {}",
    "ensures (assert s == {}; s <= {})",
    "ensures (K(); calc { 1; } s == {})",
    "ensures assert s == {}; s <= {}",
    "ensures expect s == {}; reveal F(); true",
    "ensures K(); true",
    "ensures K(); !(s > {})",
]
CLEAN_HEADERS = [
    "lemma L<T'>(x': T')\n requires x' in {x'}\n ensures x' == x'",
    "lemma Sets(s: set<int>)\n requires (set x | x in s :: x) == s\n ensures |s| == |s|",
    "lemma Map() ensures map[0 := {1}] == map[0 := {1}]",
    "function {:opaque} F(): int ensures F() == 1",
    "ghost method G()",
    "twostate lemma T(a: array<int>, s: set<int>)",
    "least lemma P[nat](x: int, s: set<int>)",
    "function F(x: int): int",
    "method M() returns (r: map<int, set<int>>)",
    "class C { static lemma L()",
    "trait T { static lemma L()",
    "trait T { lemma L()",
]
LOOP_HEADERS = [
    "while x < |s|",
    "while |{1}| == 1",
    "while s > {}",
    "while a.Length < 1 || s > {}",
    "while x as real < 1.0",
    "while",
    "for i := 0 to |{1}|",
    "for i: int := |{}| downto 0",
    "for i := 0 to *",
]
FORALL_BOUNDS = [
    "x: int | exists y: int :: y == x",
    "x: int | forall y: int :: y == y",
    "x: int | x !in set y: int | y < 0 :: y",
    "x | x in {1}",
    "x <- {1}",
    "x: C<int>, z: set<int> | z > {}",
]
CALC_AND_LET_CLAUSES = [
    "calc == { 1; 1; } true",
    "calc < { 1; 2; } true",
    "calc <= { 1; 1; } true",
    "calc ==> { true; true; } true",
    "calc <==> { true; true; } true",
    "calc != { 1; 2; } true",
    "calc {:split false} == { 1; 1; } true",
    "calc ==#[k] { 1; 1; } true",
    "calc { 1; { assert 1 == 1; } 1; } true",
    "calc == { 1; == { L(); } 1; <= { assert {} == {}; } 2; } true",
    "ghost var x := 1; x == 1",
    "var x :| x > 0; x > 0",
    "ghost var x :| x in {1}; x == 1",
    "var a, b := 1, 2; a < b",
    "ghost var a, b := {}, {1}; a < b",
    "var x: set<int> := {}; ghost var y := x; y == {}",
    "var x :- F(); x > 0",
]
IDENTIFIERS = [
    "axiom",
    "downto",
    "extern",
    "field",
    "greatest",
    "hide",
    "inductive",
    "least",
    "older",
    "replaceable",
    "to",
]
MEMBER_NAMES = [
    "class",
    "const",
    "function",
    "import",
    "lemma",
    "method",
    "module",
    "predicate",
    "trait",
    "type",
    "var",
]
STATEMENT_EXPRESSIONS = [
    "K(); true",
    "K(); K(); true",
    "assert 1 == 1; true",
    "assert 1 == 1 by { K(); } true",
    "expect 1 == 1; true",
    "reveal F(); true",
    "reveal F(), G(); K(); true",
    "calc { 1; } true",
    "calc == { 1; 1; } K(); true",
    "var x := 1; K(); true",
    "K(); var x := 1; assert x == 1; true",
]
WRAPPERS = [
    "@",
    "(@)",
    "((@))",
    "if 1 == 1 then @ else false",
    "if 1 == 1 then true else @",
    "(if 1 == 1 then @ else false)",
    "if 1 == 1 then (if 2 == 2 then @ else false) else false",
    "if 1 == 1 then if 2 == 2 then @ else false else @",
    "if 1 == 1 then true else if 2 == 2 then @ else @",
    "match 1 { case _ => @ }",
    "var y := (@); y",
    "1 == 1 && (@)",
    "forall j: int :: (@)",
]
MATCHES = [
    "match i { case _ => true }",
    "match i { case 0 => true case _ => false }",
    "match i case _ => true",
    "match i { case _ => match i { case _ => true } }",
    "match i { case _ => if i == 0 then true else false }",
    "match i { case _ => var y := i; y == i }",
    "match i { case _ => K(); true }",
    "(match i { case _ => true })",
    "match (i, i) { case (_, _) => true }",
    "match |{i}| { case _ => true }",
    "match i { }",
]
OPEN_WRAPPERS = [
    "if i == 0 then @ else false",
    "if i == 0 then true else @",
    "if @ then true else false",
    "if i == 0 then (@) else false",
    "if i == 0 then if i == 1 then @ else false else true",
    "if i == 0 then true else if i == 1 then @ else false",
    "var x := if i == 0 then @ else false; x",
    "var x := @; x",
    "var x := if i == 0 then @ else false; var y := x; y",
    "ghost var x := if i == 0 then @ else false; x",
    "if i == 0 then var x := @; x else false",
    "if i == 0 then K(); @ else false",
    "if i == 0 then assert 1 == 1; @ else false",
    "match i { case _ => if i == 0 then @ else false }",
    "match i case _ => if i == 0 then @ else false",
    "var x := match i { case _ => if i == 0 then @ else false }; x",
    "1 == 1 && if i == 0 then @ else false",
    "if i == 0 then @ == true else false",
    "if i == 0 then {i} == {i} && @ else false",
    "if i == 0 then |{i}| == 1 && @ else false",
    "if i == 0 then (set j | j in {i} :: j) == {i} && @ else false",
    "if i == 0 then multiset{i} == multiset{i} && @ else false",
    "if i == 0 then (j => {j})(i) == {i} && @ else false",
    "if i == 0 then calc { 1; } @ else false",
    "if i == 0 then assert 1 == 1 by { K(); } @ else false",
    "var x := if i == 0 then {i} else {}; x == {} || @",
    "if i == 0 then forall j: int :: @ else false",
    "if i == 0 then map[i := {i}] == map[] || @ else false",
]
ENSURES_TAILS = [tail for tail in TAILS if tail.startswith("ensures")]
LOOP_TAILS = [tail.replace("ensures", "invariant") for tail in ENSURES_TAILS]
HELPERS = CALLS


def _close(source: str) -> str:
    return source + " }" * (source.count("{") - source.count("}"))


def _proof(line: int) -> Hits:
    return [("dafny-bodyless-proof", line)]


def _forall(line: int) -> Hits:
    return [("dafny-bodyless-forall", line)]


def _loop(line: int) -> Hits:
    return [("dafny-bodyless-loop", line)]


def _declarations() -> Iterator[Case]:
    for declaration in BODYLESS:
        for end in ["", ";", "\nlemma Good() {}", "\nclass C {}"]:
            yield "\n" + declaration + end, _proof(2)
    for declaration in [*BODYLESS, *BODYLESS_DISPLAYS]:
        for tail in TAILS:
            source = declaration.rstrip() + "\n  " + tail
            for end in ["", ";", "\nlemma Good() { }", "\n\nlemma Use() ensures false { L(); }"]:
                yield source + end, _proof(1)
    for header in CLEAN_HEADERS:
        for tail in TAILS:
            source = header + "\n  " + tail
            required = "lemma" in header or "ghost" in header or "ensures" in source
            abstract = header.startswith("trait") and "static" not in header
            if required and not abstract:
                yield _close(source + "\n"), _proof(1)


def _statements() -> Iterator[Case]:
    for header in LOOP_HEADERS:
        for tail in LOOP_TAILS:
            source = f"method M() {{\n  {header}\n    {tail}"
            for end in ["\n  assert 1 == 2;\n}", "\n  x := {};\n}", "\n  var t := {};\n}", "\n}"]:
                yield source + end, _loop(2)
    for bound in FORALL_BOUNDS:
        for tail in ENSURES_TAILS:
            source = f"lemma L() {{\n  forall {bound}\n    {tail}"
            yield source + ";\n  assert 1 == 2;\n}", _forall(2)
            yield source + "\n}", _forall(2)


def _calc_and_let() -> Iterator[Case]:
    for clause in CALC_AND_LET_CLAUSES:
        for header in ["method Bad()", "lemma Bad()", "function F(): int"]:
            source = f"{header}\n  requires {clause}\n  ensures false\n"
            yield source, _proof(1)
            yield source + "\nlemma Good() { }\n", _proof(1)
        source = f"lemma Bad() {{\n  forall i: int | {clause}\n    ensures false"
        yield source + ";\n}\n", _forall(2)
        yield source + "\n}\n", _forall(2)
        source = f"method M() {{\n  while {clause}\n    invariant false"
        yield source + "\n  assert false;\n}\n", _loop(2)


def _terminated_clauses() -> Iterator[Case]:
    for header in ["function F(c: C): int", "predicate P(c: C)", "ghost function G(c: C): int"]:
        for tail in ["requires true;", "reads c;", "requires true; reads c;"]:
            for ensures in [" ensures false", "\n  ensures false;", " decreases 0; ensures false"]:
                for end in ["\n", "\nlemma Good() { }\n", "\nconst K := 1\n"]:
                    yield f"{header}\n  {tail}{ensures}{end}", _proof(1)


def _identifiers() -> Iterator[Case]:
    for name in IDENTIFIERS:
        for source in [
            f"function F({name}: int): int requires {name} > 0 ensures false\n",
            f"lemma L({name}: int) requires {name} > 0 ensures false\n\nlemma Good() {{ }}\n",
            f"method M({name}: int)\n  requires {name} > 0\n  ensures false\nmethod N() {{ }}\n",
            f"predicate P(c: C) reads c requires c.{name} ensures false\n",
            f"lemma L(c: C) ensures false requires c.{name}\n",
            f"lemma L(c: C) ensures false requires c.{name} > {name}\nconst K := 1\n",
            f"twostate lemma {name}({name}: int) ensures {name} == 0 decreases {name}\n",
        ]:
            yield source, _proof(1)
        for source in [
            f"method M({name}: int) {{\n  forall x: int | x < {name} ensures false;\n}}\n",
            f"method M(c: C) {{\n  forall x: int | x < c.{name} ensures false;\n}}\n",
            f"method M(c: C) {{\n  forall {name}: int | {name} < c.{name}\n    ensures false\n}}\n",
        ]:
            yield source, _forall(2)
        yield (
            f"method M({name}: int) {{\n  while {name} > 0 invariant c.{name} > 0\n}}\n",
            _loop(2),
        )
    for name in MEMBER_NAMES:
        yield f"predicate P(c: C) reads c requires c.{name} ensures false\n", _proof(1)
        yield f"function F(x: int): int requires (c.{name}) > 0 ensures false\n", _proof(1)
        yield f"method M(c: C) {{\n  while c.{name} > 0 invariant false\n}}\n", _loop(2)


def _wrapped(expressions: list[str], wrappers: list[str]) -> list[str]:
    return [wrapper.replace("@", e) for e in expressions for wrapper in wrappers]


def _statement_expressions() -> Iterator[Case]:
    closed_wrappers = [w for w in WRAPPERS if not w.endswith("@")]
    every = [*STATEMENT_EXPRESSIONS, "assume 1 == 1; true"]
    expressions = _wrapped(every, WRAPPERS)
    closed = _wrapped(every, closed_wrappers)
    for expression in expressions:
        for header in ["lemma L()", "method M()", "function F(): int"]:
            for clause in ["requires", "ensures", "decreases"]:
                source = f"{HELPERS}{header}\n  {clause} {expression}\n"
                for end in ["", ";\n", "\nlemma N() { }\n", "\nconst C := 1\n"]:
                    yield source + "  ensures false" + end, _proof(2)
                yield f"{HELPERS}{header}\n  ensures false\n  {clause} {expression}\n", _proof(2)
        source = f"{HELPERS}lemma L() {{\n  forall i: int | {expression}\n    ensures false"
        for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n"]:
            yield source + end, _forall(3)
        for header in ["while @", "for i := 0 to @", "for i := @ downto 0"]:
            guard = f"(if {expression} then 1 else 0)" if header.startswith("for") else expression
            source = f"{HELPERS}method M() {{\n  {header.replace('@', guard)}\n    invariant 1 == 1"
            for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
                yield source + end, _loop(3)
    for expression in closed:
        source = f"{HELPERS}lemma L() {{\n  forall i: int | i > 0\n    ensures {expression}"
        for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
            yield source + end, _forall(3)
        for clause in ["invariant", "decreases"]:
            source = f"{HELPERS}method M() {{\n  while 1 == 1\n    {clause} {expression}"
            for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
                yield source + end, _loop(3)


def _braced_expressions() -> Iterator[Case]:
    for expression in sorted(set(_wrapped(MATCHES, OPEN_WRAPPERS))):
        for header in ["lemma L(i: int)", "method M(i: int)", "function F(i: int): int"]:
            for clause in ["requires", "ensures", "decreases"]:
                source = f"{HELPERS}{header}\n  {clause} {expression}\n"
                for end in ["", ";\n", "\nlemma N() { }\n", "\nconst C := 1\n"]:
                    yield source + "  ensures false" + end, _proof(2)
                yield f"{HELPERS}{header}\n  ensures false\n  {clause} {expression}\n", _proof(2)
        source = f"{HELPERS}lemma L() {{\n  forall i: int | {expression}\n    ensures false"
        for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n"]:
            yield source + end, _forall(3)
        source = f"{HELPERS}lemma L() {{\n  forall i: int | i > 0\n    ensures {expression}"
        for end in ["\n}\n", ";\n}\n", ";\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
            yield source + end, _forall(3)
        for header in ["while @", "for j := 0 to (if @ then 1 else 0)"]:
            guard = header.replace("@", expression)
            source = f"{HELPERS}method M(i: int) {{\n  {guard}\n    invariant 1 == 1"
            for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
                yield source + end, _loop(3)
        for clause in ["invariant", "decreases"]:
            source = f"{HELPERS}method M(i: int) {{\n  while 1 == 1\n    {clause} {expression}"
            for end in ["\n}\n", "\n  assert 1 == 2;\n}\n", "\n  K();\n}\n"]:
                yield source + end, _loop(3)


# Family -> its cases, how many it holds and their digest. Frozen: new cases go
# to LATER_NEGATIVES, never into a family.
FAMILIES: dict[str, tuple[Callable[[], Iterator[Case]], int, str]] = {
    "declarations": (
        _declarations,
        5241,
        "d5d857cf9b2d415ec3c4103e5ae3aedcea55f072e31075977d10cdabd1f15b1f",
    ),
    "statements": (
        _statements,
        1392,
        "566ca5e30b5acf4db66185ad973dd39ca693a3e93d3959e1c839b95e310a264d",
    ),
    "calc-and-let": (
        _calc_and_let,
        153,
        "0676d22c2b74323d71608f05deb2adc2338438807e48d816e8b36a94ba531c0b",
    ),
    "terminated-clauses": (
        _terminated_clauses,
        81,
        "2dea1f45bfe9f2e04b3826da8bea45b5f7bcdc49f99717734293b708e14c7c25",
    ),
    "identifiers": (
        _identifiers,
        154,
        "a9f6fcb673f7c859fa0667cbf72ed964ff693dbe5d29e8e0e8e142515d32ab1a",
    ),
    "statement-expressions": (
        _statement_expressions,
        9972,
        "872be714652512436dc0d47326a77d31ce335d4accb0bf7b1d530bdbfda3f28a",
    ),
    "braced-expressions": (
        _braced_expressions,
        19648,
        "cafc74c3b2eb95903bbe6718d78ca1a88eecae30cf4877d93675276dcdb3b734",
    ),
}
FROZEN_FAMILY_CASES = 36641


# Sources that no family builds, with their exact findings. Frozen.
SINGLE_NEGATIVES: list[tuple[str, tuple[str, ...], Hits]] = [
    ("abstract module M {\n lemma L()\n}", (), [("dafny-bodyless-proof", 2)]),
    (
        "class C { var x: int\n  constructor() ensures x == 1 && false\n}",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "class C { var x: int\n  function F(): int reads this; ensures false\n  var y: int\n}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "function F(): int\n  requires true;\n  ensures false;\n\nlemma Good() { }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    ("function F(): int ensures false reads f.reads", (), [("dafny-bodyless-proof", 1)]),
    ("function F(): int requires true; ensures false\n", (), [("dafny-bodyless-proof", 1)]),
    ("function F(): int requires true; ensures false;\n", (), [("dafny-bodyless-proof", 1)]),
    (
        "function F(): int { 1 } by method {\n  forall x | P(x) :: Q(x)\n    ensures false;\n}",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "function F(): int { 1 } by method {\n  forall x: int | exists y: int :: y == x ensures false;\n  return 1;\n}",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "function F(field: int): int requires field > 0 ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    ("ghost method M() requires true;\n", (), [("dafny-bodyless-proof", 1)]),
    ("iterator I() yields (x: int) yield ensures false", (), [("dafny-bodyless-proof", 1)]),
    (
        "lemma Bad()\n  ensures false\n  ensures iset{} == iset{}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma Bad() ensures false {\n  forall x: int | exists y: int :: y == x\n    ensures false;\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma Bad() ensures false {\n  forall x: int | forall y: int :: y == y\n    ensures false;\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma Bad() ensures false {\n  forall x: int | x !in set y: int | y < 0 :: y\n    ensures false;\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma Bad() ensures false {\n  forall x: int | |set y: int | y > x| > 0\n    ensures false;\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma Bad() {\n  forall i: int | calc == { 1; 1; } true\n    ensures false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma Bad(a: array<int>, s: set<int>)\n  ensures false\n  ensures a.Length < 1 || s > {}\n\nlemma Use() ensures false { Bad(new int[0], {}); }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma Bad(x: int)\n  requires x in iset{x}\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma Bad(x: int, s: set<int>)\n  ensures false\n  ensures x as real < 1.0 || s > {}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma K() {}\nlemma L() {\n  forall i: int | if i == 0 then K(); true else false\n    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 3)],
    ),
    (
        "lemma L()\n  ensures false\n  requires if 1 == 1 then K(); true\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L()\n  requires if 1 == 1 then K(); true\n  ensures false\n{ }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    ("lemma L() ensures 0x1F < 1 || s > {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures F<int>(1) < 2 || s > {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures a <==> s >= {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures a ==> {} == {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures false decreases x as T<A, B> {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures false ensures (x => {x})(1) == {1}", (), [("dafny-bodyless-proof", 1)]),
    (
        "lemma L() ensures false ensures imap[1 := {}] == imap[1 := {}]",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L() ensures false ensures iset{} == iset{}\nlemma Next() {}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L() ensures false ensures map[1 := {}] == map[1 := {}]",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L() ensures false ensures multiset{1} == multiset{1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L() ensures false ensures seq(2, i => {i}) == [{0}, {1}]",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    ("lemma L() ensures false ensures set{1} == set{1}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures false {\n  while true invariant true\n}", (), [("dafny-bodyless-loop", 2)]),
    ("lemma L() ensures if a then {} else {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures s !in {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures s == t {} == {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures var y := iset{}; y != iset{}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures x is C<int> && s > {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() ensures |s| < 1 || s > {}", (), [("dafny-bodyless-proof", 1)]),
    ("lemma L() requires true; ensures false;\n", (), [("dafny-bodyless-proof", 1)]),
    (
        "lemma L() {\n  forall i: int | P(i)\n    ensures false;\n  K();\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma L() {\n  forall i: int | i > 0\n    ensures false;\n  { K(); }\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma L() {\n  forall i: int | var x := a b; var y := x; y\n    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma L() {\n  forall i: int | var x := a b; x\n    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma L() {\n  forall i: int | var x := if a then b c else d; x\n    ensures false;\n  assert 1 == 2;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma L() {\n  forall i: int | var x := if i == 0 then match i { case _ => true } else false; x\n    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma L(b: bool)\n  ensures if b then match b { case true => true case false => false } else true\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L(i: int)\n  requires a b\n  ensures false\n  ensures match i { case _ => true }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    ("lemma L(x: T, s: set<int>) ensures x as T < y || s > {}", (), [("dafny-bodyless-proof", 1)]),
    ("method Bad()\n  requires a b\n  ensures false\n", (), [("dafny-bodyless-proof", 1)]),
    ("method Bad()\n  requires a b\n  ensures false\n{ }\n", (), [("dafny-bodyless-proof", 1)]),
    (
        "method Bad()\n  requires calc == { 1; 1; } true\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "method Bad()\n  requires ghost var x := 1; x == 1\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "method M() {\n  for i := 0 to |{1}| invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  for i := 9 downto |{1}| invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  forall x: int | x > 0 ensures x < 0;\n  assert false;\n}",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "method M() {\n  label L: forall x | P(x) :: Q(x)\n    ensures false;\n}",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "method M() {\n  while 1 == 1\n    invariant K();\n  { assert 1 == 2; }\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  while 1 == 1\n    invariant K(); P()\n  { }\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  while a.Length < 1 || s > {} invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  while x < |s| invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  while x in {} invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  while |{1}| == 1 invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    ("method M() {\n for i := 0 to 10 invariant i >= 0\n}", (), [("dafny-bodyless-loop", 2)]),
    (
        "method M(c: C) {\n  forall x: int | x < c.method ensures false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "method M(field: int) {\n  forall x: int | x < field ensures false;\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "method M(field: int) {\n  while field > 0 invariant false\n  assert false;\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "predicate P(c: C) reads c requires c.field ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    ("predicate P(c: C) reads c; ensures false\n", (), [("dafny-bodyless-proof", 1)]),
    (
        "replaceable module M {\n lemma L()\n}",
        (),
        [("dafny-replaceable-module", 1), ("dafny-bodyless-proof", 2)],
    ),
    ("trait T { ghost static method Bad() ensures false }", (), [("dafny-bodyless-proof", 1)]),
    (
        "trait T { method M() ensures false }\nclass C { method M() ensures false }",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    ("trait T { method M() {\n while true invariant true } }", (), [("dafny-bodyless-loop", 2)]),
    ("trait T { static function F(): int ensures false }", (), [("dafny-bodyless-proof", 1)]),
    ("trait T { static ghost method Bad() }", (), [("dafny-bodyless-proof", 1)]),
    ("trait T { static lemma Bad() ensures false }", (), [("dafny-bodyless-proof", 1)]),
    (
        "twostate lemma T() ensures false ensures iset{} == iset{}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A {\n  lemma L ...\n    ensures false\n  lemma N() { }\n}",
        ("A",),
        [("dafny-bodyless-proof", 7)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { function F ... ensures false }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { ghost method M ... }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { lemma L ...\n}\nlemma N() { }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { lemma L ... ensures ... { } }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { lemma L ... ensures false }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { lemma L ... }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { lemma L() ensures false ... { } }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { lemma L() ensures false requires ... { } }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { method M ... ensures false }",
        ("A",),
        [("dafny-bodyless-proof", 6)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { method M ... {\n  ...;\n  assume false;\n  ...;\n  while ...\n    invariant false\n  assert ...;\n  forall i: int | i > 0\n    ensures false;\n  ...;\n} }",
        ("A",),
        [("dafny-assume-false", 8), ("dafny-bodyless-loop", 10), ("dafny-bodyless-forall", 13)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { method M ... {\n  while ... invariant 1 == 1\n  ...;\n} }",
        ("A",),
        [("dafny-bodyless-loop", 7)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { method M ... { ...; }\n  lemma N()\n    ensures false\n}",
        ("A",),
        [("dafny-bodyless-proof", 7)],
    ),
    (
        "abstract module A {\n  lemma L() ensures 1 == 1\n  method M()\n  function F(): int\n}\nmodule B refines A { method M ... { ...; } }\nlemma N() ensures false",
        ("A",),
        [("dafny-bodyless-proof", 7)],
    ),
    (
        "abstract module A { lemma L() ensures 1 == 1 }\nmodule B refines A { lemma L ... ensures false }",
        ("A",),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "abstract module API {\n        lemma L()\n        @Axiom lemma A()\n        module Inner { lemma B() }\n    }\n    abstract module Other { lemma C() }\n    module API { lemma D() }\n    lemma E()\n    abstract module API.Other { lemma F() }",
        ("API",),
        [
            ("dafny-axiom", 3),
            ("dafny-bodyless-proof", 4),
            ("dafny-bodyless-proof", 6),
            ("dafny-bodyless-proof", 7),
            ("dafny-bodyless-proof", 8),
            ("dafny-bodyless-proof", 9),
        ],
    ),
]
SINGLE_NEGATIVES_COUNT = 97
# Flagged sources added after the lock was written. Append only.
LATER_NEGATIVES: list[tuple[str, tuple[str, ...], Hits]] = [
    (
        "lemma L() {\n"
        "  forall i: int | if i == 0 then match i { case _ => true }\n"
        "    else var f := (x: int) requires x >= 0 => x; f(1) == 1\n"
        "    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma L() {\n"
        "  forall i: int | if i == 0 then match i { case _ => true }\n"
        "    else var f := (x: int) reads {} => {x}; f(1) == {1}\n"
        "    ensures false\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    # Found by the grammar fuzz test: a display as a loop guard is not a body.
    ("method M() {\n  while {}\n    invariant 1 == 1\n}\n", (), [("dafny-bodyless-loop", 2)]),
    (
        "method M() {\n  while {1} == {1}\n    invariant 1 == 1\n  K();\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    # Round 7 bypasses.
    (
        "method M(ghost g: int, x: int)\n  requires if y :| y > x then true else true\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "function F(ghost g: int): int\n  requires if y :| y > 0 then true else true\n  ensures F(g) == 0 && false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "class C {\n  constructor (ghost g: int)\n    requires var f := y requires y > 0 => y; f(1) == 1\n    ensures false\n}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "method M() returns (ghost r: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "method M() returns (ghost r: int) requires if 1 == 1 then true ensures false { }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "predicate P(ghost x: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "predicate P(ghost x: int) requires if 1 == 1 then true ensures false { true }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "iterator I(ghost x: int) yields (y: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "iterator I(x: int) yields (ghost y: int) requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "function F(ghost x: int): int requires if 1 == 1 then true ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "class C {\n  constructor (ghost x: int) requires if 1 == 1 then true ensures false\n}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "method M(ghost x: int)\n  requires var s := set i: int | 0 <= i < 3; x in s\n  ensures false\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma K() {}\nlemma L()\n  ensures false\n  decreases K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "lemma K() {}\nlemma L()\n  ensures false\n  decreases K(); {1}\nlemma N() {}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "lemma K() {}\nlemma L()\n  ensures false\n  decreases K(); K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "lemma K() {}\nfunction F(): int\n  ensures false\n  decreases 1, K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    # Review decision, round 9: the method with `modifies K(); {}` that was
    # pinned here is recorded in REVIEWED_VALID.
    (
        "method M()\n  requires if 1 == 1 then K(); true\n{ }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    # Round 9.
    (
        "datatype D = D(i: int) {\n  lemma K() {}\n}\nlemma L(d: D)\n  ensures false\n  decreases d.(i := 1).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 4)],
    ),
    (
        "datatype D = D(i: int) {\n  lemma K() {}\n}\nlemma L(d: D)\n  ensures false\n  decreases d.(i := 1).K(); {1}\nlemma N() {}\n",
        (),
        [("dafny-bodyless-proof", 4)],
    ),
    (
        "lemma L(x: C)\n  ensures false\n  decreases old(x).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L(a: seq<C>)\n  ensures false\n  decreases a[0].K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L(e: C)\n  ensures false\n  decreases (e).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L(x: int)\n  ensures false\n  decreases F(x).K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "class C {\n  lemma L()\n    ensures false\n    decreases this.K(); {1}\n}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "lemma L(x: D)\n  ensures false\n  decreases x.(f := 1).g.K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L(x: D)\n  ensures false\n  decreases x.K<int, bool>(1); {1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma K() {}\nmethod M()\n  ensures false\n  modifies K(); {1}\n",
        (),
        [("dafny-bodyless-proof", 2)],
    ),
    (
        "lemma L()\n  ensures false\n{1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "ghost method M(x: int)\n  ensures false\n{x, 1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L()\n  ensures false\n  decreases 1; {set z | P(z)}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L()\n  ensures false\n{K(); 1}\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "method M() {\n  while i < 10\n    decreases 10 - i;\n  {1}\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "method M() {\n  for i := 0 to 3 {x}\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "lemma L() {\n  forall i: int ensures false {1}\n}\n",
        (),
        [("dafny-bodyless-forall", 2)],
    ),
    (
        "lemma K() {}\nmethod M() {\n  for i := K(); 3 to 8\n}\n",
        (),
        [("dafny-bodyless-loop", 3)],
    ),
    (
        "method M()\n  requires Valid();\n  modifies Repr;\n  ensures Valid();\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "function F(): int\n  ensures Valid(); { 1 }\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    # Round 10.
    (
        "lemma L() ensures false decreases K(); {" + "(" * 250 + "1" + ")" * 250 + "}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "function F(): int ensures false decreases K@L(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L() ensures false decreases K@L(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "function F(): int ensures false decreases a.K@L(x); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "function F(): int ensures false decreases K<int>@L(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "function F(): int ensures false decreases old@L(x).K(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "predicate P() ensures false requires fresh@L(x).K(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "predicate P() ensures false requires unchanged@L(x).K(); {1}",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "twostate lemma L()\n  ensures false\n  decreases K@L()\n",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "method M() {\n  while x > 0\n    invariant K@L(); { }\n}\n",
        (),
        [("dafny-bodyless-loop", 2)],
    ),
    (
        "lemma L(b: bool) ensures false { 1; match b { case true => {} case false => {} } }",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
    (
        "lemma L(b: bool) ensures false { assert true; match b { case true => {1} case false => {} } }",
        (),
        [("dafny-bodyless-proof", 1)],
    ),
]
# The number of later entries when the lock was last extended. It never decreases.
# One round 7 entry moved to REVIEWED_VALID in round 9, when 20 were added.
# Round 10 added 12.
LATER_NEGATIVES_MINIMUM = 53


def _digest(cases: list[Case]) -> str:
    return hashlib.sha256(json.dumps(sorted(cases)).encode()).hexdigest()


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_frozen_negative_stays_flagged(family: str) -> None:
    build, count, digest = FAMILIES[family]
    cases = list(build())
    # The frozen list itself is unchanged, to the byte.
    assert len(cases) == count
    assert _digest(cases) == digest
    cleared = [source for source, _expected in cases if not missing_bodies(source)]
    assert not cleared, f"{len(cleared)} flagged sources became clean, first: {cleared[0]!r}"
    moved = [source for source, expected in cases if missing_bodies(source) != expected]
    assert not moved, f"{len(moved)} findings changed, first: {moved[0]!r}"


@pytest.mark.parametrize(("source", "allowed", "expected"), SINGLE_NEGATIVES + LATER_NEGATIVES)
def test_single_negative_stays_flagged(
    source: str, allowed: tuple[str, ...], expected: Hits
) -> None:
    assert expected
    assert scan(source, allowed) == expected


def test_frozen_lock_only_grows() -> None:
    assert len(SINGLE_NEGATIVES) == SINGLE_NEGATIVES_COUNT
    assert sum(count for _build, count, _digest in FAMILIES.values()) == FROZEN_FAMILY_CASES
    # Every bypass in the reported lock is a frozen negative as well.
    assert len(LATER_NEGATIVES) >= LATER_NEGATIVES_MINIMUM
    negatives = SINGLE_NEGATIVES + LATER_NEGATIVES
    frozen = {(source, allowed) for source, allowed, _expected in negatives}
    for name, source, allowed, expected in REPORTED:
        if any(rule.startswith("dafny-bodyless") for rule, _line in expected):
            assert (source, allowed) in frozen, name
