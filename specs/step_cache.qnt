// covered_files: src/shadow_stack/cache.py
// last_checked_digest: 88823873ff975e23ff8afb0ea01818895144fead632937e8315751936c18ecca
//
// Formal model of the content-addressed step cache: StepCache.put / StepCache.get
// (head table plus append-only ledger) keyed by fingerprint over a
// gate's inputs and execution context (tools/platform, env, locks, deps, policy, resources).
//
// Verify with:
//   quint run --invariant=inv --max-samples=300 --max-steps=20 specs/step_cache.qnt
// Regenerate the replayed trace with:
//   quint run --invariant=inv --max-samples=300 --max-steps=60 --seed=4 --mbt --out-itf=specs/traces/step_cache.itf.json specs/step_cache.qnt
//
// The cache key is modelled as the gate name plus the content of every file its
// input globs match plus ctx (absent files included), which is exactly the information
// the real SHA-256 digest is computed from. The replay adapter checks that the
// real digest is a bijection of this abstract key.
//
// Scope: this models one process using the cache. Concurrent writers and
// direct edits to the SQLite file are outside the model.

module step_cache {
  // (gate, content of src/a.py, content of src/b.py, execution context)
  type Key = (str, str, str, int)
  type Row = { seq: int, runId: int, key: Key }

  pure val ABSENT = "ABSENT"
  pure val CONTENTS = Set("v1", "v2")
  pure val INPUT_PATHS = Set("src/a.py", "src/b.py")
  // Matched by no gate's input globs: editing it must not change any key.
  pure val UNWATCHED_PATHS = Set("README.md")
  pure val PATHS = INPUT_PATHS.union(UNWATCHED_PATHS)
  pure val GATE_NAMES = Set("lint", "test")
  pure val VERDICTS = Set("PASSED", "FAILED", "INFRA_FAIL")
  pure val NO_RUN = -1

  // Workspace: path -> content id (ABSENT when the file does not exist).
  var ctx: int
  var lastWaived: bool
  var lastStatus: str
  var files: str -> str

  // Cache state.
  var headRows: Key -> int
  var ledger: List[Row]
  var nextRun: int

  // Observation of the most recent call.
  var lastOp: str
  var lastPath: str
  var lastGate: str
  var lastVerdict: str
  var lastOk: bool
  var lastTreeClean: bool
  var lastAccepted: bool
  var lastHit: bool
  var lastHitRun: int

  // Ghost history used only by the invariants.
  var passedKeys: Set[Key]
  // What actually passed, recorded independently of how keys are derived: the
  // gate plus a full snapshot of every declared input file at that moment.
  var passedSnapshots: Set[(str, str -> str, int)]
  var putCalls: int
  var acceptedPuts: int
  var prevLedger: List[Row]
  var prevKeys: Set[Key]

  pure def keyOf(gate: str, fs: str -> str, context: int): Key = (gate, fs.get("src/a.py"), fs.get("src/b.py"), context)

  // Independent statement of "the inputs": the workspace restricted to the
  // declared input paths. Deliberately not defined in terms of keyOf.
  pure def inputView(fs: str -> str): str -> str = INPUT_PATHS.mapBy(p => fs.get(p))

  pure def isPrefix(shorter: List[Row], longer: List[Row]): bool =
    if (shorter.length() > longer.length()) false
    else shorter.indices().forall(i => shorter[i] == longer[i])

  pure def latestRun(rows: List[Row], k: Key): int =
    rows.foldl(NO_RUN, (acc, r) => if (r.key == k) r.runId else acc)

  action init: bool = all {
    ctx' = 0, lastWaived' = false, lastStatus' = "",
    files' = PATHS.mapBy(p => if (p == "src/a.py") "v1" else ABSENT),
    headRows' = Map(),
    ledger' = [],
    nextRun' = 0,
    lastOp' = "init",
    lastPath' = "",
    lastGate' = "",
    lastVerdict' = "",
    lastOk' = false,
    lastTreeClean' = false,
    lastAccepted' = false,
    lastHit' = false,
    lastHitRun' = NO_RUN,
    passedKeys' = Set(),
    passedSnapshots' = Set(),
    putCalls' = 0,
    acceptedPuts' = 0,
    prevLedger' = [],
    prevKeys' = Set(),
  }

  // Create, modify, or delete one workspace file. The cache is untouched.
  action writeFile(path: str, content: str): bool = all {
    files.get(path) != content,
    ctx' = ctx, lastWaived' = false, lastStatus' = "",
    files' = files.set(path, content),
    headRows' = headRows,
    ledger' = ledger,
    nextRun' = nextRun,
    lastOp' = "write",
    lastPath' = path,
    lastGate' = "",
    lastVerdict' = "",
    lastOk' = false,
    lastTreeClean' = false,
    lastAccepted' = false,
    lastHit' = false,
    lastHitRun' = NO_RUN,
    passedKeys' = passedKeys,
    passedSnapshots' = passedSnapshots,
    putCalls' = putCalls,
    acceptedPuts' = acceptedPuts,
    prevLedger' = ledger,
    prevKeys' = headRows.keys(),
  }

  action changeContext: bool = all {
    ctx' = (ctx + 1) % 4, lastWaived' = false, lastStatus' = "",
    files' = files,
    headRows' = headRows,
    ledger' = ledger,
    nextRun' = nextRun,
    lastOp' = "context",
    lastPath' = "",
    lastGate' = "",
    lastVerdict' = "",
    lastOk' = false,
    lastTreeClean' = false,
    lastAccepted' = false,
    lastHit' = false,
    lastHitRun' = NO_RUN,
    passedKeys' = passedKeys,
    passedSnapshots' = passedSnapshots,
    putCalls' = putCalls,
    acceptedPuts' = acceptedPuts,
    prevLedger' = ledger,
    prevKeys' = headRows.keys(),
  }

  // A gate finished on the current workspace and its receipt is offered to the cache.
  action putReceipt(gate: str, verdict: str, ok: bool, treeClean: bool, waived: bool, status: str): bool = {
    val accepted = verdict == "PASSED" and ok and treeClean and not(waived) and status == "PASSED"
    val k = keyOf(gate, files, ctx)
    all {
      ctx' = ctx, lastWaived' = waived, lastStatus' = status,
      files' = files,
      headRows' = if (accepted) headRows.put(k, nextRun) else headRows,
      ledger' = if (accepted) ledger.append({ seq: ledger.length() + 1, runId: nextRun, key: k }) else ledger,
      nextRun' = nextRun + 1,
      lastOp' = "put",
      lastPath' = "",
      lastGate' = gate,
      lastVerdict' = verdict,
      lastOk' = ok,
      lastTreeClean' = treeClean,
      lastAccepted' = accepted,
      lastHit' = false,
      lastHitRun' = NO_RUN,
      passedKeys' = if (accepted) passedKeys.union(Set(k)) else passedKeys,
      passedSnapshots' =
        if (accepted) passedSnapshots.union(Set((gate, inputView(files), ctx))) else passedSnapshots,
      putCalls' = putCalls + 1,
      acceptedPuts' = if (accepted) acceptedPuts + 1 else acceptedPuts,
      prevLedger' = ledger,
      prevKeys' = headRows.keys(),
    }
  }

  // The runner asks whether the gate can be skipped on the current workspace.
  action lookup(gate: str): bool = {
    val k = keyOf(gate, files, ctx)
    val hit = headRows.keys().contains(k)
    all {
      ctx' = ctx, lastWaived' = false, lastStatus' = "",
      files' = files,
      headRows' = headRows,
      ledger' = ledger,
      nextRun' = nextRun,
      lastOp' = "get",
      lastPath' = "",
      lastGate' = gate,
      lastVerdict' = "",
      lastOk' = false,
      lastTreeClean' = false,
      lastAccepted' = false,
      lastHit' = hit,
      lastHitRun' = if (hit) headRows.get(k) else NO_RUN,
      passedKeys' = passedKeys,
      passedSnapshots' = passedSnapshots,
      putCalls' = putCalls,
      acceptedPuts' = acceptedPuts,
      prevLedger' = ledger,
      prevKeys' = headRows.keys(),
    }
  }

  action step: bool = {
    nondet path = PATHS.oneOf()
    nondet content = CONTENTS.union(Set(ABSENT)).oneOf()
    nondet gate = GATE_NAMES.oneOf()
    nondet verdict = VERDICTS.oneOf()
    nondet ok = Set(true, false).oneOf()
    nondet treeClean = Set(true, false).oneOf()
    // Bias receipts toward the accepted shape so the cache actually fills up.
    nondet clean = 0.to(3).oneOf()
    any {
      writeFile(path, content),
      changeContext,
      putReceipt(gate, verdict, ok, treeClean, false, "PASSED"),
      putReceipt(gate, "PASSED", true, true, true, "WAIVED"),
      putReceipt(gate, "PASSED", true, clean > 0, false, "PASSED"),
      lookup(gate),
    }
  }

  // --- Safety invariants -------------------------------------------------

  // Only a PASSED, ok, clean-tree receipt is ever accepted. A receipt that
  // claims ok with a non-passing verdict, or PASSED with ok unset, is refused.
  val neverCachesBadInv = lastAccepted implies and {
    lastOp == "put",
    lastVerdict == "PASSED",
    not(lastWaived), lastStatus == "PASSED",
    lastOk,
    lastTreeClean,
  }

  // Rejected receipts leave no trace: every ledger row is an accepted put, and
  // nothing else ever adds one.
  val ledgerCountInv = and {
    ledger.length() == acceptedPuts,
    acceptedPuts <= putCalls,
    (lastOp == "put" and not(lastAccepted)) implies and {
      ledger == prevLedger,
      headRows.keys() == prevKeys,
    },
  }

  // Append-only: one step never rewrites or drops history, grows it by at most
  // one row, and sequence numbers are dense and increasing.
  val appendOnlyInv = and {
    isPrefix(prevLedger, ledger),
    ledger.length() <= prevLedger.length() + 1,
    ledger.indices().forall(i => ledger[i].seq == i + 1),
    ledger.indices().forall(i => ledger.indices().forall(j => i < j implies ledger[i].runId < ledger[j].runId)),
    prevKeys.subseteq(headRows.keys()),
  }

  // The head table is exactly the latest ledger row per key.
  val headMatchesLedgerInv = and {
    headRows.keys() == ledger.indices().map(i => ledger[i].key),
    headRows.keys().forall(k => headRows.get(k) == latestRun(ledger, k)),
    headRows.keys() == passedKeys,
  }

  // Invalidation: a lookup hits only if this exact gate previously passed on
  // exactly this input content and execution context, and always hits when it did. Any edit to a
  // matched file (create, modify, delete) therefore misses until that content
  // passes, while edits to unmatched files never cause a miss.
  //
  // This is stated over passedSnapshots (gate + full input snapshot + ctx), not over
  // keys, so a key derivation that ignores an input file or the gate name
  // violates it instead of agreeing with itself.
  val invalidationInv = lastOp == "get" implies and {
    lastHit iff passedSnapshots.contains((lastGate, inputView(files), ctx)),
    lastHit implies lastHitRun == latestRun(ledger, keyOf(lastGate, files, ctx)),
    not(lastHit) implies lastHitRun == NO_RUN,
  }

  // Keys are a faithful encoding of (gate, input snapshot, ctx): the number of
  // distinct cached keys equals the number of distinct snapshots that passed.
  val keyFaithfulInv = and {
    headRows.keys().size() == passedSnapshots.size(),
    headRows.keys().forall(k => GATE_NAMES.contains(k._1)),
  }

  val inv = and {
    neverCachesBadInv,
    ledgerCountInv,
    appendOnlyInv,
    headMatchesLedgerInv,
    invalidationInv,
    keyFaithfulInv,
  }
}
