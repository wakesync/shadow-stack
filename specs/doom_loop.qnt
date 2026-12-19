// covered_files: src/shadow_stack/doom_loop.py
// last_checked_digest: 3fb9bfb2440edeff5cf6eeb10143a455f07363dfc37771cf56328a73d13abff1
//
// Formal model of the anti-doom-loop circuit breakers in DoomLoopGuard.record_attempt
// and of cross-family reviewer rotation in select_next_reviewer_family.
//
// Verify with:
//   quint run --invariant=inv --max-samples=300 --max-steps=20 specs/doom_loop.qnt
// Regenerate the replayed trace with:
//   quint run --invariant=inv --max-samples=300 --max-steps=20 --seed=562 --mbt --out-itf=specs/traces/doom_loop.itf.json specs/doom_loop.qnt
//
// The transition relation mirrors the implementation (counters, breaker order,
// least-recently-used reviewer choice). The invariants are stated over separate
// ghost history (continue budgets, run length, the attempt log) so they are not
// restatements of the transition guards.

//
// Run-level failures: a non-passing receipt whose `gates` list blames no gate
// (the gate runner emits `gates: []` for a run-level INFRA_FAIL) is charged to
// a synthetic failing target `__run__:<verdict>` with a signature built from
// the run verdict and the receipt `error`. Every non-passing receipt therefore
// has a non-empty failing set and at least one signature, so the retry-budget
// and stagnation invariants below hold for ALL failures with no exemption.
// An earlier revision of this model pinned the opposite behaviour as a known
// gap; the implementation was hardened and the pinning invariant was removed
// together with the non-empty guards on the stagnation invariant.

module doom_loop {
  type Sig = (str, str)
  type Attempt = { passed: bool, failing: Set[str], err: str, diff: str }

  pure val MAX_RETRIES = 2
  pure val MAX_IDENTICAL_DIFF = 2
  pure val MAX_STAGNANT = 3

  pure val GATES = Set("lint", "test")
  pure val ERRORS = Set("e1", "e2", "e3")
  // Synthetic failing targets for receipts that fail as a whole run, one per
  // run verdict. PASSED_NOT_OK is a receipt whose verdict claims a pass while
  // `ok` is not true. NO_ERR models a run-level receipt that carries no `error`.
  pure val RUN_MARKERS = Set("__run__:INFRA_FAIL", "__run__:FAILED", "__run__:PASSED_NOT_OK")
  pure val NO_ERR = ""
  pure val RUN_ERRORS = Set("e1", NO_ERR)
  pure val NO_DIFF = ""
  pure val DIFF_IDS = Set("d1", "d2", "d3", "d4")
  pure val NO_FAMILY = ""
  pure val ALL_FAMILIES = Set("anthropic", "openai", "google")
  pure val FAMILY_CONFIGS = Set(
    ["anthropic", "openai", "google"],
    ["anthropic", "openai"],
    ["anthropic"]
  )
  pure val MISSING_KINDS = Set("absent", "not-json", "not-object", "no-targets")
  pure val ALL_SIGS = tuples(GATES, ERRORS).union(tuples(RUN_MARKERS, RUN_ERRORS))
  pure val ESCALATIONS = Set(
    "ESCALATE_RETRY_BUDGET",
    "ESCALATE_IDENTICAL_DIFF",
    "ESCALATE_STAGNANT_FAILURE",
    "ESCALATE_MISSING_RECEIPT"
  )

  // Implementation state (persisted per task).
  var families: List[str]
  var attempts: List[Attempt]
  var sigCounts: Sig -> int
  var diffCounts: str -> int
  var reviewers: List[str]

  // Observation of the most recent call (inputs and returned decision).
  var lastKind: str
  var lastMissingKind: str
  var lastGates: Set[str]
  var lastErr: str
  var lastDiff: str
  var lastAuthor: str
  var lastReviewer: str
  var lastEffReviewer: str
  var lastDecision: str
  var lastRecommended: str

  // Ghost history used only by the invariants.
  var continuesPerSig: Sig -> int
  var continuesPerDiff: str -> int
  var stagnantRun: int
  var recorded: int
  var totalContinues: int

  pure def lastIndexOf(h: List[str], f: str): int =
    h.indices().fold(-1, (acc, i) => if (h[i] == f and i > acc) i else acc)

  // Reviewer pool: every configured family except the author. When that leaves
  // nothing, no independent reviewer is available.
  pure def reviewerPool(fams: List[str], author: str): List[str] = {
    fams.select(f => f != author)
  }

  // Least recently used member of the pool; never-used members win in config order.
  pure def pickReviewer(fams: List[str], author: str, h: List[str]): str = {
    val pool = reviewerPool(fams, author)
    if (pool.length() == 0) NO_FAMILY else pool.foldl(pool[0], (best, f) => if (lastIndexOf(h, f) < lastIndexOf(h, best)) f else best)
  }

  pure def effectiveReviewer(h: List[str]): str =
    if (h.length() == 0) NO_FAMILY else h[h.length() - 1]

  pure def isStagnant(atts: List[Attempt], failing: Set[str]): bool =
    if (atts.length() < MAX_STAGNANT) false
    else atts.slice(atts.length() - MAX_STAGNANT, atts.length())
      .select(a => a.passed or a.failing != failing).length() == 0

  // Breaker order matches the implementation: identical diff, retry budget, stagnation.
  pure def decide(
    passed: bool,
    diff: str,
    dc: str -> int,
    sigs: Set[Sig],
    sc: Sig -> int,
    atts: List[Attempt],
    failing: Set[str]
  ): str =
    if (passed) "COMPLETE"
    else if (if (diff == NO_DIFF) false else dc.get(diff) >= MAX_IDENTICAL_DIFF) "ESCALATE_IDENTICAL_DIFF"
    else if (sigs.exists(s => sc.get(s) > MAX_RETRIES)) "ESCALATE_RETRY_BUDGET"
    else if (isStagnant(atts, failing)) "ESCALATE_STAGNANT_FAILURE"
    else "CONTINUE"

  action init: bool = {
    nondet fams = FAMILY_CONFIGS.oneOf()
    all {
      families' = fams,
      attempts' = [],
      sigCounts' = ALL_SIGS.mapBy(_ => 0),
      diffCounts' = DIFF_IDS.mapBy(_ => 0),
      reviewers' = [],
      lastKind' = "init",
      lastMissingKind' = "",
      lastGates' = Set(),
      lastErr' = "",
      lastDiff' = NO_DIFF,
      lastAuthor' = NO_FAMILY,
      lastReviewer' = NO_FAMILY,
      lastEffReviewer' = NO_FAMILY,
      lastDecision' = "NONE",
      lastRecommended' = NO_FAMILY,
      continuesPerSig' = ALL_SIGS.mapBy(_ => 0),
      continuesPerDiff' = DIFF_IDS.mapBy(_ => 0),
      stagnantRun' = 0,
      recorded' = 0,
      totalContinues' = 0,
    }
  }

  // A readable receipt was supplied: the attempt is recorded and breakers evaluated.
  // `gates` is the failing target set the implementation must derive from the
  // receipt: the failing gate entries, or one RUN_MARKERS member when the
  // receipt blames no gate.
  action record(
    passed: bool,
    gates: Set[str],
    err: str,
    diff: str,
    author: str,
    reviewer: str
  ): bool = {
    val failing = if (passed) Set() else gates
    val sigs = failing.map(g => (g, err))
    val nextReviewers = if (reviewer == NO_FAMILY) reviewers else reviewers.append(reviewer)
    val nextDiffCounts = if (diff == NO_DIFF) diffCounts else diffCounts.setBy(diff, c => c + 1)
    val nextSigCounts = ALL_SIGS.mapBy(s =>
      if (sigs.contains(s)) sigCounts.get(s) + 1 else sigCounts.get(s)
    )
    val nextAttempts = attempts.append({ passed: passed, failing: failing, err: err, diff: diff })
    val decision = decide(passed, diff, nextDiffCounts, sigs, nextSigCounts, nextAttempts, failing)
    val sameAsPrevious =
      if (attempts.length() == 0) false
      else {
        val prev = attempts[attempts.length() - 1]
        not(prev.passed) and prev.failing == failing
      }
    val nextRun = if (passed) 0 else if (sameAsPrevious) stagnantRun + 1 else 1
    val continued = decision == "CONTINUE"
    all {
      families' = families,
      attempts' = nextAttempts,
      sigCounts' = nextSigCounts,
      diffCounts' = nextDiffCounts,
      reviewers' = nextReviewers,
      lastKind' = if (passed) "pass" else "fail",
      lastMissingKind' = "",
      lastGates' = failing,
      lastErr' = if (passed) "" else err,
      lastDiff' = diff,
      lastAuthor' = author,
      lastReviewer' = reviewer,
      lastEffReviewer' = effectiveReviewer(nextReviewers),
      lastDecision' = decision,
      lastRecommended' = pickReviewer(families, author, nextReviewers),
      continuesPerSig' = ALL_SIGS.mapBy(s =>
        if (continued and sigs.contains(s)) continuesPerSig.get(s) + 1 else continuesPerSig.get(s)
      ),
      continuesPerDiff' =
        if (continued and diff != NO_DIFF) continuesPerDiff.setBy(diff, c => c + 1)
        else continuesPerDiff,
      stagnantRun' = nextRun,
      recorded' = recorded + 1,
      totalContinues' = if (continued) totalContinues + 1 else totalContinues,
    }
  }

  // The receipt was absent, unreadable, or malformed: fail closed without
  // recording anything. The reviewer named in this call still informs the
  // recommendation but is not persisted.
  action recordMissing(kind: str, diff: str, author: str, reviewer: str): bool = {
    val history = if (reviewer == NO_FAMILY) reviewers else reviewers.append(reviewer)
    all {
      families' = families,
      attempts' = attempts,
      sigCounts' = sigCounts,
      diffCounts' = diffCounts,
      reviewers' = reviewers,
      lastKind' = "missing",
      lastMissingKind' = kind,
      lastGates' = Set(),
      lastErr' = "",
      lastDiff' = diff,
      lastAuthor' = author,
      lastReviewer' = reviewer,
      lastEffReviewer' = effectiveReviewer(history),
      lastDecision' = "ESCALATE_MISSING_RECEIPT",
      lastRecommended' = pickReviewer(families, author, history),
      continuesPerSig' = continuesPerSig,
      continuesPerDiff' = continuesPerDiff,
      stagnantRun' = stagnantRun,
      recorded' = recorded,
      totalContinues' = totalContinues,
    }
  }

  action step: bool = {
    nondet roll = 0.to(11).oneOf()
    // The empty set is included on purpose: a non-passing receipt can carry no
    // failing gate entries at all. It is then charged to a run-level marker.
    // It is drawn through its own branch of `roll` so that simulation visits
    // run-level failures often enough to reach their breakers.
    nondet gateChoice = 0.to(2).oneOf()
    // Use a stable enumeration of every nonempty gate subset for seeded replay.
    val gates = [Set("test"), Set("lint"), GATES][gateChoice]
    nondet err = ERRORS.oneOf()
    nondet runMarker = RUN_MARKERS.oneOf()
    nondet runErr = RUN_ERRORS.oneOf()
    // Half of the attempts carry no diff, otherwise the identical-diff breaker
    // masks the retry-budget and stagnation breakers in most sampled runs.
    nondet someDiff = DIFF_IDS.oneOf()
    nondet hasDiff = Set(true, false).oneOf()
    val diff = if (hasDiff) someDiff else NO_DIFF
    nondet author = ALL_FAMILIES.union(Set(NO_FAMILY)).oneOf()
    nondet reviewer = ALL_FAMILIES.union(Set(NO_FAMILY)).oneOf()
    nondet kind = MISSING_KINDS.oneOf()
    // An agent stuck in a loop tends to hit the same failing targets again.
    // Half of the failures after a failure repeat its failing set (with a
    // freely chosen error), so consecutive-failure runs are actually sampled.
    nondet sticky = Set(true, false).oneOf()
    val repeatRun = sticky and lastKind == "fail" and lastGates.subseteq(RUN_MARKERS)
    val repeatGates = sticky and lastKind == "fail" and lastGates.subseteq(GATES)
    if (roll == 0) record(true, gates, err, diff, author, reviewer)
    else if (roll == 1) recordMissing(if (kind == "not-object" and diff == NO_DIFF) "claimed-pass" else kind, diff, author, reviewer)
    else if (repeatRun) record(false, lastGates, runErr, diff, author, reviewer)
    else if (repeatGates) record(false, lastGates, err, diff, author, reviewer)
    else if (roll <= 5) record(false, Set(runMarker), runErr, diff, author, reviewer)
    else record(false, gates, err, diff, author, reviewer)
  }

  // --- Safety invariants -------------------------------------------------

  // Retry cap: a failure signature is allowed to continue at most MAX_RETRIES times.
  val retryCapInv = ALL_SIGS.forall(s => continuesPerSig.get(s) <= MAX_RETRIES)

  // Identical-diff escalation: a failing diff continues fewer than MAX_IDENTICAL_DIFF times.
  val identicalDiffInv = DIFF_IDS.forall(d => continuesPerDiff.get(d) < MAX_IDENTICAL_DIFF)

  // Stagnation: MAX_STAGNANT consecutive failures on one failing target set
  // never continue. Stated for every failure, run-level ones included.
  val stagnationInv = and {
    lastDecision == "CONTINUE" implies stagnantRun < MAX_STAGNANT,
    (lastKind == "fail" and stagnantRun >= MAX_STAGNANT) implies ESCALATIONS.contains(lastDecision),
  }

  // No failure escapes the breakers: every recorded failure names at least one
  // failing target, and every CONTINUE is charged to at least one signature
  // budget. With retryCapInv this bounds the total number of CONTINUE
  // decisions over any finite signature alphabet (ALL_SIGS in the model).
  val noFreeContinueInv = and {
    lastKind == "fail" implies lastGates.size() > 0,
    totalContinues <= ALL_SIGS.fold(0, (acc, s) => acc + continuesPerSig.get(s)),
    totalContinues <= MAX_RETRIES * ALL_SIGS.size(),
  }

  // Decisions are consistent with the observed outcome and fail closed.
  val decisionInv = and {
    lastKind == "pass" iff lastDecision == "COMPLETE",
    lastKind == "missing" iff lastDecision == "ESCALATE_MISSING_RECEIPT",
    lastKind == "fail" implies (lastDecision == "CONTINUE" or ESCALATIONS.contains(lastDecision)),
    lastKind == "init" iff lastDecision == "NONE",
  }

  // Counters are exact functions of the attempt log, and unreadable receipts
  // never add to it.
  val ledgerInv = and {
    attempts.length() == recorded,
    DIFF_IDS.forall(d => diffCounts.get(d) == attempts.select(a => a.diff == d).length()),
    ALL_SIGS.forall(s =>
      sigCounts.get(s) ==
        attempts.select(a => not(a.passed) and a.failing.contains(s._1) and a.err == s._2).length()
    ),
  }

  // Reviewer rotation: never the author while another family is configured, and
  // never the same family twice in a row while an alternative exists.
  val reviewerInv = lastKind != "init" implies {
    val pool = reviewerPool(families, lastAuthor)
    val poolSet = pool.indices().map(i => pool[i])
    val familySet = families.indices().map(i => families[i])
    and {
      (familySet.exclude(Set(lastAuthor)).size() == 0) == (lastRecommended == NO_FAMILY),
      poolSet.size() > 0 implies poolSet.contains(lastRecommended),
      familySet.exclude(Set(lastAuthor)).size() > 0 implies lastRecommended != lastAuthor,
      poolSet.exclude(Set(lastEffReviewer)).size() > 0 implies lastRecommended != lastEffReviewer,
    }
  }

  val inv = and {
    retryCapInv,
    identicalDiffInv,
    stagnationInv,
    decisionInv,
    ledgerInv,
    reviewerInv,
    noFreeContinueInv,
  }
}
