// covered_files: src/shadow_stack/doom_loop.py
// last_checked_digest: 0e122d59ebb8c300a6565b2e3e0f1c99a575fbd161b2fc95920da20304c9e849
//
// Formal model of the anti-doom-loop circuit breakers in DoomLoopGuard.record_attempt
// and of cross-family reviewer rotation in select_next_reviewer_family.
//
// Verify with:
//   quint run --invariant=inv --max-samples=300 --max-steps=20 specs/doom_loop.qnt
// Regenerate the replayed trace with:
//   quint run --invariant=inv --max-samples=300 --max-steps=20 --seed=54 --mbt --out-itf=specs/traces/doom_loop.itf.json specs/doom_loop.qnt
//
// The transition relation mirrors the implementation (counters, breaker order,
// least-recently-used reviewer choice). The invariants are stated over separate
// ghost history (continue budgets, run length, the attempt log) so they are not
// restatements of the transition guards.

//
// KNOWN GAP (found while writing this model, reproduced by the replay adapter):
// a non-passing receipt whose `gates` list names no failing gate yields no
// failure signatures and an empty failing set, so neither the retry budget nor
// the stagnation breaker can ever fire for it. Combined with an empty diff (or
// a fresh diff each time) record_attempt returns CONTINUE without bound. The
// gate runner emits exactly this shape for a run-level INFRA_FAIL. The model
// keeps that behaviour (see `gates` in `step`) and the stagnation invariant is
// stated only for non-empty failing sets, so the gap stays visible here rather
// than being hidden by the model. `emptyFailureNeverEscalates` below pins it.

module doom_loop {
  type Sig = (str, str)
  type Attempt = { passed: bool, failing: Set[str], err: str, diff: str }

  pure val MAX_RETRIES = 2
  pure val MAX_IDENTICAL_DIFF = 2
  pure val MAX_STAGNANT = 3

  pure val GATES = Set("lint", "test")
  pure val ERRORS = Set("e1", "e2", "e3")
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
  pure val ALL_SIGS = tuples(GATES, ERRORS)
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

  pure def lastIndexOf(h: List[str], f: str): int =
    h.indices().fold(-1, (acc, i) => if (h[i] == f and i > acc) i else acc)

  // Reviewer pool: every configured family except the author. When that leaves
  // nothing (single-family setups) the full list is used as a fallback.
  pure def reviewerPool(fams: List[str], author: str): List[str] = {
    val cands = fams.select(f => f != author)
    if (cands.length() == 0) fams else cands
  }

  // Least recently used member of the pool; never-used members win in config order.
  pure def pickReviewer(fams: List[str], author: str, h: List[str]): str = {
    val pool = reviewerPool(fams, author)
    pool.foldl(pool[0], (best, f) => if (lastIndexOf(h, f) < lastIndexOf(h, best)) f else best)
  }

  pure def effectiveReviewer(h: List[str]): str =
    if (h.length() == 0) NO_FAMILY else h[h.length() - 1]

  pure def isStagnant(atts: List[Attempt], failing: Set[str]): bool =
    if (atts.length() < MAX_STAGNANT or failing.size() == 0) false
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
    }
  }

  // A readable receipt was supplied: the attempt is recorded and breakers evaluated.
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
    }
  }

  action step: bool = {
    nondet roll = 0.to(11).oneOf()
    // The empty set is included on purpose: a non-passing receipt can carry no
    // failing gate entries at all (see KNOWN GAP above).
    nondet gates = GATES.powerset().oneOf()
    nondet err = ERRORS.oneOf()
    nondet diff = DIFF_IDS.union(Set(NO_DIFF)).oneOf()
    nondet author = ALL_FAMILIES.union(Set(NO_FAMILY)).oneOf()
    nondet reviewer = ALL_FAMILIES.union(Set(NO_FAMILY)).oneOf()
    nondet kind = MISSING_KINDS.oneOf()
    if (roll == 0) record(true, gates, err, diff, author, reviewer)
    else if (roll == 1) recordMissing(kind, diff, author, reviewer)
    else record(false, gates, err, diff, author, reviewer)
  }

  // --- Safety invariants -------------------------------------------------

  // Retry cap: a failure signature is allowed to continue at most MAX_RETRIES times.
  val retryCapInv = ALL_SIGS.forall(s => continuesPerSig.get(s) <= MAX_RETRIES)

  // Identical-diff escalation: a failing diff continues fewer than MAX_IDENTICAL_DIFF times.
  val identicalDiffInv = DIFF_IDS.forall(d => continuesPerDiff.get(d) < MAX_IDENTICAL_DIFF)

  // Stagnation: MAX_STAGNANT consecutive failures on one non-empty gate set never
  // continue. The non-empty guard is the KNOWN GAP documented above, not a
  // convenience: dropping it makes this invariant fail against the real code.
  val stagnationInv = and {
    (lastDecision == "CONTINUE" and lastGates.size() > 0) implies stagnantRun < MAX_STAGNANT,
    (lastKind == "fail" and lastGates.size() > 0 and stagnantRun >= MAX_STAGNANT)
      implies ESCALATIONS.contains(lastDecision),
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
      poolSet.contains(lastRecommended),
      familySet.exclude(Set(lastAuthor)).size() > 0 implies lastRecommended != lastAuthor,
      poolSet.exclude(Set(lastEffReviewer)).size() > 0 implies lastRecommended != lastEffReviewer,
    }
  }

  // Pins the KNOWN GAP: a failure with no failing gates is only ever stopped by
  // the identical-diff breaker. If the implementation is hardened this fails
  // during replay and the model must be updated with it.
  val emptyFailureNeverEscalates =
    (lastKind == "fail" and lastGates.size() == 0)
      implies (lastDecision == "CONTINUE" or lastDecision == "ESCALATE_IDENTICAL_DIFF")

  val inv = and {
    retryCapInv,
    identicalDiffInv,
    stagnationInv,
    decisionInv,
    ledgerInv,
    reviewerInv,
    emptyFailureNeverEscalates,
  }
}
