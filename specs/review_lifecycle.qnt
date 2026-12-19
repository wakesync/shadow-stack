// covered_files: src/shadow_stack/review_fsm.py, src/shadow_stack/attest.py
// last_checked_digest: 97f8bec1079cd43362436326c21a9613712b17bf90bd93d1e164bbbe5c3d127e
//
// Formal protocol model for the clean-room review FSM in shadow_stack.review_fsm.
// Models both product (p2_fix_cap=2) and tooling_or_test (p2_fix_cap=1) PRs,
// independent author/reviewer families, per-head review rounds, P0/P1/P2 findings,
// FOLLOWUP triage and invalidation, REWRITE streak reset, SPLIT, PARK, SLA_EXPIRE,
// CI_GREEN, MERGE, and round/budget escalation.
//
// Verify with:
//   quint run --invariant=inv --max-samples=300 --max-steps=100 --backend=rust --n-threads=1 specs/review_lifecycle.qnt
// Regenerate the replayed trace with:
//   quint run --invariant=inv --max-samples=300 --max-steps=100 --seed=1 --backend=rust --n-threads=1 --mbt --out-itf=specs/traces/review_lifecycle.itf.json specs/review_lifecycle.qnt
module review_lifecycle {
  pure val MAX_ROUNDS = 4
  pure val MAX_REWRITES = 1
  pure val ESCALATE_AFTER_ROUND = 2
  pure val INITIAL_BUDGET = 18
  pure val KINDS = Set("product", "tooling_or_test")
  pure val ALL_FAMILIES = Set("google", "openai", "anthropic")
  pure val MODULES = Set("a", "b", "c")

  type ReviewState = {
    prId: int,
    kind: str,
    phase: str,
    author: str,
    families: Set[str],
    budget: int,
    previous: int,
    rounds: int,
    fixes: int,
    rewrites: int,
    p0: int,
    p1: int,
    p2: int,
    targetMod: str,
    streak: int,
    priorStreak: int,
    ci: bool,
    followup: str,
    signal: str,
    alert: bool,
    slaExpired: bool,
    event: str,
    lastFamily: str,
    lastSev: str,
    lastModule: str,
  }

  var s: ReviewState

  pure def p2Cap(kind: str): int =
    if (kind == "product") 2 else 1

  pure def canFix(st: ReviewState): bool =
    st.streak < 2 and (st.p0 + st.p1 > 0 or st.fixes < p2Cap(st.kind))

  pure def isSafe(st: ReviewState): bool = and {
    st.ci,
    st.author != "",
    not(st.families.contains(st.author)),
    st.families.size() >= 2,
    st.p0 == 0,
    st.p1 == 0,
    st.p2 == 0 or st.followup != "",
    st.phase == "AWAITING_REVIEW" or st.phase == "READY_TO_MERGE",
  }

  pure def finalize(st: ReviewState): ReviewState = {
    val promoted =
      if (st.phase == "AWAITING_REVIEW" and isSafe(st))
        { ...st, phase: "READY_TO_MERGE" }
      else
        st
    if (promoted.budget == 0 and promoted.phase != "MERGED" and promoted.phase != "PARKED_ON_HUMAN")
      { ...promoted, phase: "ESCALATED", alert: true, signal: "ESCALATE_MODEL_TIER" }
    else
      promoted
  }

  pure def freshPr(prId: int, kind: str, ev: str): ReviewState = {
    prId: prId,
    kind: kind,
    phase: "AWAITING_REVIEW",
    author: "",
    families: Set(),
    budget: INITIAL_BUDGET,
    previous: INITIAL_BUDGET + 1,
    rounds: 0,
    fixes: 0,
    rewrites: 0,
    p0: 0,
    p1: 0,
    p2: 0,
    targetMod: "",
    streak: 0,
    priorStreak: 0,
    ci: false,
    followup: "",
    signal: "",
    alert: false,
    slaExpired: false,
    event: ev,
    lastFamily: "",
    lastSev: "",
    lastModule: "",
  }

  action init = {
    nondet k = KINDS.oneOf()
    s' = freshPr(0, k, "init")
  }

  action doBuilder(n: ReviewState): bool = {
    nondet fam = ALL_FAMILIES.oneOf()
    all {
      s.phase == "AWAITING_REVIEW",
      s.author == "",
      s' = finalize({ ...n, author: fam, event: "BUILDER", lastFamily: fam }),
    }
  }

  action doReview(n: ReviewState): bool = {
    val eligible = ALL_FAMILIES.exclude(s.families.union(Set(s.author)))
    all {
      s.phase == "AWAITING_REVIEW",
      s.author != "",
      s.rounds < MAX_ROUNDS or s.families.size() > 0,
      eligible.size() > 0,
      {
        nondet fam = eligible.oneOf()
        nondet sevRoll = 0.to(5).oneOf()
        val sev =
          if (sevRoll <= 1) "CLEAN"
          else if (sevRoll <= 3) "P2"
          else if (sevRoll == 4) "P1"
          else "P0"
        nondet pickedMod = MODULES.oneOf()
        val mod = if (sev == "CLEAN") "" else pickedMod
        val newP0 = s.p0 + (if (sev == "P0") 1 else 0)
        val newP1 = s.p1 + (if (sev == "P1") 1 else 0)
        val newP2 = s.p2 + (if (sev == "P2") 1 else 0)
        val newMod = if (mod != "") mod else s.targetMod
        val newStreak =
          if (mod != "") (if (mod == s.targetMod) s.streak + 1 else 1)
          else s.streak
        val newRounds = s.rounds + (if (s.families.size() == 0) 1 else 0)
        val newFollowup = if (sev == "P2") "" else s.followup
        val updated = {
          ...n,
          families: s.families.union(Set(fam)),
          p0: newP0,
          p1: newP1,
          p2: newP2,
          rounds: newRounds,
          targetMod: newMod,
          streak: newStreak,
          followup: newFollowup,
          event: "REVIEW",
          lastFamily: fam,
          lastSev: sev,
          lastModule: mod,
        }
        val unresolved = newP0 > 0 or newP1 > 0 or (newP2 > 0 and newFollowup == "")
        val routed =
          if (unresolved)
            if (newRounds >= MAX_ROUNDS)
              { ...updated, phase: "ESCALATED", signal: "ESCALATE_MODEL_TIER", alert: true }
            else {
              val nextPhase =
                if (canFix(updated)) "FIX_REQUIRED"
                else if (updated.rewrites < MAX_REWRITES) "REWRITE_REQUIRED"
                else "SPLIT_AND_SIGNOFF"
              val nextSig =
                if (newRounds >= ESCALATE_AFTER_ROUND) "ESCALATE_MODEL_TIER"
                else ""
              { ...updated, phase: nextPhase, signal: nextSig }
            }
          else
            updated
        s' = finalize(routed)
      },
    }
  }

  action doFollowup(n: ReviewState): bool = all {
    s.phase == "FIX_REQUIRED",
    s.p2 > 0,
    s.p0 == 0,
    s.p1 == 0,
    s.streak < 2,
    s' = finalize({ ...n, followup: "issue-1", phase: "AWAITING_REVIEW", event: "FOLLOWUP" }),
  }

  action doCiGreen(n: ReviewState): bool = all {
    not(s.ci),
    s.phase != "READY_TO_MERGE",
    s' = finalize({ ...n, ci: true, event: "CI_GREEN" }),
  }

  action doSpawnFix(n: ReviewState): bool = all {
    s.phase == "FIX_REQUIRED",
    canFix(s),
    if (s.rounds >= MAX_ROUNDS)
      s' = { ...n, phase: "ESCALATED", signal: "ESCALATE_MODEL_TIER", alert: true, event: "SPAWN_FIX" }
    else
      s' = finalize({
        ...n,
        fixes: s.fixes + (if (s.p0 + s.p1 == 0) 1 else 0),
        author: "",
        families: Set(),
        ci: false,
        followup: "",
        p0: 0,
        p1: 0,
        p2: 0,
        phase: "AWAITING_REVIEW",
        event: "SPAWN_FIX",
      }),
  }

  action doRewrite(n: ReviewState): bool = all {
    s.phase == "REWRITE_REQUIRED",
    s.rewrites < MAX_REWRITES,
    if (s.rounds >= MAX_ROUNDS)
      s' = { ...n, phase: "ESCALATED", signal: "ESCALATE_MODEL_TIER", alert: true, event: "REWRITE" }
    else
      s' = finalize({
        ...n,
        rewrites: s.rewrites + 1,
        streak: 0,
        targetMod: "",
        author: "",
        families: Set(),
        ci: false,
        followup: "",
        p0: 0,
        p1: 0,
        p2: 0,
        phase: "AWAITING_REVIEW",
        event: "REWRITE",
      }),
  }

  action doSplit(n: ReviewState): bool = all {
    s.phase != "SPLIT_AND_SIGNOFF",
    s' = finalize({ ...n, phase: "SPLIT_AND_SIGNOFF", event: "SPLIT" }),
  }

  action doPark(n: ReviewState): bool = all {
    s' = { ...n, phase: "PARKED_ON_HUMAN", alert: false, slaExpired: false, event: "PARK" },
  }

  action doMerge(n: ReviewState): bool = all {
    s.phase == "READY_TO_MERGE",
    isSafe(s),
    s' = { ...n, phase: "MERGED", alert: false, event: "MERGE" },
  }

  val canExpire = s.phase == "PARKED_ON_HUMAN" and not(s.slaExpired)

  action doSlaExpire: bool = all {
    canExpire,
    s' = {
      ...s,
      previous: s.budget,
      priorStreak: s.streak,
      phase: "ESCALATED",
      slaExpired: true,
      alert: true,
      signal: "ESCALATE_MODEL_TIER",
      event: "SLA_EXPIRE",
      lastFamily: "",
      lastSev: "",
      lastModule: "",
    },
  }

  action doNewPr: bool = {
    nondet k = KINDS.oneOf()
    all {
      Set("MERGED", "ESCALATED", "PARKED_ON_HUMAN").contains(s.phase),
      s' = freshPr(s.prId + 1, k, "NEW_PR"),
    }
  }

  action step = {
    val active = not(Set("MERGED", "ESCALATED", "PARKED_ON_HUMAN").contains(s.phase))
    val n = {
      ...s,
      previous: s.budget,
      budget: s.budget - 1,
      priorStreak: s.streak,
      signal: "",
      lastFamily: "",
      lastSev: "",
      lastModule: "",
    }
    nondet roll = 0.to(9).oneOf()
    any {
      doSlaExpire,
      doNewPr,
      all {
        active,
        s.budget > 0,
        if (roll == 0)
          any {
            doPark(n),
            doSplit(n),
          }
        else
          any {
            doBuilder(n),
            doReview(n),
            doFollowup(n),
            doCiGreen(n),
            doSpawnFix(n),
            doRewrite(n),
            doMerge(n),
            all { s.phase == "SPLIT_AND_SIGNOFF", doPark(n) },
          },
      },
    }
  }

  val inv_safe_merge = s.phase == "MERGED" implies and {
    s.author != "",
    s.families.size() >= 2,
    not(s.families.contains(s.author)),
    s.ci,
    s.p0 == 0,
    s.p1 == 0,
    s.p2 == 0 or s.followup != "",
  }

  val inv_no_p2_doom_loop = and {
    s.fixes <= p2Cap(s.kind),
    (s.phase == "FIX_REQUIRED" and s.p0 == 0 and s.p1 == 0) implies s.fixes < p2Cap(s.kind),
  }

  val inv_no_point_patch_on_attrition = and {
    s.event == "SPAWN_FIX" implies s.priorStreak < 2,
    s.phase == "FIX_REQUIRED" implies s.streak < 2,
  }

  val inv_strict_progress = and {
    s.budget >= 0,
    s.event == "SLA_EXPIRE" implies s.budget == s.previous,
    (s.event != "init" and s.event != "NEW_PR" and s.event != "SLA_EXPIRE") implies s.budget < s.previous,
  }

  val inv_parked_not_alerting = and {
    s.phase == "PARKED_ON_HUMAN" implies not(s.alert),
    s.phase == "ESCALATED" implies s.alert,
  }

  val inv_no_stranded_head = and {
    s.phase == "PARKED_ON_HUMAN" implies canExpire,
    (s.phase == "AWAITING_REVIEW" and s.families.size() == 0) implies s.rounds < MAX_ROUNDS,
  }

  val inv = and {
    inv_safe_merge,
    inv_no_p2_doom_loop,
    inv_no_point_patch_on_attrition,
    inv_strict_progress,
    inv_parked_not_alerting,
    inv_no_stranded_head,
  }
}
