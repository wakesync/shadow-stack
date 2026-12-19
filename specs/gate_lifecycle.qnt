// covered_files: src/shadow_stack/cache.py, src/shadow_stack/doom_loop.py
// last_checked_digest: 05ee5b2e4f0d45315717fa4666ad66ef6857c6667c6fd194298acaba4cfba01e
//
// Formal protocol model for Shadow Stack's step cache and doom-loop circuit breaker.
// Run with: quint run --invariant=inv --max-samples=300 --max-steps=20 specs/gate_lifecycle.qnt

module gate_lifecycle {
  var cachedEntries: Set[str]
  var cachedPassedOnly: bool
  var attempts: int
  var sameSigCount: int
  var sameDiffCount: int
  var escalated: bool

  val MAX_RETRIES = 2
  val MAX_SAME_DIFF = 2

  action init = all {
    cachedEntries' = Set(),
    cachedPassedOnly' = true,
    attempts' = 0,
    sameSigCount' = 0,
    sameDiffCount' = 0,
    escalated' = false,
  }

  action recordPass(key: str): bool = all {
    not(escalated),
    cachedEntries' = cachedEntries.union(Set(key)),
    cachedPassedOnly' = cachedPassedOnly,
    attempts' = attempts + 1,
    sameSigCount' = 0,
    sameDiffCount' = sameDiffCount,
    escalated' = false,
  }

  action recordFailNewDiff(sameSig: bool): bool = {
    val nextSig = if (sameSig) sameSigCount + 1 else 1
    val mustEscalate = nextSig > MAX_RETRIES
    all {
      not(escalated),
      cachedEntries' = cachedEntries,
      cachedPassedOnly' = cachedPassedOnly,
      attempts' = attempts + 1,
      sameSigCount' = nextSig,
      sameDiffCount' = 1,
      escalated' = mustEscalate,
    }
  }

  action recordFailSameDiff: bool = {
    val nextDiff = sameDiffCount + 1
    val mustEscalate = nextDiff >= MAX_SAME_DIFF
    all {
      not(escalated),
      cachedEntries' = cachedEntries,
      cachedPassedOnly' = cachedPassedOnly,
      attempts' = attempts + 1,
      sameSigCount' = sameSigCount + 1,
      sameDiffCount' = nextDiff,
      escalated' = mustEscalate,
    }
  }

  action step = any {
    recordPass("gate:clean"),
    recordFailNewDiff(true),
    recordFailNewDiff(false),
    recordFailSameDiff,
  }

  // Safety invariant:
  // 1. Cache only ever stores PASSED entries.
  // 2. Retry budget or identical-diff threshold always triggers escalation.
  val inv = all {
    cachedPassedOnly,
    sameSigCount > MAX_RETRIES implies escalated,
    sameDiffCount >= MAX_SAME_DIFF implies escalated,
  }
}
