module model {
  const TTL: int
  type State = { ttl: int, payload: int, applied: int, result: int }
  var s: State
  var prev: State
  var event: str
  var index: int
  pure val initial = { ttl: 0, payload: 0, applied: 0, result: 0 }
  action init = all { s' = initial, prev' = initial, event' = "", index' = 0 }
  action applyEvent(label: str, after: State): bool = all {
    s' = after, prev' = s, event' = label, index' = index + 1
  }
  action submit = applyEvent("submit", if (s.ttl == 0) { ttl: TTL, payload: 1, applied: s.applied + 1, result: s.applied + 1 } else s.with("result", if (s.payload == 1) s.applied else 0))
  action alternate = applyEvent("alternate", if (s.ttl == 0) { ttl: TTL, payload: 2, applied: s.applied + 1, result: s.applied + 1 } else s.with("result", if (s.payload == 2) s.applied else 0))
  action tick = applyEvent("tick", s.with("ttl", if (s.ttl > 0) s.ttl - 1 else 0))
  action evict = applyEvent("evict", if (s.ttl == 0) s.with("payload", 0) else s)
  action explore = any { submit, alternate, tick, evict }
  // Coverage prefix followed by unrestricted exploration.
  action step =
    if (index == 0) submit else
    if (index == 1) submit else
    if (index == 2) alternate else
    if (index == 3) evict else
    if (index == 4) tick else
    if (index == 5) tick else
    if (index == 6) evict else
    if (index == 7) alternate else
    explore
  val invCached = (prev.ttl > 0 and ((event == "submit" and prev.payload == 1) or (event == "alternate" and prev.payload == 2))).implies(s.applied == prev.applied and s.result == prev.applied)
  val invConflict = (prev.ttl > 0 and ((event == "submit" and prev.payload == 2) or (event == "alternate" and prev.payload == 1))).implies(s.result == 0 and s.applied == prev.applied)
  val invActive = (event == "evict" and prev.ttl > 0).implies(s == prev)
  val invExpired = (prev.ttl == 0 and (event == "submit" or event == "alternate")).implies(s.applied == prev.applied + 1)
  val inv = invCached and invConflict and invActive and invExpired
}
module spec {
  import model(TTL = 2).*
  run rejectTest = init.then(submit).then(submit).then(alternate).then(all { assert(s.result == 0), step })
  run witnessTest = init.then(submit).then(submit).then(alternate).then(evict).then(tick).then(tick).then(evict).then(alternate).then(all { assert(s.applied == 2), step })
}
