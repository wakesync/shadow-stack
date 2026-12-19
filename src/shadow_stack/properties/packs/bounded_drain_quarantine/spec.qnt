module model {
  const LIMIT: int
  type State = { active: int, blocked: int, jobs: int, draining: int, left: int }
  var s: State
  var prev: State
  var event: str
  var index: int
  pure val initial = { active: 0, blocked: 0, jobs: 0, draining: 0, left: LIMIT }
  action init = all { s' = initial, prev' = initial, event' = "", index' = 0 }
  action applyEvent(label: str, after: State): bool = all {
    s' = after, prev' = s, event' = label, index' = index + 1
  }
  action admit = applyEvent("admit", if (s.draining == 0 and s.blocked == 0) { ...s, active: 1, jobs: s.jobs + 1 } else s)
  action quarantine = applyEvent("quarantine", { ...s, active: 0, blocked: 1 })
  action release = applyEvent("release", s.with("blocked", 0))
  action drain = applyEvent("drain", s.with("draining", 1))
  action finish = applyEvent("finish", if (s.jobs > 0) s.with("jobs", s.jobs - 1) else s)
  action tick = applyEvent("tick", if (s.draining == 0 or s.left == 0) s else { ...s, left: s.left - 1, jobs: if (s.left == 1) 0 else s.jobs })
  action explore = any { admit, quarantine, release, drain, finish, tick }
  // Coverage prefix followed by unrestricted exploration.
  action step =
    if (index == 0) admit else
    if (index == 1) quarantine else
    if (index == 2) admit else
    if (index == 3) release else
    if (index == 4) admit else
    if (index == 5) drain else
    if (index == 6) admit else
    if (index == 7) finish else
    if (index == 8) tick else
    if (index == 9) tick else
    explore
  val invIdentity = (s.blocked == 1).implies(s.active == 0)
  val invDrain = (event == "admit" and prev.draining == 1).implies(s == prev)
  val invDeadline = (s.left == 0).implies(s.jobs == 0)
  val invGrace = (event == "tick" and prev.left > 1).implies(s.jobs == prev.jobs)
  val inv = invIdentity and invDrain and invDeadline and invGrace
}
module spec {
  import model(LIMIT = 2).*
  run rejectTest = init.then(admit).then(quarantine).then(admit).then(all { assert(s.active == 0), step })
  run witnessTest = init.then(admit).then(quarantine).then(admit).then(release).then(admit).then(drain).then(admit).then(finish).then(tick).then(tick).then(all { assert(s.jobs == 0 and s.left == 0), step })
}
