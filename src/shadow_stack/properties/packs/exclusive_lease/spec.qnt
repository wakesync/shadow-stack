module model {
  const BASE: int
  type State = { owner: int, gen: int, oldGen: int, head: int, silent: int, dead: int, wrote: int }
  var s: State
  var prev: State
  var event: str
  var index: int
  pure val initial = { owner: 1, gen: BASE, oldGen: BASE - 1, head: 1, silent: 0, dead: 0, wrote: 0 }
  action init = all { s' = initial, prev' = initial, event' = "", index' = 0 }
  action applyEvent(label: str, after: State): bool = all {
    s' = after, prev' = s, event' = label, index' = index + 1
  }
  action silence = applyEvent("silence", s.with("silent", 1))
  def acquireAt(expected: int): State = if (s.dead == 1 and expected == s.head) { ...s, owner: 3 - s.owner, oldGen: s.gen, gen: s.gen + 1, dead: 0, silent: 0 } else s
  action takeover = applyEvent("takeover", acquireAt(s.head))
  action death = applyEvent("death", s.with("dead", 1))
  action wrongHead = applyEvent("wrongHead", acquireAt(s.head - 1))
  def writeAt(token: int): State = s.with("wrote", if (token == s.gen and s.dead == 0) 1 else 0)
  action staleWrite = applyEvent("staleWrite", writeAt(s.oldGen))
  action writeCurrent = applyEvent("writeCurrent", writeAt(s.gen))
  action explore = any { silence, takeover, death, wrongHead, staleWrite, writeCurrent }
  // Coverage prefix followed by unrestricted exploration.
  action step =
    if (index == 0) silence else
    if (index == 1) takeover else
    if (index == 2) death else
    if (index == 3) wrongHead else
    if (index == 4) takeover else
    if (index == 5) writeCurrent else
    if (index == 6) staleWrite else
    explore
  val invLive = (event == "takeover" and prev.dead == 0).implies(s == prev)
  val invHead = (event == "wrongHead").implies(s == prev)
  val invFence = (s.owner == 1 or s.owner == 2) and s.oldGen < s.gen and (event == "takeover" and prev.dead == 1).implies(s.owner != prev.owner and s.gen == prev.gen + 1)
  val invWrite = (event == "staleWrite").implies(s.wrote == 0)
  val inv = invLive and invHead and invFence and invWrite
}
module spec {
  import model(BASE = 2).*
  run rejectTest = init.then(silence).then(takeover).then(all { assert(s.owner == 1), step })
  run witnessTest = init.then(silence).then(takeover).then(death).then(wrongHead).then(takeover).then(all { assert(s.owner == 2 and s.gen == 3), step })
}
