module model {
  const TOTAL: int
  type State = { frontier: int, debit: int, credit: int, spent: int }
  var s: State
  var prev: State
  var event: str
  var index: int
  pure val initial = { frontier: 0, debit: TOTAL, credit: 0, spent: 0 }
  action init = all { s' = initial, prev' = initial, event' = "", index' = 0 }
  action applyEvent(label: str, after: State): bool = all {
    s' = after, prev' = s, event' = label, index' = index + 1
  }
  action advance = applyEvent("advance", s.with("frontier", s.frontier + 1))
  action older = applyEvent("older", s)
  action transfer = applyEvent("transfer", if (s.spent == 0 and s.debit > 0) { ...s, debit: s.debit - 1, credit: s.credit + 1, spent: 1 } else s)
  action overdraw = applyEvent("overdraw", s)
  action explore = any { advance, older, transfer, overdraw }
  // Coverage prefix followed by unrestricted exploration.
  action step =
    if (index == 0) advance else
    if (index == 1) older else
    if (index == 2) transfer else
    if (index == 3) transfer else
    if (index == 4) overdraw else
    explore
  val invFrontier = s.frontier >= prev.frontier
  val invSum = s.debit + s.credit == TOTAL
  val invBalance = s.debit >= 0 and s.credit >= 0
  val invOnce = (event == "transfer" and prev.spent == 1).implies(s == prev)
  val inv = invFrontier and invSum and invBalance and invOnce
}
module spec {
  import model(TOTAL = 2).*
  run rejectTest = init.then(advance).then(older).then(transfer).then(transfer).then(all { assert(s.credit == 1), step })
  run witnessTest = init.then(advance).then(older).then(transfer).then(all { assert(s.spent == 1), step })
}
