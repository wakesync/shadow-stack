module model {
  const CAP: int
  type State = { head: int, ci: int, a: int, b: int, retries: int, parked: int, merged: int }
  var s: State
  var prev: State
  var event: str
  var index: int
  pure val initial = { head: 1, ci: 0, a: 0, b: 0, retries: 0, parked: 0, merged: 0 }
  action init = all { s' = initial, prev' = initial, event' = "", index' = 0 }
  action applyEvent(label: str, after: State): bool = all {
    s' = after, prev' = s, event' = label, index' = index + 1
  }
  action authorVote = applyEvent("authorVote", s)
  action familyA = applyEvent("familyA", s.with("a", s.head))
  action familyB = applyEvent("familyB", s.with("b", s.head))
  action green = applyEvent("green", s.with("ci", s.head))
  action pushHead = applyEvent("pushHead", { ...s, head: s.head + 1, merged: 0 })
  action merge = applyEvent("merge", if (s.a == s.head and s.b == s.head and s.ci == s.head and s.parked == 0) s.with("merged", 1) else s)
  action retry = applyEvent("retry", if (s.parked == 1 or s.merged == 1) s else { ...s, retries: s.retries + 1, parked: if (s.retries + 1 >= CAP) 1 else 0 })
  action explore = any { authorVote, familyA, familyB, green, pushHead, merge, retry }
  // Coverage prefix followed by unrestricted exploration.
  action step =
    if (index == 0) authorVote else
    if (index == 1) familyA else
    if (index == 2) familyA else
    if (index == 3) green else
    if (index == 4) merge else
    if (index == 5) familyB else
    if (index == 6) pushHead else
    if (index == 7) green else
    if (index == 8) merge else
    if (index == 9) familyA else
    if (index == 10) familyB else
    if (index == 11) pushHead else
    if (index == 12) familyA else
    if (index == 13) familyB else
    if (index == 14) merge else
    if (index == 15) green else
    if (index == 16) merge else
    if (index == 17) pushHead else
    if (index == 18) retry else
    if (index == 19) retry else
    if (index == 20) retry else
    explore
  val invAuthor = (event == "authorVote").implies(s == prev)
  val invFamilies = (s.merged == 1).implies(s.a == s.head and s.b == s.head)
  val invGreen = (s.merged == 1).implies(s.ci == s.head)
  val invCap = s.retries <= CAP and (s.retries == CAP).implies(s.parked == 1 and s.merged == 0)
  val inv = invAuthor and invFamilies and invGreen and invCap
}
module spec {
  import model(CAP = 2).*
  run rejectTest = init.then(authorVote).then(familyA).then(familyA).then(green).then(merge).then(all { assert(s.merged == 0), step })
  run witnessTest = init.then(authorVote).then(familyA).then(familyA).then(green).then(merge).then(familyB).then(pushHead).then(green).then(merge).then(familyA).then(familyB).then(pushHead).then(familyA).then(familyB).then(merge).then(green).then(merge).then(all { assert(s.merged == 1), step })
}
