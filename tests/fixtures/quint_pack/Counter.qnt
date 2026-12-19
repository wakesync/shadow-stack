module Counter {
 var x: int
 action init = x' = 0
 action tick = x' = x + 1
 action unused = x' = 9
 action step = any { tick, tick }
 val inv = and { x >= 0, x >= 0 or true }
 run tickReachableTest = init.then(tick).expect(x == 1)
 run zeroRejectTest = init.expect(x != 1)
}
