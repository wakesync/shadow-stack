// covered_files: src/shadow_stack/lanes.py
// last_checked_digest: a4a829d05697621f9d821cb8ed893d7530249e0920937845f76c36f74206d096
// shadow-stack: covered_files=src/shadow_stack/lanes.py
// shadow-stack: last_checked_sha=f39044410a5048dc503ad5775e77904d814c302d
// quint run --invariant=inv --max-samples=1 --step=witness --max-steps=13 --seed=1 --mbt --out-itf=specs/traces/lane_lease.itf.json specs/lane_lease.qnt
module lane_lease {
  type Lease = {holder: str, generation: int, holder_alive: bool, silent: bool, head: int, expected_head: int, state: str}
  pure val empty = {holder: "", generation: 0, holder_alive: false, silent: false, head: 0, expected_head: 0, state: "done"}
  var lease: Lease
  var before: Lease
  var writers: Set[str]
  var event: str
  var accepted: bool
  action init = all { lease' = empty, before' = empty, writers' = Set(), event' = "init", accepted' = false }
  val other = if (lease.holder == "lane_a") "lane_b" else "lane_a"
  val vacant = lease.holder == ""
  action update(label: str, result: Lease, ok: bool, owners: Set[str]): bool = all {
    event' = label, before' = lease, lease' = result, accepted' = ok, writers' = owners
  }
  action claim(label: str, ok: bool): bool = {
    val fresh = {holder: other, generation: lease.generation + 1, holder_alive: true, silent: false, head: lease.head, expected_head: lease.head, state: "running"}
    val remaining = if (lease.holder_alive) writers else writers.exclude(Set(lease.holder))
    update(label, if (ok) fresh else lease, ok, if (ok) remaining.union(Set(other)) else writers)
  }
  action acquire = claim("acquire", vacant)
  action steal_attempt = all { not(vacant), claim("steal_attempt", not(lease.holder_alive) and lease.head == lease.expected_head) }
  action heartbeat = all { lease.holder_alive, update("heartbeat", lease.with("silent", false), true, writers) }
  action go_silent = all { lease.holder_alive, update("go_silent", lease.with("silent", true), true, writers) }
  action process_exit = all { lease.holder_alive, update("process_exit", lease.with("holder_alive", false), true, writers) }
  action head_advance = all { not(vacant), update("head_advance", lease.with("head", lease.head + 1), true, writers) }
  action release = all { lease.holder_alive, update("release", lease.with("holder", "").with("holder_alive", false).with("silent", false).with("state", "done"), true, Set()) }
  action step = any { acquire, heartbeat, go_silent, process_exit, head_advance, steal_attempt, release }
  // Select a covering path from step for deterministic regression replay.
  action witness = if (vacant) acquire
    else if (lease.generation == 1) {
      if (event == "acquire" and accepted) acquire
      else if (event == "acquire") heartbeat
      else if (event == "heartbeat") go_silent
      else if (event == "go_silent") steal_attempt
      else if (lease.holder_alive) process_exit
      else steal_attempt
    } else if (lease.generation == 2) release
    else if (event == "acquire") head_advance
    else if (lease.holder_alive) process_exit
    else steal_attempt
  val changed = not(vacant) and before.holder != lease.holder
  val inv_single_writer = all {
    writers.size() <= 1, writers == (if (vacant) Set() else Set(lease.holder)),
    lease.generation >= 0, lease.generation == before.generation + (if (changed) 1 else 0),
    (accepted and (event == "acquire" or event == "steal_attempt")).implies(changed)
  }
  val inv_no_takeover_on_silence = (before.silent and before.holder_alive and event != "release").implies(before.holder == lease.holder and before.generation == lease.generation)
  val inv_no_steal_on_head_mismatch = (event == "steal_attempt" and before.expected_head != before.head).implies(not(accepted) and lease == before)
  val inv = inv_single_writer and inv_no_takeover_on_silence and inv_no_steal_on_head_mismatch
}
