// shadow-stack: covered_files: src/shadow_stack/lanes.py
// shadow-stack: last_checked_digest: 6b6a512333fb44f8c8ebf88d8716317b28a7b52227cd009477e56a7e3255f3ec
// Model single ownership, monotonic fencing and guarded takeover. Replay compares
// acceptance, recorded head, generation, owner and real process liveness on disk.
module lane_lease {
  type Lease = {holder: str, generation: int, holder_alive: bool, silent: bool, head: int, expected_head: int, state: str}
  pure val empty = {holder: "", generation: 0, holder_alive: false, silent: false, head: 0, expected_head: 0, state: "done"}
  var lease: Lease
  var before: Lease
  var writers: Set[str]
  var event: str
  var accepted: bool
  var stale_accepted: bool
  action init = all { stale_accepted' = false, lease' = empty, before' = empty, writers' = Set(), event' = "init", accepted' = false }
  val other = if (lease.holder == "lane_a") "lane_b" else "lane_a"
  val vacant = lease.holder == ""
  action update(label: str, result: Lease, ok: bool, owners: Set[str]): bool = all {
    stale_accepted' = (stale_accepted or (label == "stale_write" and ok)),
    event' = label, before' = lease, lease' = result, accepted' = ok, writers' = owners
  }
  action claim(label: str, ok: bool): bool = {
    val fresh = {holder: other, generation: lease.generation + 1, holder_alive: true, silent: false, head: lease.head, expected_head: lease.head, state: "running"}
    val remaining = if (lease.holder_alive) writers else writers.exclude(Set(lease.holder))
    update(label, if (ok) fresh else lease, ok, if (ok) remaining.union(Set(other)) else writers)
  }
  action acquire = claim("acquire", vacant)
  action steal_attempt = all { not(vacant), claim("steal_attempt", not(lease.holder_alive) and lease.head == lease.expected_head) }
  action refresh(label: str, generation: int): bool = {
    val ok = generation == lease.generation
    update(label, if (ok) lease.with("silent", false).with("expected_head", lease.head) else lease, ok, writers)
  }
  action heartbeat = all { lease.holder_alive, refresh("heartbeat", lease.generation) }
  action stale_write = all { lease.holder_alive, refresh("stale_write", lease.generation - 1) }
  action go_silent = all { lease.holder_alive, update("go_silent", lease.with("silent", true), true, writers) }
  action process_exit = all { lease.holder_alive, update("process_exit", lease.with("holder_alive", false), true, writers) }
  action head_advance = all { not(vacant), update("head_advance", lease.with("head", lease.head + 1), true, writers) }
  action release = all { lease.holder_alive, update("release", lease.with("holder", "").with("holder_alive", false).with("silent", false).with("state", "done"), true, Set()) }
  action recover = all { not(vacant), claim("recover", not(lease.holder_alive)) }
  // Cover all four refusal guards before exploring arbitrary interleavings.
  action step = if (lease.generation == 0) acquire
    else if (lease.generation == 1) {
      if (event == "acquire" and accepted) acquire
      else if (event == "acquire") head_advance
      else if (event == "head_advance" and lease.head == 1) heartbeat
      else if (event == "heartbeat") go_silent
      else if (event == "go_silent") steal_attempt
      else if (event == "steal_attempt" and lease.holder_alive) head_advance
      else if (lease.holder_alive) process_exit
      else if (event == "process_exit") steal_attempt
      else recover
    } else if (lease.generation == 2 and event == "recover") stale_write
    else any { acquire, stale_write, heartbeat, go_silent, process_exit, head_advance, steal_attempt, recover, release }
  val changed = not(vacant) and before.holder != lease.holder
  val inv_single_writer = all {
    writers.size() <= 1, writers == (if (vacant) Set() else Set(lease.holder)),
    lease.generation >= 0, lease.generation == before.generation + (if (changed) 1 else 0),
    (accepted and (event == "acquire" or event == "steal_attempt")).implies(changed)
  }
  val inv_no_takeover_on_silence = (before.silent and before.holder_alive and event != "release").implies(before.holder == lease.holder and before.generation == lease.generation)
  val inv_no_steal_on_head_mismatch = (event == "steal_attempt" and before.expected_head != before.head).implies(not(accepted) and lease == before)
  val inv_recovery = (event == "recover" and accepted).implies(not(before.holder_alive) and changed and lease.expected_head == lease.head)
  val inv_refresh = (event == "heartbeat").implies(lease.expected_head == lease.head)
  // True by construction here; replay catches the stale-generation-write mutant in code.
  val inv_no_stale_generation_write = not(stale_accepted)
  val inv = inv_no_stale_generation_write and inv_recovery and inv_refresh and inv_single_writer and inv_no_takeover_on_silence and inv_no_steal_on_head_mismatch
}
