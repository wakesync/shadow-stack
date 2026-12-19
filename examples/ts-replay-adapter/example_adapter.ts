#!/usr/bin/env node
/**
 * Example TypeScript ITF trace replay adapter (Node 24+ native TS & Bun).
 *
 * Models a bounded seat-lease allocator (matching common pool/proxy protocols):
 * - At most `capacity` seats may be leased concurrently.
 * - Releasing a seat frees it for subsequent leases.
 * - When REPLAY_MUTANT=1 is set, the mutant drops the capacity check so the
 *   replay harness proves it can catch a protocol violation.
 */

import {
  assertEqual,
  decodeItfBigInt,
  decodeItfMap,
  decodeItfSet,
  runItfReplay,
} from "./itf.ts";

class SeatLeasePool {
  readonly capacity: number;
  readonly mutant: boolean;
  readonly active = new Set<string>();
  readonly owners = new Map<string, string>();
  rejected = 0n;

  constructor(capacity: number, mutant: boolean) {
    this.capacity = capacity;
    this.mutant = mutant;
  }

  acquire(seat: string, owner: string): boolean {
    if (this.active.has(seat)) {
      this.rejected += 1n;
      return false;
    }
    if (!this.mutant && this.active.size >= this.capacity) {
      this.rejected += 1n;
      return false;
    }
    this.active.add(seat);
    this.owners.set(seat, owner);
    return true;
  }

  release(seat: string): void {
    this.active.delete(seat);
    this.owners.delete(seat);
  }
}

// Only explicit comparisons can kill a mutant. Decode and runtime errors
// remain setup failures. Example: expected_kills = { "1" = "active_set" }.
let step = 0;
let killedBy: string | null = null;
function check<T>(actual: T, expected: T, invariant: string, message: string): void {
  if (actual !== expected) killedBy = invariant;
  assertEqual(actual, expected, message);
}

// In typed mode, killed_by: "timeout" with timed_out: false is INCONCLUSIVE.
// Timeout kills require timed_out: true and a nonzero exit, or a harness timeout.
function emitVerdict(phase: "setup" | "verdict"): void {
  console.log(JSON.stringify({
    ss_verdict: 1, phase, killed_by: killedBy, mutant: process.env.REPLAY_MUTANT ?? "",
    trace: process.argv[2] ?? "", step, timed_out: false,
  }));
}

// This demo template toggles only mutant "1" via REPLAY_MUTANT.
runItfReplay((trace, { mutant }) => {
  const pool = new SeatLeasePool(2, mutant);

  for (let idx = 0; idx < trace.states.length; idx += 1) {
    step = idx;
    const state = trace.states[idx];
    const meta = state["#meta"] ?? {};
    const action = typeof meta.action === "string" ? meta.action : "";

    if (action === "init") {
      // Initial state check below.
    } else if (action === "acquire") {
      const seat = String(meta.seat ?? "");
      const owner = String(meta.owner ?? "");
      pool.acquire(seat, owner);
    } else if (action === "release") {
      const seat = String(meta.seat ?? "");
      pool.release(seat);
    } else {
      throw new Error(`State ${idx}: unknown ITF action '${action}'`);
    }

    const expectedActive = decodeItfSet<string>(state.active).slice().sort();
    const actualActive = Array.from(pool.active).sort();
    check(
      JSON.stringify(actualActive),
      JSON.stringify(expectedActive),
      "active_set",
      `State ${idx}: active set mismatch`,
    );

    const expectedOwners = decodeItfMap<string, string>(state.owners).sort((a, b) =>
      a[0].localeCompare(b[0]),
    );
    const actualOwners = Array.from(pool.owners.entries()).sort((a, b) =>
      a[0].localeCompare(b[0]),
    );
    check(
      JSON.stringify(actualOwners),
      JSON.stringify(expectedOwners),
      "owner_map",
      `State ${idx}: owner map mismatch`,
    );

    const expectedRejected = decodeItfBigInt(state.rejected);
    check(pool.rejected, expectedRejected, "rejected_count", `State ${idx}: rejected counter mismatch`);
  }
  emitVerdict("verdict");
}).catch((err: unknown) => {
  emitVerdict(killedBy === null ? "setup" : "verdict");
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[ts-replay-adapter] FAIL: ${msg}\n`);
  process.exitCode = 1;
});
