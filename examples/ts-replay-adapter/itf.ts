/**
 * Zero-dependency Quint ITF (Informal Trace Format) replay helper for
 * Node 24+ native TypeScript and Bun.
 *
 * Usage:
 *   import { decodeItfBigInt, decodeItfMap, decodeItfSet, runItfReplay } from "./itf.ts";
 */

import { readFileSync } from "node:fs";

export interface ItfState {
  "#meta"?: {
    index?: number;
    action?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface ItfTrace {
  "#meta"?: Record<string, unknown>;
  vars: string[];
  states: ItfState[];
}

export interface ReplayContext {
  tracePath: string;
  mutant: boolean;
}

export function loadItfTrace(tracePath: string): ItfTrace {
  const raw = readFileSync(tracePath, "utf8");
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`ITF trace ${tracePath}: root must be a JSON object`);
  }
  const obj = parsed as Record<string, unknown>;
  if (!Array.isArray(obj.states) || obj.states.length === 0) {
    throw new Error(`ITF trace ${tracePath}: missing non-empty 'states' array`);
  }
  const vars = Array.isArray(obj.vars)
    ? obj.vars.filter((v): v is string => typeof v === "string")
    : [];
  return {
    "#meta":
      typeof obj["#meta"] === "object" && obj["#meta"] !== null
        ? (obj["#meta"] as Record<string, unknown>)
        : undefined,
    vars,
    states: obj.states as ItfState[],
  };
}

export function decodeItfBigInt(value: unknown): bigint {
  if (typeof value === "bigint") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new Error('Expected a safe integer; use {"#bigint": "..."} for larger integers');
    }
    return BigInt(value);
  }
  if (
    typeof value === "object" &&
    value !== null &&
    "#bigint" in value &&
    typeof (value as Record<string, unknown>)["#bigint"] === "string"
  ) {
    return BigInt((value as Record<string, string>)["#bigint"]);
  }
  throw new Error(`Expected ITF bigint/int, got ${JSON.stringify(value)}`);
}

export function decodeItfSet<T = unknown>(value: unknown): T[] {
  if (Array.isArray(value)) {
    return value as T[];
  }
  if (
    typeof value === "object" &&
    value !== null &&
    "#set" in value &&
    Array.isArray((value as Record<string, unknown>)["#set"])
  ) {
    return (value as { "#set": T[] })["#set"];
  }
  throw new Error(`Expected ITF set, got ${JSON.stringify(value)}`);
}

export function decodeItfMap<K = unknown, V = unknown>(value: unknown): Array<[K, V]> {
  if (
    typeof value === "object" &&
    value !== null &&
    "#map" in value &&
    Array.isArray((value as Record<string, unknown>)["#map"])
  ) {
    const entries = (value as { "#map": unknown[] })["#map"];
    const out: Array<[K, V]> = [];
    for (const pair of entries) {
      if (!Array.isArray(pair) || pair.length !== 2) {
        throw new Error(`Malformed ITF #map entry: ${JSON.stringify(pair)}`);
      }
      out.push([pair[0] as K, pair[1] as V]);
    }
    return out;
  }
  throw new Error(`Expected ITF map, got ${JSON.stringify(value)}`);
}

export function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

export async function runItfReplay(
  handler: (trace: ItfTrace, ctx: ReplayContext) => void | Promise<void>,
  argv: string[] = process.argv.slice(2),
  env: Record<string, string | undefined> = process.env,
): Promise<void> {
  const tracePath = argv[0];
  if (!tracePath) {
    throw new Error("Usage: replay_adapter.ts <trace.itf.json>");
  }
  const trace = loadItfTrace(tracePath);
  const mutant = env.REPLAY_MUTANT === "1";
  await handler(trace, { tracePath, mutant });
}
