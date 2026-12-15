# TypeScript / Node / Bun ITF Replay Adapter Pack

Zero-dependency Quint ITF trace replay helper compatible with both Node 24+ native TypeScript (`node adapter.ts`) and Bun (`bun run adapter.ts`).

## Files

- `itf.ts`: typed ITF JSON loader and decoders (`decodeItfBigInt`, `decodeItfSet`, `decodeItfMap`, `assertEqual`, `runItfReplay`).
- `example_adapter.ts`: runnable seat-lease pool replay adapter supporting `REPLAY_MUTANT=1`.
- `example.itf.json`: sample ITF trace using Quint's `#set`, `#map`, and `#bigint` encodings.

## Quick Run

```bash
# Node 24+ native TypeScript (zero build step)
node examples/ts-replay-adapter/example_adapter.ts examples/ts-replay-adapter/example.itf.json
REPLAY_MUTANT=1 node examples/ts-replay-adapter/example_adapter.ts examples/ts-replay-adapter/example.itf.json

# Bun
bun run examples/ts-replay-adapter/example_adapter.ts examples/ts-replay-adapter/example.itf.json
REPLAY_MUTANT=1 bun run examples/ts-replay-adapter/example_adapter.ts examples/ts-replay-adapter/example.itf.json
```

## Wiring in `shadow-stack.toml`

```toml
[[replay.adapters]]
name = "protocol-itf"
trace_glob = "specs/traces/*.itf.json"
command = ["node", "tests/replay_adapter.ts"]
mutant_env_var = "REPLAY_MUTANT"
mutant_env_value = "1"
require_mutant_fail = true
timeout_seconds = 60
```

Or scaffold directly into any TypeScript repo with:

```bash
shadow-stack init --with-replay ts
```
