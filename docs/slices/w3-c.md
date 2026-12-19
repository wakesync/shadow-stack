# W3-C: Rust evidence gates

Run `shadow-stack rust TOOL` from the Cargo root with `test`, `clippy`, `verus`, `kani` or `dst`. Success prints counts per invocation. Optional v2 settings:

```toml
[rust]
timeout = 300 # seconds per command, positive, at most 86400
entry = "src/lib.rs" # Verus entry point
no_default_features = true
features = ["fast", "fast,io"]
```

Tests run defaults first, then optionally no defaults, then each feature string with defaults. Matrix defaults to empty/off. Every job must execute tests. Clippy requires a Finished line and no warning/error diagnostics with `-D warnings`. Live runs assume trusted projects, Cargo config, HOME and PATH, not a sandbox. Target is pinned to this checkout's `target`; redirected paths including external manifest links fail. Bind mounts are not detected. Use ordinary relative file names without spaces or symlinks.

Verus always uses `--no-cheating`. Verus and Kani scan Rust files except `.git`, `.venv` and `target`, including inactive branches. Token checks are conservative, not macro expansion or alias resolution. Require one positive Verus summary without errors, or successful Kani statuses matching harness headers or Complete totals.

For recorded successful invocations append `--output-dir logs` with combined output in `logs/test-0.txt`, `logs/test-1.txt`, etc., or `logs/verus-0.txt` and similarly for other tools. Logs are trusted captures, not proof of flags or exit status. Same manifest and source checks apply.

MadSim/Turmoil: `cargo test --test dst -- --nocapture` must execute tests and print one `SS_DST ` prefixed JSON object per run on its own line. Offline `dst-0.txt` contains just JSON, an array, or JSONL without prefixes. Example:

```json
{"seed":42,"steps":10,"invariants_checked":2,"verdict":"PASS"}
```

Use positive integers for seed, steps and/or cases, and invariants_checked. Optional failed_invariants must be empty; shrunk_counterexample is diagnostic metadata. This parser does not reproduce failures or implement the generic DST contract.

See `templates/rust-itf-adapter` for W2-B replay. Verified offline Cargo tests and live test/Clippy on a temporary copy, including Python replay parsing of baseline, killed and setup cases. Fixture tests ran on Python 3.12 and 3.13; Verus/Kani and DST were fixture-only.
