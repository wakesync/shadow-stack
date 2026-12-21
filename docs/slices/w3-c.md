# W3-C: Rust evidence gates

On stable Rust the scanner cannot verify generated tokens or build-time configuration. Clippy, Verus and Kani reject local `macro_rules!` definitions. All gates reject local `proc-macro` crates and active build scripts (`build.rs` or another `custom-build` target). Standard library macros and external registry derives such as `serde::Deserialize` remain supported.

Run `shadow-stack rust TOOL` from the Cargo root with `test`, `clippy`, `verus`, `kani` or `dst`. Success prints counts per invocation. Optional v2 settings:

```toml
[rust]
timeout = 300 # seconds per command, positive, at most 86400
entry = "src/lib.rs" # Verus entry point
no_default_features = true
features = ["fast", "fast,io"]
```

Tests run defaults first, then optionally no defaults, then each feature string with defaults. Matrix defaults to empty/off. Each test job needs positive aggregate passes and paired running/summary counts, with zero ignored tests and no filtering in recorded runs. Workspace test and DST jobs match stdout successes against the full `--list` inventory, including doctests for the test gate. After a no-run build, each distinct unit or integration test name runs via `--exact` across matching targets; only these live selections may filter siblings. Rustdoc runs separately. A test can still forge its own success via stdout and `process::exit(0)`; this is not process attestation. Clippy runs the same matrix across all targets. Clippy requires a Finished line and no warning/error diagnostics with `-D warnings -D clippy::all`. Inner allow and expect attributes and manifest Rust or Clippy allow levels are rejected. Encoded rustflags and wrapper environment variables are reset. Local dependencies must stay inside scanned paths. Live runs assume trusted projects, ancestor configuration, toolchain, caches and PATH, not a sandbox. Repo Cargo configuration, toolchain overrides, disabled harnesses and Kani metadata for Kani runs are rejected. Temporary homes share only registry and git caches from Cargo home. Target is pinned to this checkout's `target`; redirected paths including external manifest links fail. Bind mounts are not detected. Use ordinary relative file names without spaces or symlinks.

Verus always uses `--no-cheating`. Verus and Kani scan Rust files except root-level `.git`, `.venv` and `target`, including inactive branches. Token checks are conservative, not macro expansion or alias resolution. Require one positive Verus summary without errors, or successful Kani statuses matching a mandatory Complete total and any harness headers. Unreachable checks, missed covers and stub warnings fail. Reject path attributes, file inclusion, proof escapes, aliases of assume/admit, Kani stubs, should_panic and nonpositive or computed unwind bounds. Only direct kani::assume predicates containing a symbolic identifier are eligible; this heuristic cannot prove satisfiability.

For recorded successful invocations append `--output-dir logs` with stdout for tests and otherwise combined output in `logs/test-0.txt`, `logs/test-1.txt`, etc., or `logs/verus-0.txt` and similarly for other tools. Logs are trusted captures, not proof of flags or exit status. Same manifest and source checks apply.

MadSim/Turmoil: `cargo test --workspace --test dst -- --exact NAME --test-threads=1 --show-output` must execute tests and print one `SS_DST ` prefixed JSON object per run on its own line. Offline `dst-0.txt` contains just JSON, an array, or JSONL without prefixes. Example:

```json
{"seed":42,"steps":10,"invariants_checked":2,"verdict":"PASS"}
```

Seeds must be unique. Use positive integers for seed, steps and/or cases, and invariants_checked. Optional failed_invariants must be empty; shrunk_counterexample is diagnostic metadata. This parser does not reproduce failures or implement the generic DST contract.

See `templates/rust-itf-adapter` for W2-B replay. Verified offline Cargo tests and live test/Clippy on a temporary copy, including Python replay parsing of baseline, killed and setup cases. Fixture tests ran on Python 3.12 and 3.13; Verus/Kani were fixture-only.

Fixtures use `.txt` for console transcripts and `.json` for DST. Live capture is bounded (64 KiB per stream); truncation fails closed. With isolated HOME, export real RUSTUP_HOME and CARGO_HOME. The CLI returns 127 for missing executables/subcommands and 124 on timeout, killing the process group. W3-Z must declare required_tools, pin [toolchain] versions and wire doctor/preflight. The current runner calls normal nonzero child exits FAILED, even 124/127; only runner-level missing tools/timeouts or failed preflight yield INFRA_FAIL for these cases. Mapping child codes requires runner integration.
