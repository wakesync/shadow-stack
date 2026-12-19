# Spec to Code Playbook

1. Write invariants before editing implementation code.
2. Encode stateful protocols in Quint with `covered_files` and `last_checked_sha` (or `last_checked_digest`) headers.
3. Generate non-empty ITF traces (`quint run --invariant=inv --mbt --out-itf=...`) and wire a per-language replay adapter into real code.
4. Prove the replay adapter can fail (each `REPLAY_MUTANT=<name>` must report a verdict-phase mismatch matching `expected_kills`).
5. Implement the smallest change that satisfies the spec, then run `shadow-stack gate all`.
6. Check `shadow-stack drift` after any edit to covered implementation files; re-verify the spec before updating the anchor.
