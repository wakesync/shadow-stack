# W3-D: structural gates and architecture

The two-sided matrix concept and test strategy are adapted from
[wakesync/swarmlab](https://github.com/wakesync/swarmlab) (MIT), specifically
`scripts/arch_lint.py` and `tests/test_arch_matrix.py`.

```toml
[patch_guard]
frozen_paths = ["rules/anti-cheat/**"]

[[structural]]
name = "anti-cheat"
engine = "ast-grep"
rules = "rules/anti-cheat"
paths = ["tests"]
allow_unmatched = true

[arch]
package = "example"
src_root = "src"
[arch.layers]
__init__ = []
cli = ["core"]
core = []
```

Run `shadow-stack arch check --json`. Each immediate module or directory is a
layer; nested files share the directory's layer. Package imports and exports
that are not submodules map to `__init__`. Static imports count even inside
functions and type guards. Dynamic imports are outside this model. `['*']`
permits known layers; explicit edges must be used. `fail_on_unknown` and
`fail_on_unused_edges` default to true.

Run `shadow-stack structural check --name anti-cheat --json` with the named
engine installed. Execution checks the active config (including `--config`)
for frozen coverage and rejects potentially overlapping `allow_frozen` globs.
Rules use a dependency-free YAML subset: two-space block mappings, plain or
quoted strings, JSON flow values, and `---` documents. For Opengrep use a
`rules:` sequence with `- id: ...` entries or JSON-compatible YAML. Supply a
unique id, message and top-level note per rule. The runner retains notes in
reports and removes them before passing rules to Opengrep. Only normalized
rules are staged in an isolated directory. Native grammar references require
explicit `trusted_grammars = true`; a controlled `sgconfig.yml` in the temporary
working directory prevents project and ancestor discovery. The ast-grep
scan includes hidden and ignored files except `.git` and `.venv`. Preflight
rejects links (including directory links), and rejects binary, non-UTF-8 or
larger-than-2-MiB sources for enabled starter languages. This conservative
limit avoids silent engine omissions. Opengrep runs with `--disable-nosem`.
The SHA-256 digest covers sorted relative filenames and bytes, each prefixed
by its eight-byte big-endian length.

`matches` counts engine findings per declared ID, including zeros. The default
fails on any zero, so use known positive probes to test coverage and inspect
`unmatched`. Blocking findings still fail on probes. Set `allow_unmatched`
for clean production targets as above. Info or ratchet findings only increment
`suppressions`. The starter rules use AST shapes and local text, not data flow:
for example the Python echo rule checks an adjacent return-value assignment,
and aliases such as `skip = pytest.mark.skip` are not resolved. Use a literal
reason or test title with a ticket like `QA-123`; UTF, SHA, ISO and RFC numbers
are not tickets. Conditions do not count and focused tests always fail.
Each language has a blocking scanner-directive rule for `ast-grep-ignore`
and `nosemgrep`. A separate comment AST query includes JS-family HTML
comments and Rust doc comments, since directives can hide their own scan
finding. Other lint and type suppressions, Rust allow/expect and unsafe
remain informational. Architecture checks cover `.py` and `.pyi` only,
not native `*.so` or `*.pyd` modules.

## W3-Z integration handoff

- Bind `rules_digest` to gate receipts and cache/replay validation.
- Declare each configured engine (`ast-grep` or `opengrep`) in `required_tools`
  and pin versions in `[toolchain]`.
- Install `ast-grep-cli==0.51.4` in CI and require the live tests to run, not skip.
- Review existing optional-tool skips for ticketed reasons before enabling the
  blocking pack on the repository itself.
