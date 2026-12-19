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
engine installed. Use the repository's `shadow-stack.toml` for freeze validation.
Rules use a dependency-free YAML subset: two-space block mappings, plain or
quoted strings, JSON flow values, and `---` documents. For Opengrep use a
`rules:` sequence with `- id: ...` entries or JSON-compatible YAML. Supply a
unique id, message and top-level note per rule. The runner retains notes in
reports and removes them before passing rules to Opengrep. Only normalized
rules are staged in an isolated directory. Native grammar references require
explicit `trusted_grammars = true`; project sgconfig is not auto-loaded.
The SHA-256 digest covers sorted relative filenames and bytes, each prefixed
by its eight-byte big-endian length.

`matches` counts engine findings per declared ID, including zeros. The default
fails on any zero, so use known positive probes to test coverage and inspect
`unmatched`. Blocking findings still fail on probes. Set `allow_unmatched`
for clean production targets as above. Info or ratchet findings only increment
`suppressions`. The starter rules use AST shapes and local text, not data flow:
for example the Python echo rule checks an adjacent return-value assignment,
and skip reasons use tickets like `QA-123` on the matched node.
