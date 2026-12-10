# Findings lists

Every step that reports findings also writes a machine-readable list of them: `<out>/findings/<step>.jsonl` for `build`, `cppcheck`, `tidy` and `fuzz`, and `<out>/ingest/<check>/findings.jsonl` for an ingested `diagnostics-text` check. The list is one of the step's evidence files, so it is hashed into the step's record and cleared by `fresh_evidence` on a rerun.

Only `build`, `cppcheck`, `tidy`, `fuzz` and ingested `diagnostics-text` checks produce lists; `san` and `test` report failures, not findings, and have none.

## Format

One JSON object per line, UTF-8, `\n` line ends, sorted by `(file, line, col, rule, message)`, with exactly these keys:

```json
{"fingerprint":"4b56f36d0dbb37cbc29c1d1b6aca2025","tool":"compiler","rule":"-Wunused","file":"src/a.c","line":2,"col":5,"message":"unused variable 'x'"}
```

- `tool` - who reported it: `compiler` for `build`, `cppcheck`, `clang-tidy` for `tidy`, `fuzz-replay` for `fuzz`, the check's name for an ingest check;
- `rule` - the detector's id: the trailing `[-W…]` flag of a compiler warning or `-`, the cppcheck error id, the clang-tidy check name, the `[id]` of an ingested diagnostic or `-`;
- `file` - tree-relative for a finding whose file resolves inside `--tree`; `-` when the finding has no location; a `tidy` diagnostic located outside the tree keeps a machine-independent label - `<work>/<rel>` or `<out>/<rel>` under those dirs, the printed path otherwise (toolchain and system headers); an ingested finding whose printed path does not resolve inside `--tree` keeps the path as printed;
- `line` - 1-based, `0` together with `file: "-"` for an unlocated finding;
- `col` - the column the tool reported, `0` when it gives none (always `0` for an unlocated finding);
- `message` - the diagnostic text with tabs and line separators flattened to spaces;
- `fingerprint` - see below.

Rows identical in `(file, line, col, rule, message)` collapse to one line: the list is a set of findings, not a log of reports. That is why a step's `findings` metric counts the list's lines and can be smaller than the number of raw diagnostic lines the step's text summary shows - but only when a tool reports the exact same finding twice; tidy's `diagnostics` metric still counts lines repeated per translation unit, and cppcheck's verdict detail still counts raw in-scope reports; neither changed meaning.

For `tidy` the list holds only real diagnostic headers: a line that merely contains `warning:`/`error:` - a source excerpt, a caret line, a `note:` or the `N warnings treated as errors` trailer - is not a finding, even though tidy's `diagnostics` count and the text summary's "without a location" section still show it.

Every diagnostic that can make a step `FINDINGS` is in the step's list - the accepted step can only judge what is listed:

- `build` - the verdict counts the unique in-tree warnings of `logs/build-warnings.txt` and the list is built from the same lines, so the verdict set and the list are the same set (warnings outside the tree are counted in `warnings_outside` but never reach the verdict);
- `cppcheck` - the verdict counts in-scope reports and `--findings` emits the same in-scope set as rows, so every in-scope finding is listed (exact duplicates collapse to one row, as everywhere);
- `tidy` - the verdict reads the list's length: every located diagnostic, in-tree or labelled outside it, and every unlocated diagnostic header is a row. Diagnostic-shaped lines the list rejects cannot make the step `FINDINGS`; when they are all it saw (`diagnostics` > 0, empty list) the step is `ERROR` "diagnostics not understood" instead of `OK`.
- `fuzz` - one row per sanitizer report entry of `logs/fuzz-<target>.log`, located by the report's in-tree frame (`-`/`0` when it has none, and then the message carries ` in target <name>`). For `ubsan` rows every run of digits outside single-quoted type names is first replaced by `N`: the operand values a report prints are not part of the finding, so two reports at one place with different values collapse to one row.

## Fingerprint v1

`fingerprint` is the first 32 hex digits of SHA-256 over the UTF-8 bytes of `"1"`, `tool`, `rule`, `file`, `text` and `str(ordinal)`, joined by NUL.

`text` is the flagged source line - line `line` of `tree/file`, every whitespace run collapsed to one space and stripped, read as UTF-8 with undecodable bytes replaced. When the finding has no usable location - `file` is `-`, `line` is 0, the file does not resolve to a regular file inside the tree (a `..` or symlink escape is refused and never read) or the line is out of range - `text` is the `message` instead. `ordinal` is the 0-based index of the finding among findings identical in `(tool, rule, file, text)`, ordered by `(line, col, message)`.

No line number is hashed: inserting or deleting code above a finding leaves its fingerprint alone, so the accepted-findings list survives ordinary edits elsewhere in the file. What changes a fingerprint:

- editing the flagged line's text (on purpose - changed code is examined again);
- moving the finding to another file, or to a different rule;
- for a finding whose text falls back to the message - unlocated, or located outside the tree - any change of its message;
- reordering identical lines: two findings on identical source lines with the same rule are told apart only by their order in the file, so deleting the first shifts the second onto its fingerprint (see `docs/limitations.md`).

The fingerprint does not cover the column, the severity or the tool's message for located findings - a reworded diagnostic keeps its fingerprint across a tool upgrade, a renamed rule does not. The column still matters for identity: two reports on one line with the same rule and message but different columns are two findings with ordinals 0 and 1.

## What it is for

The lists are the input of the accepted-findings step (`docs/accepted.md`): a verifier records examined findings by fingerprint in `accepted.toml` and the engine then splits new from accepted. They are deliberately **not** part of `REFERENCE_FILES` - references stay the text summaries, so this change does not alter what `record`/`compare` see.
