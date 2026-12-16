# Review Guidelines

## Critical Areas

- `sw-audit` (entry point): the five locations (engine directory, `--tree`, `--vav`, `--out`, `--work`) are independent. Flag any code that computes one from another, writes under the engine directory, `--tree` or `--vav`, or adds a default that places output inside one of them.
- `steps/*.sh`, `lib/common.sh`: a step that could not do its work must end as `ERROR`, never as `OK` or `SKIP`. Flag any path where a missing log, a missing tool, an empty result file or a crashed tool leaves the verdict `OK`.
- `steps/probe.sh`: a detector that does not report its probe must be `SILENT` and make the step `ERROR`. Flag changes that loosen a pattern in `PROBE_EXPECT`, or that add a detector to a later step without a probe for it.
- `tools/project_config.py`: the project description (project.toml) is data, never code. Flag any key whose value is executed, expanded by a shell, or used as a path without rejecting absolute paths and `..` components; flag acceptance of unknown keys.
- `steps/scope.sh`, `tools/scope.py`, `tools/policy_config.py`: flag any path where a missing input or an unreadable policy yields `OK`, a tolerance that matches by substring or glob, or policy values executed or expanded.
- `lib/common.sh` (`dir_digest`, `git_id`, `ensure_run_id`) and `steps/provenance.sh`: flag changes that make the content digest depend on the machine (absolute paths, locale, file order, timestamps) or that let a caller override the run id.
- `lib/reference.sh` and the `record`/`compare` commands of `sw-audit`: flag any path where compare or record writes into `--out`, treats a missing file as identical, or exits 0/1 when the basis differs. `--ref` may lie inside the engine checkout (the sample's own reference does) and must only be disjoint from `--out`.

## Conventions

- Every file in `steps/` starts with a header naming what the step checks, the norm it serves and the evidence files it writes. The norm line follows the grammar checked by `tests/test_norm_citations.py`, and the section heading must equal the one in `norms/gost-r-iec-60880-2010.tsv`. Flag a new step without it, and an English "paraphrase" that claims more than the clause says.
- A run never uses the network and never installs or builds tools; only `setup/install-tools.sh` may. Flag `curl`, `wget`, `git clone`, `git fetch`, `pip` or `apt` reached from `sw-audit`, `lib/` or `steps/`.
- No tool version is pinned in the engine; versions are recorded in the run's versions log. Flag version comparisons that silently change behaviour instead of recording or failing.
- The repository is in English; Russian appears only inside norm citations, `norms/`, the report template `report/`, the report texts in `tools/report.py` and the tests that assert them. Flag names of organisations, products, people, hosts or private repositories anywhere, including fixtures and test data; the report template may name GitLab Runner, the source of the `--job` launch facts.
- Require that a limitation discovered or introduced by a change is added to `docs/limitations.md` in the same pull request.

## Anti-patterns to Flag

- Flag `eval` or unquoted expansion of anything read from `--tree` or `--vav`; the single `eval` of the `tools/project_config.py`/`tools/policy_config.py` output in `sw-audit` relies on `shlex.quote` and must stay the only one.
- Flag `grep` patterns built from paths without escaping, and summaries that embed absolute paths, addresses or timestamps: summaries are compared byte for byte against references.
- Flag a behaviour change in `sw-audit`, `lib/` or `steps/` with no test in `tests/` that would fail without it.

## Ignore

- Skip `LICENSE`.
- Skip spelling in `norms/gost-r-iec-60880-2010.tsv`: text inside headings is copied from the published text on purpose.
- Skip deliberate defects in `probe/`: each probe exists to be caught by a tool.

## Language

- Write review comments in English.
