# Expected test failures (fork: exaforce runtime patches)

`exaforce/_schema_patches` prunes keys from the LLM structured-output schema,
and `exaforce/_filter_patches` removes findings the meta-analyzer did not
confirm from the risk score, which upstream (since 2.13) only annotates. The upstream tests that assert the
un-pruned shape, or that an unconfirmed finding is retained, therefore fail.
Those tests are kept at upstream parity on purpose — no deselect markers, no
`xfail` decorators, no edits — so an upstream sync never conflicts in them.

They are marked `xfail(strict=True)` at collection time by the fork-owned
`conftest.py` at the repo root, which is not upstream-tracked. CI
(`.github/workflows/ci.yml` → `make test-ci`) therefore stays green, and the
expectation is machine-checked in both directions:

- a genuine new failure in one of these files still fails the run, instead of
  hiding inside a documented block of expected noise;
- if an upstream sync ever makes one of these pass again, `strict` turns the
  XPASS into a failure — so the stale entry gets noticed rather than quietly
  masking the fact that the fork patch no longer changes anything.

Keep this list in sync with `conftest.py`. An entry without a `[param]` suffix
covers every parameter of that test.

## Schema pruning (`exaforce/_schema_patches.py`)

Each fails with an `AssertionError`, `KeyError` or `AttributeError` about a
pruned key (`explanation`, `intent`, `impact`, `overall_assessment`) being
absent — never an import/collection error. All modes.

- `tests/nodes/test_llm_analyzer_base.py::TestLLMAnalysisResult::test_to_finding`
- `tests/nodes/test_llm_analyzer_base.py::TestLLMAnalysisResult::test_model_dump`
- `tests/nodes/test_llm_analyzer_base.py::TestMetaAnalyzerResult::test_intent_validation`
- `tests/nodes/test_semantic_quality_policy.py::TestFixtureMaliciousSkill::test_malicious_skill_findings_preserve_metadata`
- `tests/nodes/test_meta_analyzer.py::test_valid_stringified_meta_fields_are_supported`
- `tests/nodes/test_meta_analyzer.py::test_optional_prose_assessment_keeps_finding_verdict` (3 params)
- `tests/test_batch_scan_security.py::test_compat_meta_repairs_soft_fields_before_validation` (4 params)

## Post-filter (`exaforce/_filter_patches.py`) — `semantic` and `none`

Upstream 2.13 (#393) stopped the meta-analyzer from removing anything: a
finding it denies, omits, or confirms below 0.6 confidence is kept and tagged
`llm-unconfirmed`. The fork restores the pre-2.13 filtering on top of that
(see the module docstring) by zeroing the confidence of the findings it drops
and tagging them `llm-rejected` — not by omitting them, because upstream's
`findings` state channel merges by id and `report` scores every finding in it,
so an omitted finding comes back at full weight. Upstream tests that only
assert an unconfirmed finding is retained therefore pass; the ones below
assert its confidence is untouched, or a risk band that depends on it. Failed
batches never reach the filter and stay fail-closed, as upstream. All pass
under `=upstream`.

- `tests/nodes/test_meta_analyzer.py::test_documentation_framed_finding_survives_provider_outcome_matrix`
- `tests/nodes/test_meta_analyzer.py::test_finding_clones_preserve_security_metadata_and_confidence`
- `tests/nodes/analyzers/test_documentation_reconstruction.py::test_entrypoint_json_is_complete_without_suppressing_other_findings[llm-array]`
- `tests/nodes/analyzers/test_documentation_reconstruction.py::test_entrypoint_json_is_complete_without_suppressing_other_findings[llm-blockquote-fence]`

The last two run the CLI with a stubbed model whose meta-analyzer returns an
empty verdict list. The fork treats that as "never adjudicated" and keeps only
CRITICAL/HIGH on the floor, so the batch's MEDIUM/LOW findings leave the score
and the risk band falls from CAUTION to SAFE. The `--no-llm` parameters of the
same test pass.

### `none` only

`none` drops LLM-backed CRITICAL/HIGH too, which inverts one more:

- `tests/nodes/test_llm_analyzer_base.py::TestApplyFilterSeverityFloor::test_critical_unconfirmed_kept_with_llm_unconfirmed_tag`

## Captured

`uv run pytest tests/ -q` (2026-10-26, upstream 2.13.1; `addopts` already
excludes `integration` and `provider`):

```
semantic (default)  12190 passed, 14 skipped, 137 deselected, 20 xfailed
none                12189 passed, 14 skipped, 137 deselected, 21 xfailed
upstream            12194 passed, 14 skipped, 137 deselected, 16 xfailed
```

The xfails are 12 schema-pruning entries (counting parameters) plus 4
pre-existing upstream xfails in every mode, the 4 post-filter entries under
`semantic` and `none`, and the one `none`-only entry. Nothing fails in any mode.
