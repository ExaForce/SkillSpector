# SPDX-License-Identifier: Apache-2.0
"""Fork-owned pytest hook: xfail the upstream tests the exaforce patches invert.

``exaforce/_schema_patches`` prunes keys from the LLM structured-output schema,
so the upstream tests that assert the un-pruned shape fail.

Fork policy is to keep upstream test files byte-identical — no deselect
markers, no ``xfail`` decorators, no edits — so an upstream sync never
conflicts in them. This file satisfies that: it lives at the repo root, is not
upstream-tracked, and attaches the marker at collection time.

``strict=True`` is the point. A doc that merely lists the expected failures
cannot tell a genuine regression from the expected noise, and cannot notice
when an upstream sync makes one of these pass again. Under strict xfail both
show up: an unexpected failure elsewhere in the file still fails the run, and
an XPASS here fails too — meaning the fork patch no longer changes this
behavior, so re-check the patch and drop the entry.

``exaforce/_filter_patches`` removes meta-analyzer-unconfirmed findings from
the risk score, which upstream (since 2.13) only annotates. It does so by
zeroing their confidence rather than omitting them (upstream's report re-adds
an omitted finding at full weight), so the upstream tests that merely assert an
unconfirmed finding is *retained* pass; only the ones that assert its
confidence is untouched, or a risk band that depends on it, fail in
``semantic`` and ``none`` and pass in ``=upstream``, so they are marked
conditionally on the resolved mode. Under ``none`` the floor is empty even for
LLM-backed findings, which inverts one more upstream test. Fork-side coverage
lives in ``tests/exaforce/test_patches.py``.

Entries name a test without its parameter suffix when every parameter fails.

Keep this list in sync with ``docs/superpowers/EXPECTED_TEST_FAILURES.md``.
"""

from __future__ import annotations

import pytest

_SCHEMA_PRUNING_REASON = (
    "exaforce _schema_patches prunes explanation/remediation/intent/impact/"
    "overall_assessment from the LLM structured-output schema; upstream asserts "
    "the un-pruned shape"
)

_POST_FILTER_REASON = (
    "exaforce _filter_patches zeroes the confidence of findings the meta-analyzer "
    "did not confirm so they stop counting toward the risk score; upstream keeps "
    "them at full weight"
)

_NO_FLOOR_REASON = (
    "SKILLSPECTOR_META_SEVERITY_FLOOR=none empties the floor for every finding, "
    "including LLM-backed ones; upstream asserts the floor"
)

_SCHEMA_PRUNING = (
    "tests/nodes/test_llm_analyzer_base.py::TestLLMAnalysisResult::test_to_finding",
    "tests/nodes/test_llm_analyzer_base.py::TestLLMAnalysisResult::test_model_dump",
    "tests/nodes/test_llm_analyzer_base.py::TestMetaAnalyzerResult::test_intent_validation",
    "tests/nodes/test_semantic_quality_policy.py::TestFixtureMaliciousSkill"
    "::test_malicious_skill_findings_preserve_metadata",
    # MetaAnalyzerResult.overall_assessment and MetaAnalyzerFinding.impact.
    "tests/nodes/test_meta_analyzer.py::test_valid_stringified_meta_fields_are_supported",
    "tests/nodes/test_meta_analyzer.py::test_optional_prose_assessment_keeps_finding_verdict",
    "tests/test_batch_scan_security.py::test_compat_meta_repairs_soft_fields_before_validation",
)

# Inverted whenever the post-filter is active ("semantic" and "none").
_POST_FILTER = (
    # Assert the unconfirmed finding's confidence survives review unchanged.
    "tests/nodes/test_meta_analyzer.py"
    "::test_documentation_framed_finding_survives_provider_outcome_matrix",
    "tests/nodes/test_meta_analyzer.py"
    "::test_finding_clones_preserve_security_metadata_and_confidence",
    # The fixture's meta-analyzer returns an empty verdict list, so the batch's
    # MEDIUM/LOW findings leave the score (fail-closed keeps only CRITICAL/HIGH)
    # and the risk band drops from CAUTION to SAFE. The --no-llm params pass.
    "tests/nodes/analyzers/test_documentation_reconstruction.py"
    "::test_entrypoint_json_is_complete_without_suppressing_other_findings[llm-array]",
    "tests/nodes/analyzers/test_documentation_reconstruction.py"
    "::test_entrypoint_json_is_complete_without_suppressing_other_findings[llm-blockquote-fence]",
)

# Only inverted by the fully-empty floor; passes under "semantic" and "upstream".
_NO_FLOOR_ONLY = (
    "tests/nodes/test_llm_analyzer_base.py::TestApplyFilterSeverityFloor"
    "::test_critical_unconfirmed_kept_with_llm_unconfirmed_tag",
)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Attach ``xfail(strict=True)`` to the upstream tests the fork patches invert."""
    from skillspector.exaforce._filter_patches import resolve_mode

    mode = resolve_mode()
    expected = dict.fromkeys(_SCHEMA_PRUNING, _SCHEMA_PRUNING_REASON)
    if mode != "upstream":
        expected.update(dict.fromkeys(_POST_FILTER, _POST_FILTER_REASON))
    if mode == "none":
        expected.update(dict.fromkeys(_NO_FLOOR_ONLY, _NO_FLOOR_REASON))
    for item in items:
        reason = expected.get(item.nodeid) or expected.get(item.nodeid.split("[", 1)[0])
        if reason is not None:
            item.add_marker(pytest.mark.xfail(reason=reason, strict=True))
