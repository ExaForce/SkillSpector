# SPDX-License-Identifier: Apache-2.0
"""Control how far the meta-analyzer LLM verdict removes findings (fork behavior).

Since 2.13 (#393), upstream ``LLMMetaAnalyzer.apply_filter`` never drops a
finding: every one it does not confirm (LLM denied, omitted, or answered with
confidence < 0.6) is kept, tagged ``llm-unconfirmed`` and stamped with
``evidence["llm_review_outcome"]``. Before 2.13 upstream kept only unconfirmed
CRITICAL/HIGH findings — a severity floor against a skill talking the LLM into
dropping a real finding — and dropped unconfirmed MEDIUM/LOW. Either way the
protection covers *every* finding, including the LLM-backed analyzers (semantic
``SQP-*``/``SDI-*``/``SSD-*`` and the ``TP4`` description-behavior check), so
it shields first-pass LLM findings from a second LLM's re-verification as much
as it shields static regex hits.

The fork re-imposes the pre-2.13 filtering as a post-filter over upstream's
output, keyed on that outcome stamp. ``confirmed`` findings, and the
``SC9``/``SC10`` rules upstream never submits for review, always pass through.

"Dropping" cannot mean omitting the finding from ``apply_filter``'s return
value. Since 2.13 the ``findings`` state channel merges by id and never
deletes, ``finalize_ledger`` re-selects every finding, and ``report`` scores
``state["findings"]`` ("meta analysis cannot remove deterministic findings"), so
an omitted finding silently comes back at full weight. The wrapper therefore
returns every finding in upstream's order and *zeroes the confidence* of the
ones it drops, tagging them ``llm-rejected``. ``_compute_risk_score`` skips
confidence <= 0, so they stop counting toward the verdict while upstream's
"always listed" contract holds and the drop is visible in the report.

``SKILLSPECTOR_META_SEVERITY_FLOOR`` selects the policy, read on every
``apply_filter`` call so it can be flipped at runtime:

``none``
    No floor. Every finding, any severity, is dropped unless the
    meta-analyzer confirms it. Fewest false positives, clearly worse recall.
``semantic``  (default)
    Keep the CRITICAL/HIGH floor for LLM-backed findings only; static findings of
    any severity follow the meta-analyzer verdict. This is the literal "trust
    the LLM over static": the meta-analyzer may overrule a regex, but one LLM
    does not silently overrule another.
``upstream``
    Drop nothing; every unconfirmed finding stays, tagged, as upstream now does.

The floor policy applies only to findings the LLM actually adjudicated.
Batches that raise or never return never reach ``apply_filter`` at all —
upstream keeps them itself, stamped ``failed`` by ``_mark_review_failed``. A batch that
*returns* an empty verdict list, however, counts to upstream as a successful
"nothing confirmed" response, so lifting the floor there would drop every one
of its findings: a truncated or degenerate decode that still validates against
the schema would silently clear a file. Those findings therefore keep the
CRITICAL/HIGH floor in every mode — retained and tagged ``llm-unconfirmed``,
MEDIUM/LOW dropped, exactly as pre-2.13 upstream — and the event is logged.

Measured 2026-09-02 against pre-2.13 upstream, where ``upstream`` meant the
CRITICAL/HIGH floor for all findings rather than today's keep-everything, on
nvidia.nemotron-super-3-120b, same-day, two replicates each, re-scanning the 94 borderline units (87 malicious / 7 benign) that a
900-unit ``none`` run had got wrong (188 unit-scans per mode):

    mode       TP   FP   correct
    upstream   68   10   72
    semantic   65    7   72      <- default: upstream accuracy, 30 % fewer FPs
    none       54    3   65

The ``none`` losses are not "correct": spot-checked drops included obfuscated
PowerShell download-and-execute and Fernet-decrypted ``exec()`` in ``setup.py``
that the semantic analyzers had flagged CRITICAL at confidence >= 0.9 and the
meta-analyzer then rejected.
"""

from __future__ import annotations

import functools
import inspect
import os
from dataclasses import replace
from typing import Any

import skillspector.nodes.meta_analyzer as meta
from skillspector.logging_config import get_logger
from skillspector.models import Finding

from ._patchlib import PatchDriftError

logger = get_logger(__name__)

ENV_VAR = "SKILLSPECTOR_META_SEVERITY_FLOOR"
MODES = ("none", "semantic", "upstream")
DEFAULT_MODE = "semantic"

# The CRITICAL/HIGH floor upstream applied until 2.13 (removed in #393), when
# the meta-analyzer still dropped findings it did not confirm.
SEVERITY_FLOOR = frozenset({"CRITICAL", "HIGH"})
OUTCOME_KEY = "llm_review_outcome"
# Tag on a finding the fork removed from scoring (confidence zeroed).
REJECTED_TAG = "llm-rejected"

# ``Finding.category`` is the discriminator: every static finding acquires one
# (``static_runner.analyzer_finding_to_finding`` falls back to
# ``get_category``, which returns "Security" for an unmapped rule id, and the
# MCP analyzers pass ``category=`` explicitly), while ``LLMFinding.to_finding``
# — and the fork's pruned replacement in ``_schema_patches`` — set none. Rule
# ids are not used as the primary signal because they are free-form LLM output,
# never validated or normalized: a semantic analyzer that emitted ``SSD_1``
# instead of ``SSD-2`` would lose the floor, which is the recall loss this
# module exists to avoid. The prefixes are kept as a belt-and-braces signal in
# case a future upstream starts populating ``category`` on LLM findings; the
# extra check can only *add* the floor, so the failure direction is a retained
# false positive, never a silent drop.
#
# ``TP4`` (LLM description-behavior mismatch) is deliberately *not* floored,
# although it is LLM-produced: it carries a category, so it follows the
# meta-analyzer verdict like a static rule. Until 2.13 it only ran on skills
# with real executable files and was rare (37 of 3,913 benign benchmark units).
# Since upstream #421 it is run on every bash/python/js fence in SKILL.md and
# fires HIGH on most benign skills (2,183 units); the meta-analyzer rejects or
# omits most of those, and keeping them anyway was 92 % of the score added to
# benign units in the 2.13.1 pull. Measured 2026-10-26 on 20 benign and 20
# malicious units the pull had flipped: floor kept FP 10/20 TP 14/20, verdict
# followed FP 3/20 TP 7/20.
LLM_RULE_PREFIXES = ("SQP-", "SDI-", "SSD-")


def resolve_mode() -> str:
    raw = os.environ.get(ENV_VAR, "").strip().lower()
    if not raw:
        return DEFAULT_MODE
    if raw not in MODES:
        logger.warning("%s=%r is not one of %s — using %r.", ENV_VAR, raw, MODES, DEFAULT_MODE)
        return DEFAULT_MODE
    return raw


def is_llm_finding(finding: Finding) -> bool:
    """Whether *finding* came from an LLM-backed analyzer rather than a static rule."""
    if getattr(finding, "category", None) is None:
        return True
    rule_id = (finding.rule_id or "").strip().upper()
    return rule_id.startswith(LLM_RULE_PREFIXES)


def _no_verdict_finding_ids(batch_results: list[Any], mode: str) -> set[str]:
    """Ids of findings whose batch returned successfully but adjudicated nothing.

    Upstream treats an empty verdict list as "nothing confirmed", so with the
    floor lifted every finding in such a batch would be dropped. The LLM never
    actually ruled on them, so they keep the upstream floor instead.
    """
    ids: set[str] = set()
    for batch, llm_items in batch_results:
        if batch.findings and not llm_items:
            logger.warning(
                "Meta-analyzer returned no verdicts for %s (%d findings); under "
                "%s=%s they keep the upstream severity floor rather than being dropped.",
                batch.file_path,
                len(batch.findings),
                ENV_VAR,
                mode,
            )
            ids.update(f.finding_id for f in batch.findings)
    return ids


def _reject(finding: Finding) -> Finding:
    """Return *finding* scored as nothing: confidence 0 and tagged ``llm-rejected``."""
    tags = list(finding.tags)
    if REJECTED_TAG not in tags:
        tags.append(REJECTED_TAG)
    return replace(finding, confidence=0.0, tags=tags)


def _mode_dispatching_apply_filter(original: Any) -> Any:
    """Wrap upstream ``apply_filter`` to drop unconfirmed findings per the env-selected policy.

    Upstream returns every finding it was given, stamping each reviewed one with
    ``evidence["llm_review_outcome"]``. The wrapper runs upstream unchanged and
    then zeroes the confidence of the findings the active policy does not
    protect (see the module docstring for why omitting them would be a no-op),
    so the output is upstream's list, in upstream's order, with the dropped
    findings scored as nothing and tagged ``llm-rejected``.
    """

    @functools.wraps(original)
    def apply_filter(
        self: Any,
        findings: list[Finding],
        batch_results: list[tuple[Any, list[dict[str, Any]]]],
    ) -> list[Finding]:
        mode = resolve_mode()
        if mode == "upstream":
            return list(original(self, findings, batch_results))
        # Consumed more than once below, so materialize before the first pass.
        batch_results = list(batch_results)
        no_verdict_ids = _no_verdict_finding_ids(batch_results, mode)
        reviewed = original(self, findings, batch_results)

        def keeps_floor(finding: Finding) -> bool:
            if finding.finding_id in no_verdict_ids:
                return True  # never adjudicated; fail closed
            return mode == "semantic" and is_llm_finding(finding)

        def keep(finding: Finding) -> bool:
            outcome = finding.evidence.get(OUTCOME_KEY)
            if finding.rule_id in meta._AUTHORITATIVE_DETERMINISTIC_RULES:
                return True  # upstream never submits these to the LLM
            if outcome is None:
                # Upstream stamps every reviewed finding; a missing stamp means its
                # contract changed. Keep the finding rather than guess.
                logger.warning(
                    "%s %s has no %s after meta-analysis; keeping it unfiltered.",
                    finding.rule_id,
                    finding.finding_id,
                    OUTCOME_KEY,
                )
                return True
            if outcome == "confirmed":
                return True
            return finding.severity in SEVERITY_FLOOR and keeps_floor(finding)

        return [finding if keep(finding) else _reject(finding) for finding in reviewed]

    apply_filter._exaforce_wrapped = True  # type: ignore[attr-defined]
    return apply_filter


def apply() -> None:
    cls = meta.LLMMetaAnalyzer
    qual = f"{cls.__module__}.{cls.__qualname__}"
    if not isinstance(getattr(meta, "_AUTHORITATIVE_DETERMINISTIC_RULES", None), frozenset):
        raise PatchDriftError(
            f"{meta.__name__}._AUTHORITATIVE_DETERMINISTIC_RULES is missing; "
            "upstream changed — update the exaforce patch."
        )
    current = cls.__dict__.get("apply_filter")
    if current is None:
        raise PatchDriftError(
            f"{qual}.apply_filter is missing; upstream changed — update the exaforce patch."
        )
    if getattr(current, "_exaforce_wrapped", False):
        return  # already applied
    # The post-filter keys on the review outcome upstream stamps on each
    # finding. Fail at import time if that stamping path changes.
    try:
        filter_source = inspect.getsource(current)
        evidence_source = inspect.getsource(meta._review_evidence)
    except (OSError, AttributeError):
        # No source on disk: zipimport, a frozen build, a .pyc-only deploy.
        # The guard is unverifiable there, but refusing to import would take
        # the whole CLI down, so proceed and say so. A changed stamp is still
        # caught per finding at runtime and fails closed.
        logger.warning(
            "Cannot read the source of %s.apply_filter to verify it still stamps "
            "%s; applying the exaforce floor patch unverified.",
            qual,
            OUTCOME_KEY,
        )
    else:
        if "_mark_unconfirmed(" not in filter_source or f'"{OUTCOME_KEY}"' not in evidence_source:
            raise PatchDriftError(
                f"{qual}.apply_filter no longer stamps {OUTCOME_KEY} via _mark_unconfirmed; "
                "upstream changed — update the exaforce patch."
            )
    setattr(cls, "apply_filter", _mode_dispatching_apply_filter(current))  # noqa: B010
