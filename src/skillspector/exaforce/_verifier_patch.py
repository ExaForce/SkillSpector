# SPDX-License-Identifier: Apache-2.0
"""Verify a blocked skill with Terra before the final verdict (score policy).

Upstream ``graph.create_graph()`` adds the module-global ``report`` of ``skillspector.graph`` as the
``report`` node. :func:`apply` replaces that name with a wrapper and recompiles the graph. The wrapper
runs the upstream report node once (the first pass). When the first pass is ``DO_NOT_INSTALL``, the
run asked for the LLM and ``SKILLSPECTOR_EXA_VERIFIER`` is not ``off``, the active (not
baseline-suppressed) findings go to the Terra verifier (``_verifier.verify``). If Terra names false
positives, the report node runs again with those findings removed from ``effective_finding_ids``, so
upstream's ``_compute_risk_score`` — with the fork's gate interceptor from ``_score_patches`` —
re-decides: a gate-rule finding Terra keeps still blocks.

Fail closed: an error, a refusal, an endpoint that does not serve the verifier (status ``unavailable``,
see the circuit breaker in ``_verifier``) or any exception on the verification path returns the first
pass unchanged. A JSON report carries the outcome in ``metadata["exaforce_verifier"]``, including
``dropped_files`` (package files Terra did not see); other formats carry no verifier metadata.
"""

from __future__ import annotations

import functools
import importlib
import json
import logging
import pathlib
from collections.abc import Callable
from typing import Any

from skillspector.state import SkillspectorState

from . import _analyzer_registry, _verifier
from ._patchlib import PatchDriftError

logger = logging.getLogger(__name__)

MARK = "_exaforce_verified_report"
BLOCK = "DO_NOT_INSTALL"


def _metadata(first: dict[str, Any], status: str, result: Any = None, dropped=()) -> dict:
    return {
        "status": status,
        "first_pass_score": first.get("risk_score"),
        "first_pass_recommendation": first.get("risk_recommendation"),
        "dropped": list(dropped),
        "error": getattr(result, "error", None),
        "prompt_tokens": getattr(result, "prompt_tokens", 0),
        "completion_tokens": getattr(result, "completion_tokens", 0),
        "seconds": getattr(result, "seconds", 0.0),
        "dropped_files": list(getattr(result, "dropped_files", ())),
    }


def _with_metadata(out: dict[str, Any], state: SkillspectorState, meta: dict) -> dict[str, Any]:
    """Add ``meta`` to a JSON report body; any other format, or an unparsable body, is unchanged."""
    if state.get("output_format") != "json":
        return out
    try:
        body = json.loads(out["report_body"])
        body["metadata"]["exaforce_verifier"] = meta
        return {**out, "report_body": json.dumps(body, indent=2)}
    except Exception as e:
        logger.warning("verifier: could not add metadata to the JSON report: %s", e)
        return out


def verified_report(
    original: Callable[[SkillspectorState], dict], state: SkillspectorState
) -> dict[str, Any]:
    """Run the report node; re-run it without Terra's false positives when the first pass blocks."""
    first = original(state)
    if not _verifier.enabled():
        return _with_metadata(first, state, _metadata(first, "disabled"))
    if not state.get("use_llm", True):
        return _with_metadata(first, state, _metadata(first, "no_llm"))
    if first.get("risk_recommendation") != BLOCK:
        return _with_metadata(first, state, _metadata(first, "not_blocked"))

    try:
        selected = list(first["filtered_findings"])
        suppressed_ids = {sf.finding.finding_id for sf in first.get("suppressed_findings") or []}
        active = [f for f in selected if f.finding_id not in suppressed_ids]
        scope = state.get("components")
        result = _verifier.verify(
            active, pathlib.Path(state["skill_path"]), scope=None if scope is None else list(scope)
        )
        by_id = {f.finding_id: f for f in active}
        drops = {fid: reason for fid, reason in result.false_positives.items() if fid in by_id}
        if not drops:
            return _with_metadata(first, state, _metadata(first, result.status, result))

        kept_ids = [f.finding_id for f in selected if f.finding_id not in drops]
        second = original({**state, "effective_finding_ids": kept_ids})
        if len(second["filtered_findings"]) != len(kept_ids):
            raise RuntimeError(
                f"second pass selected {len(second['filtered_findings'])} of {len(kept_ids)} kept findings"
            )
        dropped = [
            {
                "rule_id": by_id[fid].rule_id,
                "file": by_id[fid].file,
                "start_line": by_id[fid].start_line,
                "reason": reason,
            }
            for fid, reason in drops.items()
        ]
        logger.info(
            "verifier dropped %d of %d finding(s): %s -> %s (score %s -> %s)",
            len(dropped),
            len(active),
            first["risk_recommendation"],
            second["risk_recommendation"],
            first["risk_score"],
            second["risk_score"],
        )
        return _with_metadata(second, state, _metadata(first, result.status, result, dropped))
    except Exception as e:  # fail closed: the first pass stands
        msg = f"{type(e).__name__}: {str(e)[:300]}"
        logger.warning("verifier patch error, keeping the first pass: %s", msg)
        meta = _metadata(first, "error")
        meta["error"] = msg
        return _with_metadata(first, state, meta)


def apply() -> None:
    """Point ``skillspector.graph.report`` at the verifying wrapper and recompile the graph."""
    # ``skillspector/__init__`` rebinds the package attribute ``graph`` to the compiled graph, so
    # ``import skillspector.graph as m`` would bind that object: fetch the modules by name.
    graph_mod = importlib.import_module("skillspector.graph")
    report_mod = importlib.import_module("skillspector.nodes.report")

    current = getattr(graph_mod, "report", None)
    if getattr(current, MARK, False):
        return
    upstream = getattr(report_mod, "report", None)
    if upstream is None or not callable(upstream) or current is not upstream:
        raise PatchDriftError(
            "skillspector.graph.report is not skillspector.nodes.report.report; "
            "upstream changed — update the exaforce patch."
        )

    @functools.wraps(upstream)
    def wrapper(state: SkillspectorState) -> dict[str, Any]:
        return verified_report(upstream, state)

    setattr(wrapper, MARK, True)
    wrapper._exaforce_original = upstream  # type: ignore[attr-defined]
    graph_mod.report = wrapper
    _analyzer_registry._rebuild_compiled_graphs()
