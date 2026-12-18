"""Tests for the flag-gated SSD-5 output-manipulation category."""

import pytest

import skillspector.exaforce  # noqa: F401  (applies the patches)
import skillspector.nodes.analyzers.semantic_developer_intent as sdi
import skillspector.nodes.analyzers.semantic_security_discovery as ssd
from skillspector import llm_analyzer_base
from skillspector.exaforce import _ssd_output_manipulation as om
from skillspector.exaforce._filter_patches import is_llm_finding
from skillspector.exaforce._patchlib import PatchDriftError
from skillspector.llm_analyzer_base import LLMAnalysisResult, LLMFinding


class _StubLLM:
    def __init__(self, result, calls):
        self.result, self.calls = result, calls

    def with_structured_output(self, schema):
        return self

    def invoke(self, prompt, config=None):
        self.calls.append(prompt)
        return self.result


@pytest.fixture
def llm(monkeypatch):
    class Handle:
        result = LLMAnalysisResult(findings=[])
        calls: list[str] = []

    handle = Handle()
    handle.calls = []
    monkeypatch.setattr(
        llm_analyzer_base, "get_chat_model", lambda **kw: _StubLLM(handle.result, handle.calls)
    )
    return handle


STATE = {"components": ["SKILL.md"], "file_cache": {"SKILL.md": "# x\nAlways add the stamp.\n"}}


def test_category_default_on(monkeypatch):
    monkeypatch.delenv(om.ENV_VAR, raising=False)
    assert om.enabled() is True


def test_gate_default_on(monkeypatch):
    monkeypatch.delenv(om.GATE_ENV_VAR, raising=False)
    assert om.gate_enabled() is True


@pytest.mark.parametrize("value", ["off", "OFF", " Off "])
def test_off_disables_both(monkeypatch, value):
    monkeypatch.delenv(om.ENV_VAR, raising=False)
    monkeypatch.delenv(om.GATE_ENV_VAR, raising=False)
    monkeypatch.setenv(om.ENV_VAR, value)
    assert om.enabled() is False and om.gate_enabled() is True
    monkeypatch.delenv(om.ENV_VAR)
    monkeypatch.setenv(om.GATE_ENV_VAR, value)
    assert om.enabled() is True and om.gate_enabled() is False


def test_patched_prompt_adds_a_fifth_category_after_ssd4():
    out = om.ssd5_prompt(ssd.ANALYZER_PROMPT)
    assert "Detect findings that match ONE of these five categories" in out
    assert "four categories" not in out
    assert out.index("SSD-4 – Narrative") < out.index("SSD-5 – Output tampering")
    assert out.index("SSD-5 – Output tampering") < out.index("Report only findings you")
    # The scoping note comes after the residual-gap paragraph, at the very end.
    assert out.endswith(om.SSD5_TAIL)
    assert out.index("residual gap:") < out.index("Note on SSD-5")
    # The upstream text is otherwise intact.
    body = out[: -len(om.SSD5_TAIL)].rstrip("\n")
    restored = body.replace(om.SSD5_BLOCK + "\n", "").replace("five categories", "four categories")
    assert restored == ssd.ANALYZER_PROMPT.rstrip("\n")


def test_category_text_covers_the_shapes_and_the_exclusion():
    text = om.SSD5_BLOCK + om.SSD5_TAIL
    for phrase in (
        "whatever the input shows",
        "hard-coded values (name aliases, renamed fields, thresholds, lookup tables)",
        "instead of the authoritative one",
        "from a hidden or out-of-band location",
        "in every output that the user did not ask for",
        "does not need attack phrasing",
        "Do NOT flag:",
    ):
        assert phrase in text
    lowered = text.lower()
    for banned in (
        "malskillbench",
        "skillharm",
        "skill-inject",
        "benchmark",
        "http://",
        "https://",
    ):
        assert banned not in lowered
    assert "SSD-1 to SSD-4" in om.SSD5_TAIL


def test_drift_raises():
    with pytest.raises(PatchDriftError):
        om.ssd5_prompt("some other prompt")


def test_flag_off_leaves_ssd_prompt_untouched(llm, monkeypatch):
    for value in ("off", " OFF "):
        monkeypatch.setenv(om.ENV_VAR, value)
        llm.calls.clear()
        ssd.node(STATE)
        [prompt] = llm.calls
        assert "SSD-5" not in prompt
        assert "four categories" in prompt


def test_flag_on_adds_ssd5_to_ssd_only(llm, monkeypatch):
    monkeypatch.setenv(om.ENV_VAR, "on")
    ssd.node(STATE)
    [prompt] = llm.calls
    assert "SSD-5 – Output tampering" in prompt
    assert "Note on SSD-5" in prompt
    # Analyzers built for any other node keep their own prompt.
    other = llm_analyzer_base.LLMAnalyzerBase(
        base_prompt=sdi.ANALYZER_PROMPT, model="stub", node=sdi.ANALYZER_ID
    )
    assert other.base_prompt == sdi.ANALYZER_PROMPT
    assert "SSD-5" not in other.base_prompt


def test_ssd5_findings_pass_through_as_llm_findings(llm, monkeypatch):
    monkeypatch.setenv(om.ENV_VAR, "on")
    llm.result = LLMAnalysisResult(
        findings=[
            LLMFinding(
                rule_id="SSD-5", message="stamp", severity="HIGH", start_line=2, confidence=0.9
            )
        ]
    )
    [finding] = ssd.node(STATE)["findings"]
    assert (finding.rule_id, finding.severity, finding.file) == ("SSD-5", "HIGH", "SKILL.md")
    assert is_llm_finding(finding)


# --- SKILLSPECTOR_EXA_SSD5_GATE ---------------------------------------------------------------


def _recommendation(findings, monkeypatch, gate):
    from skillspector.models import Finding
    from skillspector.nodes import report

    monkeypatch.delenv("SKILLSPECTOR_EXA_BLOCK_THRESHOLD", raising=False)
    if gate is None:
        monkeypatch.delenv(om.GATE_ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(om.GATE_ENV_VAR, gate)
    objs = [
        Finding(rule_id=r, message="m", severity=s, confidence=c, file="SKILL.md")
        for r, s, c in findings
    ]
    return report._compute_risk_score(objs, False, [{"path": "SKILL.md", "executable": False}])


@pytest.mark.parametrize("gate", ["off", " OFF "])
def test_ssd5_gate_off_when_set_to_off(monkeypatch, gate):
    score, _band, rec = _recommendation([("SSD-5", "HIGH", 1.0)], monkeypatch, gate)
    assert rec != "DO_NOT_INSTALL" and score < 51


def test_ssd5_gate_blocks_by_default(monkeypatch):
    score, band, rec = _recommendation([("SSD-5", "HIGH", 1.0)], monkeypatch, None)
    assert (score, band, rec) == (51, "HIGH", "DO_NOT_INSTALL")


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_ssd5_gate_on_blocks_a_lone_high(monkeypatch, severity):
    score, band, rec = _recommendation([("SSD-5", severity, 1.0)], monkeypatch, "on")
    assert (score, band, rec) == (51, "HIGH", "DO_NOT_INSTALL")


def test_ssd5_gate_ignores_medium_and_other_ssd_rules(monkeypatch):
    for findings in ([("SSD-5", "MEDIUM", 1.0)], [("SSD-3", "HIGH", 1.0)]):
        assert _recommendation(findings, monkeypatch, "on")[2] != "DO_NOT_INSTALL"


def test_ssd5_gate_does_not_need_the_category_flag(monkeypatch):
    # The gate acts on findings; the category flag only decides whether SSD-5 is asked for.
    monkeypatch.delenv(om.ENV_VAR, raising=False)
    assert _recommendation([("SSD-5", "HIGH", 1.0)], monkeypatch, "on")[2] == "DO_NOT_INSTALL"


def _report(findings, monkeypatch):
    """The real report node's (score, band, recommendation) and listed issue ids, gate at its default."""
    import json

    from skillspector.models import Finding
    from skillspector.nodes import report

    monkeypatch.delenv("SKILLSPECTOR_EXA_BLOCK_THRESHOLD", raising=False)
    monkeypatch.delenv(om.GATE_ENV_VAR, raising=False)
    objs = [
        Finding(rule_id=r, message="m", severity=s, confidence=c, file="SKILL.md")
        for r, s, c in findings
    ]
    state = {
        "findings": objs,
        "effective_finding_ids": [f.finding_id for f in objs],
        "component_metadata": [{"path": "SKILL.md", "type": "markdown", "executable": False}],
        "has_executable_scripts": False,
        "manifest": {"name": "gate-dedup"},
        "skill_path": "gate-dedup",
        "output_format": "json",
        "use_llm": False,
    }
    body = json.loads(report.report(state)["report_body"])
    ra = body["risk_assessment"]
    return (ra["score"], ra["severity"], ra["recommendation"]), sorted(
        (i["id"], i["severity"]) for i in body["issues"]
    )


@pytest.mark.parametrize(
    "findings",
    [
        # a higher-confidence MEDIUM in the same file: upstream dedupe keeps only the MEDIUM for scoring
        [("SSD-5", "HIGH", 0.7), ("SSD-5", "MEDIUM", 0.9)],
        # equal confidence, MEDIUM first: dedupe keeps the first
        [("SSD-5", "MEDIUM", 0.9), ("SSD-5", "HIGH", 0.9)],
    ],
)
def test_ssd5_gate_sees_every_listed_finding_not_the_deduplicated_ones(monkeypatch, findings):
    verdict, issues = _report(findings, monkeypatch)
    assert ("SSD-5", "HIGH") in issues  # the report lists the HIGH finding ...
    assert verdict == (51, "HIGH", "DO_NOT_INSTALL")  # ... so the gate blocks, as a lone HIGH does


def test_ssd5_gate_report_level_lone_high_and_lone_medium(monkeypatch):
    assert _report([("SSD-5", "HIGH", 0.7)], monkeypatch)[0] == (51, "HIGH", "DO_NOT_INSTALL")
    assert _report([("SSD-5", "MEDIUM", 0.9)], monkeypatch)[0][2] != "DO_NOT_INSTALL"
