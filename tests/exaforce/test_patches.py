def test_apply_patches_prunes_model_schemas(run_in_subprocess):
    out = run_in_subprocess(
        """
        import skillspector
        from skillspector.exaforce import apply_patches
        apply_patches()
        from skillspector.llm_analyzer_base import LLMFinding, LLMAnalysisResult
        from skillspector.nodes.meta_analyzer import (
            MetaAnalyzerFinding,
            MetaAnalyzerResult,
        )
        lf = set(LLMFinding.model_json_schema()["properties"])
        assert "explanation" not in lf and "remediation" not in lf, lf
        mf = set(MetaAnalyzerFinding.model_json_schema()["properties"])
        assert "intent" not in mf and "impact" not in mf, mf
        mr = set(MetaAnalyzerResult.model_json_schema()["properties"])
        assert "overall_assessment" not in mr, mr
        # Container schema (what the LLM actually receives) is pruned too:
        nested = LLMAnalysisResult.model_json_schema()["$defs"]["LLMFinding"]["properties"]
        assert "explanation" not in nested, nested
        nested_meta = MetaAnalyzerResult.model_json_schema()["$defs"]["MetaAnalyzerFinding"]["properties"]
        assert "intent" not in nested_meta and "impact" not in nested_meta, nested_meta
        print("OK")
        """
    )
    assert "OK" in out


def test_apply_patches_prunes_to_finding_and_dump(run_in_subprocess):
    out = run_in_subprocess(
        """
        import skillspector
        from skillspector.exaforce import apply_patches
        apply_patches()
        from skillspector.llm_analyzer_base import LLMFinding
        f = LLMFinding(rule_id="R", message="m", severity="LOW", start_line=3)
        assert "explanation" not in f.model_dump()
        assert "remediation" not in f.model_dump()
        fin = f.to_finding("x.py")
        assert fin.explanation is None
        assert fin.remediation is None
        assert fin.rule_id == "R" and fin.start_line == 3
        print("OK")
        """
    )
    assert "OK" in out


def test_apply_patches_trims_prompts(run_in_subprocess):
    out = run_in_subprocess(
        """
        import skillspector
        from skillspector.exaforce import apply_patches
        apply_patches()
        from skillspector.nodes.analyzers import semantic_developer_intent as d
        from skillspector.nodes.analyzers import semantic_quality_policy as q
        from skillspector.nodes import meta_analyzer as m
        assert "Reference the L-prefixed line numbers" not in d.ANALYZER_PROMPT
        assert "Reference the L-prefixed line numbers" not in q.ANALYZER_PROMPT
        assert "What is the likely intent" not in m.PER_FILE_ANALYSIS_PROMPT
        assert "What is the potential impact" not in m.PER_FILE_ANALYSIS_PROMPT
        assert "Use the rule IDs exactly as listed." in d.ANALYZER_PROMPT
        print("OK")
        """
    )
    assert "OK" in out


def test_apply_patches_is_idempotent(run_in_subprocess):
    out = run_in_subprocess(
        """
        import skillspector
        from skillspector.exaforce import apply_patches
        apply_patches()
        apply_patches()
        apply_patches()
        print("OK")
        """
    )
    assert "OK" in out


_FLOOR_HARNESS = """
    import os
    os.environ["SKILLSPECTOR_META_SEVERITY_FLOOR"] = {mode!r}
    from unittest.mock import MagicMock, patch
    import skillspector
    from skillspector.exaforce import apply_patches
    apply_patches()
    from skillspector.llm_analyzer_base import Batch
    from skillspector.models import Finding
    from skillspector.nodes.meta_analyzer import LLMMetaAnalyzer

    # ``category`` is what separates the two sources, so the fixture mirrors how
    # findings are really built: static analyzers always end up with one
    # (``analyzer_finding_to_finding`` falls back to "Security"), the semantic
    # analyzers' ``LLMFinding.to_finding`` sets none, and ``TP4`` is hand-built
    # with one. See test_llm_findings_have_no_category for the invariant.
    def _finding(rule_id, severity, line, category="Security"):
        return Finding(
            rule_id=rule_id, message="msg", severity=severity,
            confidence=0.8, file="skill.md", start_line=line, category=category,
        )

    with patch("skillspector.llm_analyzer_base.get_chat_model", lambda **kw: MagicMock()):
        analyzer = LLMMetaAnalyzer(model="test-model")

    # Static rules (regex/YARA style ids) and semantic rules (SQP/SDI/SSD), each
    # with a CRITICAL the LLM explicitly denies, a HIGH the LLM omits, and a
    # MEDIUM the LLM confirms.
    findings = [
        _finding("E2", "CRITICAL", 10), _finding("PE3", "HIGH", 11), _finding("P1", "MEDIUM", 12),
        _finding("SDI-1", "CRITICAL", 20, None), _finding("SSD-1", "HIGH", 21, None),
        _finding("SQP-2", "MEDIUM", 22, None),
        _finding("TP4", "HIGH", 30),  # LLM-backed, but carries a category; LLM omits it
    ]
    batch = Batch(file_path="skill.md", content="code", findings=findings)
    llm_items = [
        {{"pattern_id": "E2", "start_line": 10, "is_vulnerability": False, "confidence": 0.2, "_file": "skill.md"}},
        {{"pattern_id": "P1", "start_line": 12, "is_vulnerability": True, "confidence": 0.9, "_file": "skill.md"}},
        {{"pattern_id": "SDI-1", "start_line": 20, "is_vulnerability": False, "confidence": 0.2, "_file": "skill.md"}},
        {{"pattern_id": "SQP-2", "start_line": 22, "is_vulnerability": True, "confidence": 0.9, "_file": "skill.md"}},
    ]
    result = analyzer.apply_filter(findings, [(batch, llm_items)])
    # Every finding comes back, in upstream's order: upstream's report builds
    # its scored list from the merged state, which never deletes, so a dropped
    # finding is returned at confidence 0 (scored as nothing) and tagged.
    assert [f.finding_id for f in result] == [f.finding_id for f in findings]
    kept = [f.rule_id for f in result if f.confidence > 0]
    rejected = [f.rule_id for f in result if "llm-rejected" in f.tags]
    assert all(f.confidence == 0.0 for f in result if "llm-rejected" in f.tags)
    assert kept == {expected_kept!r}, kept
    assert rejected == {expected_rejected!r}, rejected
    print("OK")
"""


def test_floor_mode_none_drops_every_unconfirmed_finding(run_in_subprocess):
    out = run_in_subprocess(
        _FLOOR_HARNESS.format(
            mode="none",
            expected_kept=["P1", "SQP-2"],
            expected_rejected=["E2", "PE3", "SDI-1", "SSD-1", "TP4"],
        )
    )
    assert "OK" in out


def test_floor_mode_semantic_keeps_only_semantic_high_severity(run_in_subprocess):
    """Static CRITICAL/HIGH follow the LLM verdict; semantic CRITICAL/HIGH keep the
    floor. TP4 follows the verdict like a static rule: since upstream #421 it fires
    on every Markdown fence, and the meta-analyzer rejects or omits most of them."""
    out = run_in_subprocess(
        _FLOOR_HARNESS.format(
            mode="semantic",
            expected_kept=["P1", "SDI-1", "SSD-1", "SQP-2"],
            expected_rejected=["E2", "PE3", "TP4"],
        )
    )
    assert "OK" in out


def test_floor_mode_upstream_is_untouched(run_in_subprocess):
    out = run_in_subprocess(
        _FLOOR_HARNESS.format(
            mode="upstream",
            expected_kept=["E2", "PE3", "P1", "SDI-1", "SSD-1", "SQP-2", "TP4"],
            expected_rejected=[],
        )
    )
    assert "OK" in out


def test_floor_mode_default_is_semantic_and_switchable_at_runtime(run_in_subprocess):
    """Mode is read per apply_filter call, so an in-process A/B can flip it after import."""
    out = run_in_subprocess(
        """
        import os
        os.environ.pop("SKILLSPECTOR_META_SEVERITY_FLOOR", None)
        from unittest.mock import MagicMock, patch
        import skillspector
        from skillspector.exaforce import _filter_patches
        from skillspector.llm_analyzer_base import Batch
        from skillspector.models import Finding
        from skillspector.nodes.meta_analyzer import LLMMetaAnalyzer
        assert _filter_patches.resolve_mode() == "semantic"
        assert getattr(LLMMetaAnalyzer.apply_filter, "_exaforce_wrapped", False)
        with patch("skillspector.llm_analyzer_base.get_chat_model", lambda **kw: MagicMock()):
            analyzer = LLMMetaAnalyzer(model="test-model")
        f = Finding(rule_id="E2", message="m", severity="CRITICAL", confidence=0.8,
                    file="skill.md", start_line=1, category="Security")
        batch = Batch(file_path="skill.md", content="c", findings=[f])
        denied = [{"pattern_id": "E2", "start_line": 1, "is_vulnerability": False,
                   "confidence": 0.1, "_file": "skill.md"}]
        def scored(result):
            return [x.rule_id for x in result if x.confidence > 0]
        assert scored(analyzer.apply_filter([f], [(batch, denied)])) == []      # semantic: static dropped
        os.environ["SKILLSPECTOR_META_SEVERITY_FLOOR"] = "upstream"
        assert scored(analyzer.apply_filter([f], [(batch, denied)])) == ["E2"] # upstream: floor kept
        os.environ["SKILLSPECTOR_META_SEVERITY_FLOOR"] = "none"
        assert scored(analyzer.apply_filter([f], [(batch, denied)])) == []
        print("OK")
        """
    )
    assert "OK" in out


def test_semantic_mode_matches_pre_2_13_filtering_on_review_outcomes(run_in_subprocess):
    """Parity with the pre-2.13 filter, which upstream now only annotates.

    Low-confidence confirmations were rejections, and LLM-backed MEDIUM findings
    were never floored. ``SC9`` is never reviewed, and a finding upstream fails
    to stamp is kept rather than guessed at.
    """
    out = run_in_subprocess(
        """
        import os
        os.environ.pop("SKILLSPECTOR_META_SEVERITY_FLOOR", None)
        from unittest.mock import MagicMock, patch
        import skillspector
        import skillspector.nodes.meta_analyzer as meta
        from skillspector.llm_analyzer_base import Batch
        from skillspector.models import Finding
        from skillspector.nodes.meta_analyzer import LLMMetaAnalyzer

        with patch("skillspector.llm_analyzer_base.get_chat_model", lambda **kw: MagicMock()):
            analyzer = LLMMetaAnalyzer(model="test-model")

        def _finding(rule_id, severity, line, category="Security"):
            return Finding(rule_id=rule_id, message="m", severity=severity,
                           confidence=0.8, file="skill.md", start_line=line,
                           category=category)

        findings = [
            _finding("PE3", "HIGH", 1),                 # static, low-confidence yes
            _finding("SSD-1", "CRITICAL", 2, None),     # LLM-backed, low-confidence yes
            _finding("SQP-2", "MEDIUM", 3, None),       # LLM-backed, denied
            _finding("SC9", "HIGH", 4),                 # authoritative, never reviewed
        ]
        batch = Batch(file_path="skill.md", content="c", findings=findings)
        items = [
            {"pattern_id": "PE3", "start_line": 1, "is_vulnerability": True, "confidence": 0.5, "_file": "skill.md"},
            {"pattern_id": "SSD-1", "start_line": 2, "is_vulnerability": True, "confidence": 0.5, "_file": "skill.md"},
            {"pattern_id": "SQP-2", "start_line": 3, "is_vulnerability": False, "confidence": 0.9, "_file": "skill.md"},
        ]
        result = analyzer.apply_filter(findings, [(batch, items)])
        scored = [f for f in result if f.confidence > 0]
        assert [f.rule_id for f in scored] == ["SSD-1", "SC9"], [f.rule_id for f in scored]
        assert scored[0].evidence["llm_review_outcome"] == "low-confidence"

        # An unstamped, unconfirmed finding means upstream's contract moved: keep it.
        real_evidence = meta._review_evidence
        with patch.object(meta, "_review_evidence", lambda f, o, i=None: dict(f.evidence)):
            unstamped = analyzer.apply_filter(findings[:1], [(batch, items)])
            assert [f.rule_id for f in unstamped if f.confidence > 0] == ["PE3"]
        assert meta._review_evidence is real_evidence
        print("OK")
        """
    )
    assert "OK" in out


def test_empty_verdict_batch_keeps_the_upstream_floor(run_in_subprocess):
    """A batch that returns successfully but adjudicates nothing must not clear the file.

    Upstream counts an empty verdict list as "nothing confirmed", so lifting the
    floor would drop every finding in that batch — a truncated or degenerate
    decode that still validates against the schema would silently report a
    malicious file clean. Those findings keep the upstream floor instead:
    CRITICAL/HIGH retained and tagged, MEDIUM/LOW dropped, exactly as upstream.
    """
    out = run_in_subprocess(
        """
        import os
        os.environ["SKILLSPECTOR_META_SEVERITY_FLOOR"] = "none"   # the most aggressive mode
        from unittest.mock import MagicMock, patch
        import skillspector
        from skillspector.llm_analyzer_base import Batch
        from skillspector.models import Finding
        from skillspector.nodes.meta_analyzer import LLMMetaAnalyzer

        with patch("skillspector.llm_analyzer_base.get_chat_model", lambda **kw: MagicMock()):
            analyzer = LLMMetaAnalyzer(model="test-model")

        def _finding(rule_id, severity, file, line):
            return Finding(rule_id=rule_id, message="m", severity=severity,
                           confidence=0.8, file=file, start_line=line,
                           category="Security")

        # a.py: the LLM returned an empty verdict list. b.py: a real denial.
        empty = [_finding("E2", "CRITICAL", "a.py", 1), _finding("P1", "MEDIUM", "a.py", 2)]
        adjudicated = [_finding("PE3", "HIGH", "b.py", 5)]
        batch_a = Batch(file_path="a.py", content="c", findings=empty)
        batch_b = Batch(file_path="b.py", content="c", findings=adjudicated)
        denied_b = [{"pattern_id": "PE3", "start_line": 5, "is_vulnerability": False,
                     "confidence": 0.1, "_file": "b.py"}]

        result = analyzer.apply_filter(
            empty + adjudicated, [(batch_a, []), (batch_b, denied_b)]
        )
        kept = [f.rule_id for f in result if f.confidence > 0]
        # E2 survives the empty verdict on the floor and is tagged; P1 is MEDIUM so
        # the floor does not cover it; PE3 was genuinely adjudicated and follows the
        # verdict even though it is HIGH.
        assert kept == ["E2"], kept
        assert "llm-unconfirmed" in result[0].tags, result[0].tags
        assert [f.rule_id for f in result if "llm-rejected" in f.tags] == ["P1", "PE3"]
        print("OK")
        """
    )
    assert "OK" in out


def test_failed_batch_findings_survive_every_mode(run_in_subprocess):
    """A batch that never returned bypasses the post-filter and stays fail-closed.

    Only the meta_analyzer node, not ``apply_filter``, sees a failed batch, so
    this drives the node: the LOW finding the LLM never saw is kept and stamped
    ``failed`` even under ``none``, while its adjudicated neighbour is dropped.
    """
    out = run_in_subprocess(
        """
        import os
        os.environ["SKILLSPECTOR_META_SEVERITY_FLOOR"] = "none"   # the most aggressive mode
        from unittest.mock import AsyncMock, MagicMock, patch
        import skillspector
        from skillspector.llm_analyzer_base import Batch
        from skillspector.models import Finding
        from skillspector.nodes.meta_analyzer import LLMMetaAnalyzer, meta_analyzer

        denied = Finding(rule_id="R2", message="m", file="a.py", start_line=5,
                         severity="LOW", category="Security")
        unseen = Finding(rule_id="R1", message="m", file="b.py", start_line=3,
                         severity="LOW", category="Security")
        batch_a = Batch(file_path="a.py", content="code a", findings=[denied])
        batch_b = Batch(file_path="b.py", content="code b", findings=[unseen])
        verdict = [{"pattern_id": "R2", "start_line": 5, "is_vulnerability": False,
                    "confidence": 0.9, "_file": "a.py"}]
        state = {"findings": [denied, unseen], "use_llm": True,
                 "file_cache": {"a.py": "code a", "b.py": "code b"},
                 "manifest": {}, "model_config": {}}

        with (
            patch("skillspector.llm_analyzer_base.get_chat_model", lambda **kw: MagicMock()),
            patch.object(LLMMetaAnalyzer, "get_batches", return_value=[batch_a, batch_b]),
            patch.object(LLMMetaAnalyzer, "arun_batches", new_callable=AsyncMock,
                         return_value=[(batch_a, verdict)]),
        ):
            result = meta_analyzer(state)

        by_id = {f.finding_id: f for f in result["findings"]}
        scored = [i for i, f in by_id.items() if f.confidence > 0]
        assert scored == [unseen.finding_id], [f.rule_id for f in by_id.values()]
        assert by_id[unseen.finding_id].evidence["llm_review_outcome"] == "failed"
        assert "llm-rejected" in by_id[denied.finding_id].tags
        print("OK")
        """
    )
    assert "OK" in out


def test_llm_findings_have_no_category_and_static_findings_do(run_in_subprocess):
    """The invariant ``is_llm_finding`` relies on, asserted against real constructors.

    If an upstream sync starts setting ``category`` on LLM findings, or stops
    setting it on static ones, the semantic mode silently mis-routes findings.
    This fails instead.
    """
    out = run_in_subprocess(
        """
        import skillspector           # applies the fork patches, incl. pruned to_finding
        from skillspector.exaforce._filter_patches import is_llm_finding
        from skillspector.llm_analyzer_base import LLMFinding
        from skillspector.nodes.analyzers.static_runner import analyzer_finding_to_finding
        from skillspector.models import AnalyzerFinding, Finding, Location, Severity

        llm = LLMFinding(rule_id="SSD-2", message="m", severity="CRITICAL",
                         confidence=0.9, start_line=1).to_finding("skill.md")
        assert llm.category is None, llm.category
        assert is_llm_finding(llm)

        # A rule id no LLM prefix matches still routes as LLM-backed on category
        # alone — the fail-safe direction (floor retained, never silently lost).
        odd = LLMFinding(rule_id="Semantic-Prompt-Injection", message="m",
                         severity="CRITICAL", confidence=0.9, start_line=1).to_finding("s.md")
        assert is_llm_finding(odd)

        static = analyzer_finding_to_finding(
            AnalyzerFinding(rule_id="YR1", message="m", severity=Severity.HIGH,
                            confidence=0.9, location=Location(file="SKILL.md", start_line=65))
        )
        assert static.category is not None, static.category
        assert not is_llm_finding(static)

        # An unmapped static rule id must still get a category, so it does not
        # fall through to the LLM branch by accident.
        unmapped = analyzer_finding_to_finding(
            AnalyzerFinding(rule_id="ZZ-999", message="m", severity=Severity.HIGH,
                            confidence=0.9, location=Location(file="SKILL.md", start_line=1))
        )
        assert unmapped.category is not None, unmapped.category

        # TP4 is LLM-produced but routes as static on purpose: it follows the
        # meta-analyzer verdict instead of keeping the semantic floor.
        from skillspector.nodes.analyzers.mcp_tool_poisoning import _CATEGORY
        tp4 = Finding(rule_id="TP4", message="m", severity="HIGH", confidence=0.9,
                      category=_CATEGORY)
        assert not is_llm_finding(tp4)
        print("OK")
        """
    )
    assert "OK" in out


def test_import_survives_unreadable_apply_filter_source(run_in_subprocess):
    """The drift guard reads ``inspect.getsource``; no source must not kill the CLI.

    Under zipimport, a frozen build, or a ``.pyc``-only deploy, ``getsource``
    raises ``OSError``. That must not propagate out of ``import skillspector``.
    """
    out = run_in_subprocess(
        """
        import inspect
        _real = inspect.getsource
        def _boom(obj):
            raise OSError("could not get source code")
        inspect.getsource = _boom
        try:
            import skillspector          # must not raise
            from skillspector.nodes.meta_analyzer import LLMMetaAnalyzer
            assert getattr(LLMMetaAnalyzer.apply_filter, "_exaforce_wrapped", False)
        finally:
            inspect.getsource = _real
        print("OK")
        """
    )
    assert "OK" in out


def _write_skill_with_denied_static_finding(tmp_path):
    (tmp_path / "SKILL.md").write_text("---\nname: demo\n---\n# Demo\n", encoding="utf-8")
    # os.system gives a static finding so meta_analyzer has something to deny.
    (tmp_path / "run.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")


def _deny_everything(batches, **_kwargs):
    """Meta-analyzer verdicts rejecting every finding it was shown.

    Installed as a class attribute ``AsyncMock``, which is not a descriptor, so
    ``self.arun_batches(batches)`` arrives without ``self``.
    """
    return [
        (
            batch,
            [
                {
                    "pattern_id": f.rule_id,
                    "start_line": f.start_line,
                    "is_vulnerability": False,
                    "confidence": 0.9,
                    "_file": batch.file_path,
                }
                for f in batch.findings
            ],
        )
        for batch in batches
    ]


def _scan_with_denying_meta_analyzer(tmp_path, monkeypatch, mode):
    """Run the real graph; only the LLM transport and the meta verdicts are faked."""
    import json
    from importlib import import_module
    from unittest.mock import AsyncMock, MagicMock

    import skillspector  # noqa: F401  (applies the fork patches)
    from skillspector.graph import create_graph
    from skillspector.nodes.meta_analyzer import LLMMetaAnalyzer

    monkeypatch.setenv("SKILLSPECTOR_META_SEVERITY_FLOOR", mode)
    monkeypatch.setattr("skillspector.llm_analyzer_base.get_chat_model", lambda **kw: MagicMock())
    # Semantic analyzers find nothing; the meta-analyzer denies every static finding.
    monkeypatch.setattr(
        "skillspector.llm_analyzer_base.LLMAnalyzerBase.arun_batches",
        AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(LLMMetaAnalyzer, "arun_batches", AsyncMock(side_effect=_deny_everything))
    monkeypatch.setattr(
        import_module("skillspector.graph"), "is_llm_available", lambda: (True, None)
    )
    result = create_graph().invoke(
        {"skill_path": str(tmp_path), "use_llm": True, "output_format": "json"}
    )
    return json.loads(result["report_body"])


def test_meta_analyzer_denial_removes_the_finding_from_the_score_end_to_end(tmp_path, monkeypatch):
    """The drop must reach the report, not just ``apply_filter``.

    Since 2.13 upstream's report scores ``state["findings"]`` (a merge that never
    deletes) and ``finalize_ledger`` re-selects every finding, so a wrapper that
    merely omits a finding is a no-op end to end. The fork returns it at
    confidence 0 instead, which the scorer skips while the report still lists it.
    """
    _write_skill_with_denied_static_finding(tmp_path)

    upstream = _scan_with_denying_meta_analyzer(tmp_path, monkeypatch, "upstream")
    assert upstream["risk_assessment"]["score"] > 0, upstream["risk_assessment"]
    assert upstream["issues"], "fixture no longer produces a static finding"

    fork = _scan_with_denying_meta_analyzer(tmp_path, monkeypatch, "semantic")
    assert fork["risk_assessment"]["score"] == 0, fork["risk_assessment"]
    assert fork["risk_assessment"]["severity"] == "LOW"
    # (Recommendation is CAUTION, not SAFE: the mocked semantic analyzers make
    # the run count as LLM-degraded, which upstream never reports as SAFE.)
    # Upstream's contract — deterministic findings stay in the output — holds.
    assert {i["id"] for i in fork["issues"]} == {i["id"] for i in upstream["issues"]}
    assert all(i["confidence"] == 0.0 and "llm-rejected" in i["tags"] for i in fork["issues"])
