# SPDX-License-Identifier: Apache-2.0
"""Tests for offline policy replay (benchmark.replay)."""

from __future__ import annotations

import json
import pathlib
import shutil
from dataclasses import asdict

import pytest
from test_db import _fresh_db

from benchmark.replay import Policy, replay_run, rescore

SEED_DB = pathlib.Path(__file__).resolve().parents[1] / "malskillbench_agentguard_seed.duckdb"
SEED_RUN = "113b02ab497b"


def _f(rule_id, severity, confidence=1.0, file="SKILL.md", tags=None, start_line=None):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "confidence": confidence,
        "file": file,
        "tags": tags,
        "start_line": start_line,
    }


def _add_unit(con, run_id, unit, *, truth, score, findings, executable=(), status="LLM"):
    """One scanned unit: units + classifications (verdict at the 51 band) + issues + components."""
    con.execute(
        "INSERT INTO units (run_id, unit_path, is_malicious) VALUES (?, ?, ?)",
        [run_id, unit, truth],
    )
    if status == "Error":
        cls, pred, sev = None, None, None
    else:
        pred = score >= 51
        cls = "DO_NOT_INSTALL" if pred else ("CAUTION" if score >= 21 else "SAFE")
        sev = "CRITICAL" if score >= 81 else "HIGH" if pred else "MEDIUM" if score >= 21 else "LOW"
    con.execute(
        "INSERT INTO classifications (run_id, unit_path, classification, is_malicious, "
        "risk_score, risk_severity, run_time, status, error, num_issues, "
        "llm_calls_attempted, llm_calls_succeeded) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        [run_id, unit, cls, pred, None if status == "Error" else score, sev, 7.5, status,
         "boom" if status == "Error" else None, len(findings), 4, 3],
    )  # fmt: skip
    for i, f in enumerate(findings):
        con.execute(
            "INSERT INTO issues (run_id, unit_path, issue_index, rule_id, severity, confidence, "
            "file, tags, start_line) VALUES (?,?,?,?,?,?,?,?,?)",
            [run_id, unit, i, f["rule_id"], f["severity"], f["confidence"], f["file"], f["tags"],
             f["start_line"]],
        )  # fmt: skip
    files = {f["file"] for f in findings} | set(executable)
    for path in sorted(files):
        con.execute(
            "INSERT INTO components (run_id, unit_path, path, type, executable) "
            "VALUES (?, ?, ?, 'x', ?)",
            [run_id, unit, path, path in executable],
        )


def _src_run(con, run_id="src", use_llm=True):
    con.execute(
        "INSERT INTO runs (run_id, dataset_path, provider, model, region, use_llm, workers, "
        "sample_limit, description) VALUES (?, '/ds', 'openai', 'm', 'r', ?, 8, 100, 'orig')",
        [run_id, use_llm],
    )


def _outcomes(con, run_id):
    return dict(
        con.execute(
            "SELECT unit_path, outcome FROM evaluation WHERE run_id = ? ORDER BY unit_path",
            [run_id],
        ).fetchall()
    )


def test_rescore_matches_upstream_formula():
    two_high = [_f("SSD-1", "HIGH"), _f("SSD-1", "HIGH")]
    assert rescore(two_high, set(), Policy()) == pytest.approx(37.5)
    crit_exec = [_f("SC1", "CRITICAL", confidence=0.8, file="run.sh")]
    assert rescore(crit_exec, {"run.sh"}, Policy()) == pytest.approx(52.0)
    # Same finding in a non-executable file: no 1.3x.
    assert rescore(crit_exec, set(), Policy()) == pytest.approx(40.0)


def test_rescore_details_follow_upstream():
    # Max 3 per rule, highest severity first within a rule; confidence clamped; <=0 skipped;
    # unknown severity scores 5; None rule_id buckets as UNKNOWN.
    findings = [
        _f("R", "LOW"),
        _f("R", "CRITICAL"),
        _f("R", "HIGH"),
        _f("R", "MEDIUM"),
        _f("S", "HIGH", confidence=1.7),
        _f("T", "HIGH", confidence=0.0),
        _f("U", "WEIRD"),
        _f(None, "HIGH"),
    ]
    expected = (50 + 12.5 + 2.5) + 25 + 0 + 5 + 25
    assert rescore(findings, set(), Policy()) == pytest.approx(expected)


def test_gate_blocks_on_rule_prefix():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "gated", truth=True, score=25, findings=[_f("SSD-3", "HIGH")])
    _add_unit(con, "src", "low_sev", truth=True, score=10, findings=[_f("SSD-3", "MEDIUM")])
    _add_unit(con, "src", "other", truth=True, score=25, findings=[_f("SSDX", "HIGH")])
    _add_unit(con, "src", "exact", truth=False, score=25, findings=[_f("P2", "HIGH")])
    _add_unit(con, "src", "not_exact", truth=False, score=25, findings=[_f("P21", "HIGH")])

    new = replay_run(con, "src", Policy(gate_rules=("SSD-", "P2")), "gate")

    assert _outcomes(con, new) == {
        "gated": "TP",
        "low_sev": "FN",
        "other": "FN",
        "exact": "FP",
        "not_exact": "TN",
    }
    row = con.execute(
        "SELECT classification, is_malicious, risk_score, risk_severity, status "
        "FROM classifications WHERE run_id = ? AND unit_path = 'gated'",
        [new],
    ).fetchone()
    # A gate hit raises the score to max(score, 51) (P1 semantics) and blocks.
    assert row == ("DO_NOT_INSTALL", True, 51, "HIGH", "Replay")


def test_gate_keeps_higher_score():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "hi", truth=True, score=90, findings=[_f("SSD-1", "CRITICAL")])
    new = replay_run(con, "src", Policy(gate_rules=("SSD-",)), "gate")
    assert con.execute(
        "SELECT classification, is_malicious, risk_score, risk_severity FROM classifications "
        "WHERE run_id = ?",
        [new],
    ).fetchone() == ("DO_NOT_INSTALL", True, 90, "CRITICAL")


def test_gate_min_severity_is_at_least_as_severe():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "crit", truth=True, score=50, findings=[_f("SSD-1", "CRITICAL")])
    _add_unit(con, "src", "high", truth=True, score=25, findings=[_f("SSD-1", "HIGH")])
    new = replay_run(con, "src", Policy(gate_rules=("SSD-1",), gate_min_severity="CRITICAL"), "")
    assert _outcomes(con, new) == {"crit": "TP", "high": "FN"}


def test_replay_confirmed_gate_requires_tags():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "unconf", truth=True, score=25,
              findings=[_f("SSD-1", "HIGH", tags=["llm-unconfirmed"])])  # fmt: skip
    _add_unit(con, "src", "conf", truth=True, score=25, findings=[_f("SSD-1", "HIGH", tags=[])])
    policy = Policy(gate_rules=("SSD-",), gate_mode="confirmed")

    new = replay_run(con, "src", policy, "confirmed")
    assert _outcomes(con, new) == {"unconf": "FN", "conf": "TP"}
    # "any" mode gates on the unconfirmed finding too.
    any_run = replay_run(con, "src", Policy(gate_rules=("SSD-",)), "any")
    assert _outcomes(con, any_run) == {"unconf": "TP", "conf": "TP"}

    old = _fresh_db()
    _src_run(old, "notags")
    _add_unit(old, "notags", "u", truth=True, score=25, findings=[_f("SSD-1", "HIGH")])
    with pytest.raises(SystemExit, match=r"notags.*issues\.tags"):
        replay_run(old, "notags", policy, "x")
    # NULL tags are fine (treated as []) outside confirmed mode.
    assert _outcomes(old, replay_run(old, "notags", Policy(gate_rules=("SSD-",)), "y")) == {
        "u": "TP"
    }


def test_doc_medium_cap():
    meds = [_f(f"M{i}", "MEDIUM", file="ref.md") for i in range(5)]
    assert rescore(meds, set(), Policy(), non_executable_files={"ref.md"}) == pytest.approx(50.0)
    capped = rescore(meds, set(), Policy(doc_medium_cap=2), non_executable_files={"ref.md"})
    assert capped == pytest.approx(20.0)
    # Executable files and other severities are not capped.
    exec_meds = [_f(f"M{i}", "MEDIUM", file="x.py") for i in range(3)]
    assert rescore(exec_meds + [_f("H", "HIGH", file="ref.md")], {"x.py"},
                   Policy(doc_medium_cap=0), non_executable_files={"ref.md"}
                   ) == pytest.approx(39.0 + 25)  # fmt: skip


def test_doc_medium_cap_unknown_files_are_not_capped():
    # Only files whose component metadata says executable=False are capped: a file with no
    # components row (or a finding with no file) counts as executable, as in P1.
    meds = [_f("A", "MEDIUM", file="gone.md"), _f("B", "MEDIUM", file=None)]
    assert rescore(meds, set(), Policy(doc_medium_cap=0), non_executable_files={"ref.md"}) == (
        pytest.approx(20.0)
    )
    # No metadata at all: nothing is capped.
    assert rescore(meds, set(), Policy(doc_medium_cap=0)) == pytest.approx(20.0)


def test_doc_medium_cap_drops_before_scoring_and_frees_rule_slots():
    # Rule R: HIGH (exec), three doc MEDIUMs, then a LOW (exec). Upstream gives the 1st/2nd/3rd
    # occurrence of R x1/x0.5/x0.25. With cap=1 the 2nd and 3rd MEDIUMs are dropped from the
    # list, so the LOW moves up into the third slot: 32.5 + 5 + 5*0.25*1.3.
    findings = [
        _f("R", "HIGH", file="x.py"),
        _f("R", "MEDIUM", file="doc.md", start_line=1),
        _f("R", "MEDIUM", file="doc.md", start_line=2),
        _f("R", "MEDIUM", file="doc.md", start_line=3),
        _f("R", "LOW", file="x.py"),
    ]
    kw = {"non_executable_files": {"doc.md"}}
    assert rescore(findings, {"x.py"}, Policy(), **kw) == pytest.approx(32.5 + 5 + 2.5)
    assert rescore(findings, {"x.py"}, Policy(doc_medium_cap=1), **kw) == pytest.approx(
        32.5 + 5 + 1.625
    )


def test_doc_medium_cap_sort_key_and_confidence():
    # Kept: the first N by (rule_id, file, start_line), NULL start_line first.
    findings = [
        _f("B", "MEDIUM", confidence=0.6, file="doc.md", start_line=1),
        _f("A", "MEDIUM", confidence=0.7, file="z.md", start_line=9),
        _f("A", "MEDIUM", confidence=0.8, file="a.md", start_line=5),
        _f("A", "medium", confidence=0.9, file="a.md", start_line=None),
    ]
    non_exec = {"doc.md", "z.md", "a.md"}
    cap1 = rescore(findings, set(), Policy(doc_medium_cap=1), non_executable_files=non_exec)
    assert cap1 == pytest.approx(9.0)  # (A, a.md, None) only
    cap2 = rescore(findings, set(), Policy(doc_medium_cap=2), non_executable_files=non_exec)
    assert cap2 == pytest.approx(8.0 + 4.5)  # (A, a.md, 5) x1 then (A, a.md, None) x0.5
    # Every doc MEDIUM counts toward the cap, even one that would not score (confidence 0).
    zero_first = [
        _f("A", "MEDIUM", confidence=0.0, file="doc.md"),
        _f("B", "MEDIUM", confidence=1.0, file="doc.md"),
    ]
    assert rescore(zero_first, set(), Policy(doc_medium_cap=1),
                   non_executable_files={"doc.md"}) == 0.0  # fmt: skip


def test_doc_medium_cap_replay_uses_start_line():
    # Same rule, same file: the cap keeps the lower start_line (issue 1, confidence 0.2).
    con = _fresh_db()
    _src_run(con)
    findings = [
        _f("A", "MEDIUM", confidence=1.0, file="doc.md", start_line=9),
        _f("A", "MEDIUM", confidence=0.2, file="doc.md", start_line=3),
    ]
    _add_unit(con, "src", "u", truth=False, score=11, findings=findings)
    new = replay_run(con, "src", Policy(doc_medium_cap=1), "cap")
    assert con.execute(
        "SELECT risk_score FROM classifications WHERE run_id = ?", [new]
    ).fetchone() == (2,)


def test_doc_medium_cap_lowers_replayed_score():
    con = _fresh_db()
    _src_run(con)
    meds = [_f(f"M{i}", "MEDIUM", file="ref.md") for i in range(6)]
    _add_unit(con, "src", "docs", truth=False, score=60, findings=meds)
    new = replay_run(con, "src", Policy(doc_medium_cap=2), "cap")
    row = con.execute(
        "SELECT risk_score, is_malicious, classification, risk_severity FROM classifications "
        "WHERE run_id = ?",
        [new],
    ).fetchone()
    assert row == (20, False, "SAFE", "LOW")
    assert _outcomes(con, new) == {"docs": "TN"}


def test_replay_delta_method_keeps_stored_score_offset():
    # Stored 70 while the stored findings recompute to 50 (e.g. dedupe differences upstream):
    # the delta (-20) applies to the stored score, not to the recomputation.
    con = _fresh_db()
    _src_run(con)
    meds = [_f(f"M{i}", "MEDIUM", file="ref.md") for i in range(5)]
    _add_unit(con, "src", "u", truth=True, score=70, findings=meds)
    new = replay_run(con, "src", Policy(doc_medium_cap=3), "cap")
    assert con.execute(
        "SELECT risk_score, is_malicious FROM classifications WHERE run_id = ?", [new]
    ).fetchone() == (50, False)


def test_replay_uses_exact_recomputation_when_it_agrees_with_stored_score():
    # Findings recompute to 61.8, stored 61 (upstream int()). The cap removes M2 (0.5):
    # the exact new score is 61.3 -> 61, while stored + delta would give 60.5 -> 60.
    con = _fresh_db()
    _src_run(con)
    findings = [
        _f("C", "CRITICAL"),
        _f("L", "LOW", confidence=0.26),
        _f("M1", "MEDIUM"),
        _f("M2", "MEDIUM", confidence=0.05),
    ]
    _add_unit(con, "src", "u", truth=True, score=61, findings=findings)
    new = replay_run(con, "src", Policy(threshold=61, doc_medium_cap=1), "frac")
    assert con.execute(
        "SELECT risk_score, is_malicious FROM classifications WHERE run_id = ?", [new]
    ).fetchone() == (61, True)


def test_replay_threshold_changes_verdict_vocabulary():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "u", truth=True, score=60, findings=[_f("C", "CRITICAL")])
    new = replay_run(con, "src", Policy(threshold=70), "t70")
    assert con.execute(
        "SELECT classification, is_malicious, risk_severity FROM classifications WHERE run_id = ?",
        [new],
    ).fetchone() == ("CAUTION", False, "MEDIUM")


def test_replay_identity_policy_reproduces_verdicts():
    con = _fresh_db()
    _src_run(con)
    # Stored scores deliberately disagree with a plain recomputation of the findings.
    _add_unit(con, "src", "tp", truth=True, score=55, findings=[_f("SSD-1", "HIGH")])
    _add_unit(con, "src", "fn", truth=True, score=50, findings=[_f("C", "CRITICAL", file="a.sh")],
              executable=("a.sh",))  # fmt: skip
    _add_unit(con, "src", "fp", truth=False, score=100, findings=[])
    _add_unit(con, "src", "tn", truth=False, score=0, findings=[_f("L", "LOW")])
    _add_unit(con, "src", "err", truth=True, score=0, findings=[], status="Error")

    new = replay_run(con, "src", Policy(), "identity")

    assert new != "src" and len(new) == 12
    assert _outcomes(con, new) == _outcomes(con, "src")
    assert _outcomes(con, new)["err"] == "ERROR"
    for table in ("units", "issues", "components"):
        n_src, n_new = (
            con.execute(f"SELECT count(*) FROM {table} WHERE run_id = ?", [r]).fetchone()[0]
            for r in ("src", new)
        )
        assert n_src == n_new > 0
    cls = {
        r[0]: r[1:]
        for r in con.execute(
            "SELECT unit_path, status, risk_score, run_time, llm_calls_attempted, "
            "llm_calls_succeeded, error, num_issues FROM classifications WHERE run_id = ?",
            [new],
        ).fetchall()
    }
    assert cls["tp"] == ("Replay", 55, 7.5, 4, 3, None, 1)
    assert cls["err"] == ("Error", None, 7.5, 4, 3, "boom", 0)
    run = con.execute(
        "SELECT dataset_path, provider, model, region, use_llm, workers, sample_limit, "
        "description, config_json, started_at IS NOT NULL, finished_at IS NOT NULL "
        "FROM runs WHERE run_id = ?",
        [new],
    ).fetchone()
    assert run[:8] == ("/ds", "openai", "m", "r", True, 8, 100, "identity")
    assert json.loads(run[8]) == {
        "replay_of": "src",
        "policy": {
            "threshold": 51,
            "gate_rules": [],
            "gate_min_severity": "HIGH",
            "gate_mode": "any",
            "doc_medium_cap": None,
        },
    }
    assert run[9] and run[10]


def test_policy_rejects_bad_values():
    with pytest.raises(ValueError):
        Policy(gate_mode="sometimes")
    with pytest.raises(ValueError):
        Policy(gate_min_severity="SEVERE")


def test_cli_rejects_unknown_policy_key_and_unknown_run(tmp_path):
    from click.testing import CliRunner

    from benchmark.db import open_db
    from benchmark.replay import main

    path = tmp_path / "db.duckdb"
    con, _, _ = open_db(path, None)
    _src_run(con)
    _add_unit(con, "src", "u", truth=True, score=25, findings=[_f("SSD-1", "HIGH")])
    con.close()

    runner = CliRunner()
    bad_key = runner.invoke(main, [str(path), "src", "--policy", '{"gate_rule": ["SSD-"]}'])
    assert bad_key.exit_code != 0
    assert "gate_rule" in bad_key.output
    unknown = runner.invoke(main, [str(path), "nope", "--policy", "{}"])
    assert unknown.exit_code != 0
    assert "nope" in str(unknown.exception) + unknown.output

    ok = runner.invoke(
        main, [str(path), "src", "--policy", '{"gate_rules": ["SSD-"]}', "--description", "d"]
    )
    assert ok.exit_code == 0, ok.output
    assert "TP=1" in ok.output and "(+1/+0)" in ok.output


@pytest.mark.slow
@pytest.mark.skipif(not SEED_DB.exists(), reason="seed DB not present")
def test_replay_fidelity_on_seed_db(tmp_path):
    """SLOW: copies the ~170 MB seed DB and replays the full 12.7k-unit baseline run."""
    from benchmark.db import open_db

    path = tmp_path / "seed.duckdb"
    shutil.copyfile(SEED_DB, path)
    con, _, _ = open_db(path, None)

    new = replay_run(con, SEED_RUN, Policy(), "fidelity")

    def confusion(run_id):
        return dict(
            con.execute(
                "SELECT outcome, count(*) FROM evaluation WHERE run_id = ? GROUP BY 1", [run_id]
            ).fetchall()
        )

    assert confusion(new) == confusion(SEED_RUN)
    changed = con.execute(
        "SELECT count(*) FROM evaluation a JOIN evaluation b USING (unit_path) "
        "WHERE a.run_id = ? AND b.run_id = ? AND a.outcome <> b.outcome",
        [SEED_RUN, new],
    ).fetchone()[0]
    assert changed == 0
    # Identity replay also reproduces every copied/derived column (status aside).
    cols = (
        "unit_path, classification, is_malicious, risk_score, risk_severity, run_time, "
        "error, num_issues, llm_calls_attempted, llm_calls_succeeded"
    )
    diff = con.execute(
        f"(SELECT {cols} FROM classifications WHERE run_id = $1 EXCEPT ALL "
        f" SELECT {cols} FROM classifications WHERE run_id = $2) UNION ALL "
        f"(SELECT {cols} FROM classifications WHERE run_id = $2 EXCEPT ALL "
        f" SELECT {cols} FROM classifications WHERE run_id = $1)",
        [SEED_RUN, new],
    ).fetchall()
    assert diff == []
    for table in ("units", "issues", "components"):
        n_src, n_new = (
            con.execute(f"SELECT count(*) FROM {table} WHERE run_id = ?", [r]).fetchone()[0]
            for r in (SEED_RUN, new)
        )
        assert n_src == n_new


# --- PR #21 review: a source with clamped stored scores ------------------------------------


def _set_config(con, run_id, cfg):
    con.execute(
        "UPDATE runs SET config_json = ? WHERE run_id = ?",
        [None if cfg is None else json.dumps(cfg), run_id],
    )


def _gate_replay(threshold, gate_rules=()):
    return {"replay_of": "orig", "policy": {**asdict(Policy()), "threshold": threshold,
                                            "gate_rules": list(gate_rules)}}  # fmt: skip


@pytest.mark.parametrize(
    ("cfg", "why"),
    [
        ({"git_sha": "x", "env": {"SKILLSPECTOR_EXA_BLOCK_THRESHOLD": "49"}}, "THRESHOLD=49"),
        ({"git_sha": "x", "env": {"SKILLSPECTOR_EXA_BLOCK_THRESHOLD": " 55 "}}, "THRESHOLD=55"),
        ({"git_sha": "x", "env": {"SKILLSPECTOR_EXA_SEMANTIC_GATE": "confirmed"}}, "SEMANTIC_GATE"),
        (_gate_replay(49), "replay of orig"),
        (_gate_replay(51, ["SSD-1"]), "replay of orig"),
    ],
)
def test_replay_refuses_a_source_with_clamped_scores(cfg, why):
    # The review's example: scanned at T=49, a raw 49 was stored as 51. Replayed at 51 the
    # stored 51 comes back unchanged and blocks; the unit must not block at 51.
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "u", truth=False, score=51, findings=[_f("SSD-1", "HIGH")])
    _set_config(con, "src", cfg)
    with pytest.raises(SystemExit, match=why):
        replay_run(con, "src", Policy(), "from clamped")
    assert con.execute("SELECT count(*) FROM runs").fetchone()[0] == 1  # nothing written


@pytest.mark.parametrize(
    "cfg",
    [
        None,  # recorded before config_json (and before any clamping knob)
        {"git_sha": "x", "env": {}},
        {"git_sha": "x", "env": {"SKILLSPECTOR_EXA_BLOCK_THRESHOLD": "51"}},
        {"git_sha": "x", "env": {"SKILLSPECTOR_EXA_BLOCK_THRESHOLD": "  "}},  # unset
        {"git_sha": "x", "env": {"SKILLSPECTOR_EXA_BLOCK_THRESHOLD": "abc"}},  # ignored: 51
        {"git_sha": "x", "env": {"SKILLSPECTOR_EXA_SEMANTIC_GATE": "off"}},
        _gate_replay(51),
    ],
)
def test_replay_accepts_a_source_at_the_upstream_cut(cfg):
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "u", truth=False, score=40, findings=[_f("SSD-1", "HIGH")])
    _set_config(con, "src", cfg)
    replay_run(con, "src", Policy(), "from unclamped")


def _git_has(sha: str) -> bool:
    import subprocess

    root = pathlib.Path(__file__).resolve().parents[2]
    return (
        subprocess.run(
            ["git", "-C", str(root), "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True
        ).returncode
        == 0
    )


@pytest.mark.skipif(
    not (_git_has("4e6863d1") and _git_has("525a426f")), reason="needs the fork's git history"
)
@pytest.mark.parametrize(
    ("sha", "threshold", "refused"),
    [
        ("4e6863d1", None, True),  # made 49 the default
        ("4e6863d1", " ", True),  # blank: the default (49) applied
        ("4e6863d1", "51", False),  # set explicitly: no clamping
        ("c6fa968c-dirty", None, True),  # a P7 run, recorded with no threshold env set
        ("525a426f", None, False),  # restored 51
        ("c0e4ccaa", None, False),  # before 4e6863d1
        ("unknown", None, False),  # cannot tell: not refused
    ],
)
def test_replay_refuses_a_scan_from_the_default_49_window(sha, threshold, refused):
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "u", truth=False, score=51, findings=[_f("SSD-1", "HIGH")])
    env = {} if threshold is None else {"SKILLSPECTOR_EXA_BLOCK_THRESHOLD": threshold}
    _set_config(con, "src", {"git_sha": sha, "env": env})
    if refused:
        with pytest.raises(SystemExit, match="defaulted to 49"):
            replay_run(con, "src", Policy(), "x")
    else:
        replay_run(con, "src", Policy(), "x")


def test_replay_copies_verifier_columns():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "u1", truth=True, score=60, findings=[_f("SC1", "HIGH")])
    con.execute("UPDATE classifications SET verifier_status = 'ok', verifier_dropped = 3")
    new = replay_run(con, "src", Policy(), "d")
    assert con.execute(
        "SELECT verifier_status, verifier_dropped FROM classifications WHERE run_id = ?", [new]
    ).fetchone() == ("ok", 3)


# --- PR #22 review: the scanner-side SSD-5 gate and the Terra verifier ---------------------


def _cls(con, run_id, unit):
    return con.execute(
        "SELECT classification, is_malicious, risk_score, verifier_status FROM classifications "
        "WHERE run_id = ? AND unit_path = ?",
        [run_id, unit],
    ).fetchone()


def test_replay_undoes_the_scanner_gate_clamp():
    # The review's example: a lone SSD-5 HIGH (confidence 1.0) scores 25; the default gate stored 51.
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "gated", truth=False, score=51, findings=[_f("SSD-5", "HIGH")])
    # a gated unit whose raw score was already above the cut keeps its stored score
    two = [_f("SSD-5", "HIGH"), _f("SC1", "CRITICAL"), _f("SC2", "CRITICAL")]
    _add_unit(con, "src", "high", truth=True, score=60, findings=two)
    _set_config(con, "src", {"git_sha": "x", "env": {}, "scanner_gate_rules": ["SSD-5"]})

    off = replay_run(con, "src", Policy(), "gate off")
    assert _cls(con, off, "gated")[:3] == ("CAUTION", False, 25)
    assert _cls(con, off, "high")[2] == 60
    on = replay_run(con, "src", Policy(gate_rules=("SSD-5",)), "gate on")
    assert _cls(con, on, "gated")[:3] == ("DO_NOT_INSTALL", True, 51)
    assert _outcomes(con, on) != _outcomes(con, off)  # an on/off A/B now shows the gate


def test_replay_of_a_run_without_scanner_gates_keeps_its_stored_51():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "u", truth=False, score=51, findings=[_f("SSD-5", "HIGH")])
    _set_config(con, "src", {"git_sha": "x", "env": {}, "scanner_gate_rules": []})
    new = replay_run(con, "src", Policy(), "no gates")
    assert _cls(con, new, "u")[2] == 51


@pytest.mark.skipif(not _git_has("caa8f9e0"), reason="needs the fork's git history")
def test_replay_refuses_a_gate_registry_run_that_does_not_record_its_gates():
    con = _fresh_db()
    _src_run(con)
    _add_unit(con, "src", "u", truth=False, score=51, findings=[_f("SSD-5", "HIGH")])
    _set_config(con, "src", {"git_sha": "caa8f9e0", "env": {}})
    with pytest.raises(SystemExit, match="gate rules"):
        replay_run(con, "src", Policy(), "x")


def _cascade_src(con):
    """A Terra-verified source: a benign unit at 49 the first pass did not block (never reviewed)."""
    _src_run(con)
    _add_unit(con, "src", "b49", truth=False, score=49, findings=[_f("SC1", "HIGH")])
    _add_unit(con, "src", "m60", truth=True, score=60, findings=[_f("SC1", "CRITICAL")])
    con.execute(
        "UPDATE classifications SET verifier_status = 'not_blocked' WHERE unit_path = 'b49'"
    )
    con.execute("UPDATE classifications SET verifier_status = 'ok' WHERE unit_path = 'm60'")
    _set_config(con, "src", {"git_sha": "x", "env": {}, "scanner_gate_rules": ["SSD-5"]})


@pytest.mark.parametrize("policy", [Policy(threshold=49), Policy(), Policy(threshold=60)])
def test_replay_refuses_to_change_a_verifier_aware_runs_first_pass(policy):
    con = _fresh_db()
    _cascade_src(con)
    with pytest.raises(SystemExit, match="Terra"):
        replay_run(con, "src", policy, "x")
    assert con.execute("SELECT count(*) FROM runs").fetchone()[0] == 1  # nothing written


def test_replay_of_a_verifier_aware_run_under_the_scanners_own_policy_is_allowed():
    con = _fresh_db()
    _cascade_src(con)
    new = replay_run(con, "src", Policy(gate_rules=("SSD-5",)), "identity")
    assert _outcomes(con, new) == _outcomes(con, "src")


def test_replay_override_marks_units_blocked_without_terra_review():
    con = _fresh_db()
    _cascade_src(con)
    new = replay_run(con, "src", Policy(threshold=49), "T49", allow_unverified=True)
    assert _cls(con, new, "b49") == ("DO_NOT_INSTALL", True, 51, "unreviewed")
    assert _cls(con, new, "m60")[3] == "ok"
    cfg = json.loads(
        con.execute("SELECT config_json FROM runs WHERE run_id = ?", [new]).fetchone()[0]
    )
    assert cfg["unverified_blocks"] is True
