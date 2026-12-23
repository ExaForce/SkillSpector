# SPDX-License-Identifier: Apache-2.0
"""Tests for run deletion across the benchmark DuckDB schema."""

from __future__ import annotations

import json
import re

import duckdb

from benchmark.db import (
    _EVAL_VIEW,
    _RUN_TABLES,
    _SCHEMA,
    config_snapshot,
    delete_runs,
    run_row_counts,
)


def _fresh_db():
    con = duckdb.connect()  # in-memory
    con.execute(_SCHEMA)
    con.execute(_EVAL_VIEW)
    return con


_MIGRATED_COLUMNS = {
    ("classifications", "llm_calls_attempted"),
    ("classifications", "llm_calls_succeeded"),
    ("classifications", "verifier_status"),
    ("classifications", "verifier_dropped"),
    ("issues", "tags"),
    ("runs", "config_json"),
}


def _pre_migration_db(path=None):
    """A DB with the schema from before ``_MIGRATIONS``: none of its columns exist, as in a
    results DB written by an older ``benchmark`` and never reopened for writing."""
    con = duckdb.connect(str(path) if path else ":memory:")
    con.execute(_SCHEMA)
    for table, column in _MIGRATED_COLUMNS:
        con.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
    con.execute(_EVAL_VIEW)
    left = {
        (t, c)
        for t, c in con.execute("SELECT table_name, column_name FROM duckdb_columns()").fetchall()
    }
    assert not (left & _MIGRATED_COLUMNS)
    return con


def test_pre_migration_db_lacks_every_migrated_column():
    """Guard: a column added to ``_MIGRATIONS`` must also be dropped by ``_pre_migration_db``."""
    from benchmark.db import _MIGRATIONS

    pattern = re.compile(r"ALTER TABLE (\w+) ADD COLUMN IF NOT EXISTS (\w+) ")
    assert {pattern.match(s).groups() for s in _MIGRATIONS} == _MIGRATED_COLUMNS


def _seed_run(con, run_id: str) -> None:
    """One row per run-scoped table for ``run_id`` (partial inserts; other cols null)."""
    con.execute("INSERT INTO runs (run_id) VALUES (?)", [run_id])
    con.execute("INSERT INTO units (run_id, unit_path) VALUES (?, 'u')", [run_id])
    con.execute("INSERT INTO classifications (run_id, unit_path) VALUES (?, 'u')", [run_id])
    con.execute("INSERT INTO issues (run_id, unit_path, issue_index) VALUES (?, 'u', 0)", [run_id])
    con.execute("INSERT INTO components (run_id, unit_path) VALUES (?, 'u')", [run_id])


def test_delete_runs_removes_target_across_all_tables_and_spares_others():
    con = _fresh_db()
    _seed_run(con, "keep")
    _seed_run(con, "drop")

    assert sum(run_row_counts(con, "drop").values()) == len(_RUN_TABLES)

    delete_runs(con, ["drop"])

    assert sum(run_row_counts(con, "drop").values()) == 0
    for table in _RUN_TABLES:
        assert con.execute(f"SELECT count(*) FROM {table} WHERE run_id='drop'").fetchone()[0] == 0
        assert con.execute(f"SELECT count(*) FROM {table} WHERE run_id='keep'").fetchone()[0] == 1


def test_delete_runs_handles_multiple_ids_in_one_call():
    con = _fresh_db()
    for rid in ("a", "b", "c"):
        _seed_run(con, rid)

    delete_runs(con, ["a", "c"])

    survivors = [r[0] for r in con.execute("SELECT run_id FROM runs ORDER BY run_id").fetchall()]
    assert survivors == ["b"]


def test_run_row_counts_reports_per_table():
    con = _fresh_db()
    _seed_run(con, "x")
    counts = run_row_counts(con, "x")
    assert counts == dict.fromkeys(_RUN_TABLES, 1)


def test_delete_runs_noop_on_empty_id_list():
    con = _fresh_db()
    _seed_run(con, "x")
    delete_runs(con, [])
    assert con.execute("SELECT count(*) FROM runs").fetchone()[0] == 1


def test_open_db_adds_llm_call_columns_to_an_older_db(tmp_path):
    from benchmark.db import open_db

    path = tmp_path / "old.duckdb"
    con = duckdb.connect(str(path))
    con.execute(_SCHEMA)
    for col in ("llm_calls_attempted", "llm_calls_succeeded"):
        con.execute(f"ALTER TABLE classifications DROP COLUMN {col}")
    con.execute(_EVAL_VIEW)
    cols = {r[0] for r in con.execute("DESCRIBE classifications").fetchall()}
    assert not cols & {"llm_calls_attempted", "llm_calls_succeeded"}
    con.close()

    con, _, _ = open_db(path, None)
    cols = {r[0] for r in con.execute("DESCRIBE classifications").fetchall()}
    assert {"llm_calls_attempted", "llm_calls_succeeded"} <= cols


def _scan_with_issue(tags):
    from benchmark.models import ScanResult, Unit

    unit = Unit(
        unit_path="Skills/malware/x", category="skill", source_path="/x",
        display_name="x", is_malicious=True,
    )  # fmt: skip
    issue = {"id": "SSD-1", "severity": "HIGH", "confidence": 0.9, "location": {"file": "SKILL.md"}}
    if tags is not None:
        issue["tags"] = tags
    return ScanResult(unit=unit, scan_status="ok", issues=[issue])


def test_record_result_persists_finding_tags():
    from benchmark.db import record_result

    con = _fresh_db()
    record_result(con, "r", _scan_with_issue(["llm-unconfirmed"]), no_llm=False)
    record_result(con, "s", _scan_with_issue(None), no_llm=False)

    tags = dict(con.execute("SELECT run_id, tags FROM issues ORDER BY run_id").fetchall())
    assert tags == {"r": ["llm-unconfirmed"], "s": []}
    unconfirmed = con.execute(
        "SELECT count(*) FROM issues WHERE list_contains(tags, 'llm-unconfirmed')"
    ).fetchone()[0]
    assert unconfirmed == 1


def test_record_result_persists_verifier_columns():
    from benchmark.db import record_result

    con = _fresh_db()
    res = _scan_with_issue(None)
    res.verifier_status, res.verifier_dropped = "ok", 2
    record_result(con, "r", res, no_llm=False)
    assert con.execute(
        "SELECT verifier_status, verifier_dropped FROM classifications"
    ).fetchone() == ("ok", 2)


def test_open_db_adds_issue_tags_column_to_an_older_db(tmp_path):
    from benchmark.db import open_db

    path = tmp_path / "old.duckdb"
    con = duckdb.connect(str(path))
    con.execute(_SCHEMA.replace(",\n    tags VARCHAR[]", ""))
    con.execute(_EVAL_VIEW)
    assert "tags" not in {r[0] for r in con.execute("DESCRIBE issues").fetchall()}
    con.close()

    con, _, _ = open_db(path, None)
    assert "tags" in {r[0] for r in con.execute("DESCRIBE issues").fetchall()}


def test_config_snapshot_keeps_flags_drops_secrets():
    env = {
        "SKILLSPECTOR_EXA_X": "on",
        "SKILLSPECTOR_API_KEY": "s",
        "SKILLSPECTOR_TOKEN_LIMIT": "5",
        "MODEL_OVERRIDE": "m",
        "MODEL_OVERRIDE_SECRET": "s",
        "OPENAI_API_KEY": "s",
        "PATH": "/bin",
    }
    snap = json.loads(config_snapshot(env, "abc123"))
    assert snap == {"git_sha": "abc123", "env": {"SKILLSPECTOR_EXA_X": "on", "MODEL_OVERRIDE": "m"}}


def test_open_db_adds_config_json_to_an_older_db(tmp_path):
    from benchmark.db import open_db

    path = tmp_path / "old.duckdb"
    con = duckdb.connect(str(path))
    con.execute(_SCHEMA.replace(",\n    config_json TEXT", ""))
    con.execute(_EVAL_VIEW)
    assert "config_json" not in {r[0] for r in con.execute("DESCRIBE runs").fetchall()}
    con.close()

    con, _, _ = open_db(path, None)
    assert "config_json" in {r[0] for r in con.execute("DESCRIBE runs").fetchall()}


def test_current_git_sha_is_nonempty_string():
    from benchmark.db import current_git_sha

    assert current_git_sha()


def test_text_coerces_non_string_explanation():
    from benchmark.db import _text

    assert _text(None) == ""
    assert _text("abc") == "abc"
    assert _text("x" * 5000) == "x" * 4000
    assert _text({"why": "exfil"}) == '{"why": "exfil"}'
    assert _text(["a", 1]) == '["a", 1]'


def test_record_result_stores_non_string_explanation_as_json():
    from benchmark.db import record_result

    con = _fresh_db()
    scan = _scan_with_issue(None)
    scan.issues[0]["explanation"] = {"why": "x"}
    record_result(con, "r", scan, no_llm=False)
    row = con.execute("SELECT explanation FROM issues WHERE run_id='r'").fetchone()
    assert row == ('{"why": "x"}',)


def test_line_or_none_coercion():
    from benchmark.db import _line_or_none

    for kept in (0, 42, 2**31 - 1):
        assert _line_or_none(kept) == kept
    assert _line_or_none(12.0) == 12
    assert _line_or_none("7") == 7
    for bad in (None, 2**31, 9900000000000001, -1, True, "abc", float("nan"), 1.5, float("inf")):
        assert _line_or_none(bad) is None, bad


def test_record_result_stores_out_of_range_line_as_null():
    from benchmark.db import record_result

    con = _fresh_db()
    scan = _scan_with_issue(None)
    scan.issues[0]["location"] = {
        "file": "SKILL.md",
        "start_line": 9900000000000001,
        "end_line": 5,
    }
    record_result(con, "r", scan, no_llm=False)
    row = con.execute("SELECT start_line, end_line FROM issues WHERE run_id='r'").fetchone()
    assert row == (None, 5)


def test_record_result_is_atomic_on_failure():
    import pytest

    from benchmark.db import record_result

    con = _fresh_db()
    good = _scan_with_issue(None)
    bad = _scan_with_issue(None)
    bad.issues = [dict(bad.issues[0]), {**bad.issues[0], "confidence": "high"}]
    with pytest.raises(duckdb.Error):
        record_result(con, "r", bad, no_llm=False)
    for table in ("units", "classifications", "issues", "components"):
        assert con.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0, table
    record_result(con, "r", good, no_llm=False)  # connection still usable
    assert con.execute("SELECT count(*) FROM issues").fetchone()[0] == 1


def _classify(con, run_id, unit, status, attempted, succeeded):
    con.execute(
        "INSERT INTO classifications (run_id, unit_path, status, llm_calls_attempted, "
        "llm_calls_succeeded) VALUES (?, ?, ?, ?, ?)",
        [run_id, unit, status, attempted, succeeded],
    )


def test_print_summary_reports_lost_llm_calls_as_rates(capsys):
    from benchmark.db import print_summary

    con = _fresh_db()
    _classify(con, "r", "a", "LLM", 10, 10)
    _classify(con, "r", "b", "LLM", 10, 8)
    _classify(con, "r", "c", "LLM", 20, 20)
    _classify(con, "r", "d", "Error", None, None)
    print_summary(con, "r")
    out = capsys.readouterr().out
    assert "2/40 calls (5.0%)" in out
    assert "1/3 scans (33.3%)" in out
    assert "1 errored/timed-out scans not counted" in out


def test_print_summary_is_quiet_when_no_calls_were_lost(capsys):
    from benchmark.db import print_summary

    con = _fresh_db()
    _classify(con, "r", "a", "LLM", 10, 10)
    print_summary(con, "r")
    assert "lost LLM calls" not in capsys.readouterr().out
