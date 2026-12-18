import pytest
from test_db import _fresh_db

from benchmark.health import check_health, check_health_pooled


def _make_run(**kw):
    con = _fresh_db()
    _add_run(con, **kw)
    return con


def _add_run(
    con,
    *,
    use_llm=True,
    n=20,
    semantic=True,
    dropped=0,
    errors=0,
    run_time=10.0,
    run_id="r",
    first=0,
):
    """``n`` units ``u{first}``.. into ``con``; the first ``errors`` are ERROR scans."""
    con.execute("INSERT INTO runs (run_id, use_llm) VALUES (?, ?)", [run_id, use_llm])
    for i in range(n):
        u = f"u{first + i}"
        con.execute(
            "INSERT INTO units (run_id, unit_path, is_malicious) VALUES (?, ?, TRUE)", [run_id, u]
        )
        is_err = i < errors
        is_drop = errors <= i < errors + dropped
        con.execute(
            "INSERT INTO classifications (run_id, unit_path, is_malicious, status, run_time,"
            " llm_calls_attempted, llm_calls_succeeded) VALUES (?, ?, ?, ?, ?, 3, ?)",
            [
                run_id,
                u,
                None if is_err else True,
                "Error" if is_err else "Done",
                run_time,
                2 if is_drop else 3,
            ],
        )
        rule = "SSD-1" if (semantic and i == n - 1) else "SC1"
        con.execute(
            "INSERT INTO issues (run_id, unit_path, issue_index, rule_id) VALUES (?, ?, 0, ?)",
            [run_id, u, rule],
        )
    return con


def test_health_flags_llm_run_without_semantic_rules():
    problems = check_health(_make_run(semantic=False), "r")
    assert any("no SSD-/SDI-/SQP- issues" in p for p in problems)


def test_health_flags_dropped_llm_calls():
    problems = check_health(_make_run(dropped=3), "r")
    assert any("15.0%" in p and "> 10%" in p for p in problems)


def test_health_dropped_threshold_is_ten_percent():
    assert check_health(_make_run(n=100, dropped=10), "r") == []  # exactly 10% passes
    problems = check_health(_make_run(n=100, dropped=11), "r")  # just over 10% fails
    assert any("dropped LLM calls in 11.0% of scans (11/100) > 10%" in p for p in problems)


def test_health_ok():
    assert check_health(_make_run(), "r") == []


def test_health_static_run_skips_llm_checks():
    con = _make_run(use_llm=False, semantic=False, run_time=0.1)
    assert check_health(con, "r") == []


def test_health_flags_errors_and_slow_median_and_no_scans():
    assert any("ERROR" in p for p in check_health(_make_run(errors=2), "r"))
    assert any("run_time" in p for p in check_health(_make_run(run_time=1.0), "r"))
    con = _fresh_db()
    con.execute("INSERT INTO runs (run_id, use_llm) VALUES ('e', TRUE)")
    assert any("no scans" in p for p in check_health(con, "e"))


def test_health_null_run_time_and_null_calls_are_tolerated():
    con = _make_run()
    con.execute("UPDATE classifications SET run_time = NULL, llm_calls_attempted = NULL")
    assert check_health(con, "r") == []


def test_check_health_is_pooled_check_of_one_run():
    for kw in ({}, {"semantic": False}, {"dropped": 3}, {"errors": 2}, {"run_time": 1.0}):
        con = _make_run(**kw)
        assert check_health(con, "r") == check_health_pooled(con, ["r"])
    con = _make_run()
    with pytest.raises(KeyError, match="nope"):
        check_health_pooled(con, ["r", "nope"])


def test_pooled_health_two_percent_each_fails_both_ways():
    con = _fresh_db()
    _add_run(con, run_id="a", n=100, errors=2)
    _add_run(con, run_id="b", n=100, errors=2, first=100)
    assert any("ERROR" in p for p in check_health(con, "a"))
    assert any("ERROR" in p for p in check_health(con, "b"))
    problems = check_health_pooled(con, ["a", "b"])
    assert any("ERROR outcomes in 2.0% of scans (4/200)" in p for p in problems), problems


def test_pooled_health_judges_union_as_one_run():
    con = _fresh_db()
    _add_run(con, run_id="a", n=50, errors=1)  # 2.0% alone
    _add_run(con, run_id="b", n=150, first=50)
    assert any("ERROR" in p for p in check_health(con, "a"))  # the old per-member rule fails it
    assert check_health_pooled(con, ["a", "b"]) == []  # 1/200 = 0.5%


def test_pooled_health_pools_dropped_semantic_median_and_use_llm():
    con = _fresh_db()
    # a: static, no semantic issues, fast, 2 of 10 dropped (20% alone)
    _add_run(con, run_id="a", n=10, use_llm=False, semantic=False, run_time=0.1, dropped=2)
    # b: LLM, one semantic issue, slow
    _add_run(con, run_id="b", n=30, first=10, run_time=10.0)
    assert any("dropped" in p for p in check_health(con, "a"))
    # pooled: use_llm from b, semantic count 1, median run_time 10.0, dropped 2/40 = 5%
    assert check_health_pooled(con, ["a", "b"]) == []
    # an LLM member with no semantic issue anywhere fails the pooled semantic check
    con = _fresh_db()
    _add_run(con, run_id="a", n=10, use_llm=False, semantic=False)
    _add_run(con, run_id="b", n=10, first=10, semantic=False)
    assert any("no SSD-/SDI-/SQP- issues" in p for p in check_health_pooled(con, ["a", "b"]))
    # pooled median: 15 fast + 10 slow scans -> median 1.0 < 3
    con = _fresh_db()
    _add_run(con, run_id="a", n=15, run_time=1.0)
    _add_run(con, run_id="b", n=10, first=15, run_time=10.0)
    assert any("median run_time 1.00s" in p for p in check_health_pooled(con, ["a", "b"]))


def test_health_reads_a_db_recorded_before_llm_call_counts(tmp_path):
    """A DB never reopened for writing lacks the migrated columns; read-only tools must
    still judge it, counting no dropped calls (unknown) as a migrated DB's NULLs would."""
    from click.testing import CliRunner
    from test_db import _pre_migration_db

    from benchmark.health import main

    path = tmp_path / "old.duckdb"
    con = _pre_migration_db(path)
    con.execute("INSERT INTO runs (run_id, use_llm) VALUES ('r', TRUE)")
    for i in range(5):
        con.execute(
            "INSERT INTO classifications (run_id, unit_path, status, run_time)"
            " VALUES ('r', ?, 'Done', 10.0)",
            [f"u{i}"],
        )
    con.execute(
        "INSERT INTO issues (run_id, unit_path, issue_index, rule_id) VALUES ('r', 'u0', 0, 'SSD-1')"
    )
    con.close()

    result = CliRunner().invoke(main, [str(path), "r"])
    assert result.exit_code == 0, result.output
    assert "run r healthy" in result.output


def _verifier_db(statuses):
    con = _make_run(n=len(statuses))
    for i, st in enumerate(statuses):
        con.execute(
            "UPDATE classifications SET verifier_status = ? WHERE unit_path = ?", [st, f"u{i}"]
        )
    return con


def test_health_flags_verifier_errors():
    con = _verifier_db(["error"] * 2 + ["ok"] * 8)
    probs = check_health(con, "r")
    assert "verifier errors in 20.0% of verified scans (2/10) > 5%" in probs
    assert not any("verifier" in p for p in check_health(_verifier_db(["ok"] * 10), "r"))
    assert not any("verifier" in p for p in check_health(_verifier_db([None] * 10), "r"))
    # scans that were not verified do not dilute the fraction
    mixed = _verifier_db(["error"] + ["not_blocked"] * 9)
    assert any("(1/1)" in p for p in check_health(mixed, "r"))
    # unavailable (endpoint does not serve Terra) counts as a verifier failure
    probs = check_health(_verifier_db(["unavailable"] * 10), "r")
    assert "verifier errors in 100.0% of verified scans (10/10) > 5%" in probs
    probs = check_health(_verifier_db(["unavailable", "error"] + ["ok"] * 18), "r")
    assert "verifier errors in 10.0% of verified scans (2/20) > 5%" in probs


VERIFIER_CONFIG = (
    '{"git_sha": "abc", "env": {"SKILLSPECTOR_EXA_VERIFIER_BASE_URL": "https://x/openai/v1"}}'
)


def _with_config(con, config, run_id="r"):
    con.execute("UPDATE runs SET config_json = ? WHERE run_id = ?", [config, run_id])
    return con


def test_health_flags_missing_verifier_metadata_on_verifier_aware_run():
    con = _with_config(_verifier_db(["not_blocked"] * 7 + [None] * 3), VERIFIER_CONFIG)
    assert "verifier metadata missing in 3 of 10 scans" in check_health(con, "r")


def test_health_missing_verifier_metadata_ignores_error_scans():
    con = _with_config(_make_run(n=10, errors=2), VERIFIER_CONFIG)
    con.execute(
        "UPDATE classifications SET verifier_status = 'not_blocked' WHERE status <> 'Error'"
    )
    assert not any("metadata missing" in p for p in check_health(con, "r"))


def test_health_verifier_metadata_present_not_flagged():
    con = _with_config(_verifier_db(["not_blocked"] * 8 + ["ok", "disabled"]), VERIFIER_CONFIG)
    assert check_health(con, "r") == []


def test_health_verifier_metadata_not_checked_without_the_key():
    for config in (None, "not json", '{"git_sha": "abc", "env": {}}', '["a"]', '{"env": null}'):
        con = _with_config(_verifier_db([None] * 10), config)
        assert check_health(con, "r") == [], config
    # a static (no-LLM) run is not checked either
    con = _make_run(use_llm=False, semantic=False, run_time=0.1)
    _with_config(con, VERIFIER_CONFIG)
    assert check_health(con, "r") == []


def test_pooled_health_checks_verifier_metadata_only_on_aware_members():
    con = _fresh_db()
    _add_run(con, run_id="old", n=10)  # no config_json: NULL statuses not checked
    _add_run(con, run_id="new", n=10, first=10)
    _with_config(con, VERIFIER_CONFIG, run_id="new")
    con.execute("UPDATE classifications SET verifier_status = 'not_blocked' WHERE run_id = 'new'")
    assert check_health_pooled(con, ["old", "new"]) == []
    con.execute(
        "UPDATE classifications SET verifier_status = NULL WHERE run_id = 'new' AND unit_path = 'u10'"
    )
    assert "verifier metadata missing in 1 of 10 scans" in check_health_pooled(con, ["old", "new"])
