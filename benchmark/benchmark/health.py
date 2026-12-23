"""Run-health gate: flag runs poisoned or degraded by dropped LLM calls or errors.

Verifier checks: ``unavailable`` (the endpoint does not serve Terra) counts as a verifier error, so a run
where Terra is unreachable fails. An LLM run whose ``runs.config_json`` env records
``SKILLSPECTOR_EXA_VERIFIER_BASE_URL`` (a verifier-aware benchmark run) must carry verifier metadata on
every successfully scanned unit; a NULL ``verifier_status`` there means the verifier never ran (e.g. the
report-node patch is not wired into the compiled graph). Runs without that key are not checked.
"""

import json
import sys

import click

from .db import column_or_null

MAX_DROPPED_FRACTION = 0.10
MAX_ERROR_FRACTION = 0.01
MAX_VERIFIER_ERROR_FRACTION = 0.05
MIN_MEDIAN_RUN_TIME = 3.0
SEMANTIC_PREFIXES = ("SSD-", "SDI-", "SQP-")
VERIFIER_URL_ENV = "SKILLSPECTOR_EXA_VERIFIER_BASE_URL"
VERIFIER_FAILED = ("error", "unavailable")


def _verifier_aware(config_json) -> bool:
    """True when a run's stored config records the verifier endpoint; missing or invalid JSON is False."""
    if not config_json:
        return False
    try:
        env = json.loads(config_json).get("env")
    except (TypeError, ValueError, AttributeError):
        return False
    return isinstance(env, dict) and VERIFIER_URL_ENV in env


def check_health(con, run_id: str) -> list[str]:
    """Return problems found in ``run_id`` (empty list = healthy)."""
    return check_health_pooled(con, [run_id])


def check_health_pooled(con, run_ids: list[str]) -> list[str]:
    """Problems of ``run_ids`` judged as one run (a union replicate): scans, dropped calls and
    errors summed, semantic issues counted over all of them, the median run_time over all
    their scans, and the LLM checks applied if any of them used the LLM. Raises ``KeyError``
    naming the first unknown run."""
    if not run_ids:
        raise ValueError("no run ids")
    marks = ", ".join("?" * len(run_ids))
    config_json = column_or_null(con, "runs", "config_json")
    rows = con.execute(
        f"SELECT run_id, use_llm, {config_json} FROM runs WHERE run_id IN ({marks})", run_ids
    ).fetchall()
    use = {r: u for r, u, _ in rows}
    for r in run_ids:
        if r not in use:
            raise KeyError(r)
    verifier_runs = [r for r, u, cfg in rows if u and _verifier_aware(cfg)]
    use_llm = any(bool(use[r]) for r in run_ids)

    attempted = column_or_null(con, "classifications", "llm_calls_attempted")
    succeeded = column_or_null(con, "classifications", "llm_calls_succeeded")
    total, dropped, run_times_n, median = con.execute(
        "SELECT count(*),"
        f" count(*) FILTER (WHERE {succeeded} < {attempted}),"
        " count(run_time), median(run_time)"
        f" FROM classifications WHERE run_id IN ({marks})",
        run_ids,
    ).fetchone()
    if total == 0:
        return ["no scans recorded for " + ("this run" if len(run_ids) == 1 else "these runs")]

    problems: list[str] = []
    if use_llm:
        (n_sem,) = con.execute(
            f"SELECT count(*) FROM issues WHERE run_id IN ({marks})"
            " AND (starts_with(rule_id, 'SSD-') OR starts_with(rule_id, 'SDI-')"
            " OR starts_with(rule_id, 'SQP-'))",
            run_ids,
        ).fetchone()
        if n_sem == 0:
            problems.append("LLM run has no SSD-/SDI-/SQP- issues (semantic rules never fired)")

    if dropped / total > MAX_DROPPED_FRACTION:
        problems.append(
            f"dropped LLM calls in {dropped / total:.1%} of scans ({dropped}/{total})"
            f" > {MAX_DROPPED_FRACTION:.0%}"
        )

    (errors,) = con.execute(
        f"SELECT count(*) FROM evaluation WHERE run_id IN ({marks}) AND outcome = 'ERROR'",
        run_ids,
    ).fetchone()
    if errors / total > MAX_ERROR_FRACTION:
        problems.append(
            f"ERROR outcomes in {errors / total:.1%} of scans ({errors}/{total})"
            f" > {MAX_ERROR_FRACTION:.0%}"
        )

    vstatus = column_or_null(con, "classifications", "verifier_status")
    failed = ", ".join(f"'{s}'" for s in VERIFIER_FAILED)
    verified, verr = con.execute(
        f"SELECT count(*) FILTER (WHERE {vstatus} IN ('ok', 'refused', {failed})),"
        f" count(*) FILTER (WHERE {vstatus} IN ({failed}))"
        f" FROM classifications WHERE run_id IN ({marks})",
        run_ids,
    ).fetchone()
    if verified and verr / verified > MAX_VERIFIER_ERROR_FRACTION:
        problems.append(
            f"verifier errors in {verr / verified:.1%} of verified scans ({verr}/{verified})"
            f" > {MAX_VERIFIER_ERROR_FRACTION:.0%}"
        )

    if verifier_runs:
        vmarks = ", ".join("?" * len(verifier_runs))
        n, m = con.execute(
            f"SELECT count(*), count(*) FILTER (WHERE {vstatus} IS NULL)"
            f" FROM classifications WHERE run_id IN ({vmarks})"
            " AND status IS DISTINCT FROM 'Error' AND is_malicious IS NOT NULL",
            verifier_runs,
        ).fetchone()
        if m:
            problems.append(f"verifier metadata missing in {m} of {n} scans")

    if use_llm and run_times_n > 0 and median < MIN_MEDIAN_RUN_TIME:
        problems.append(f"median run_time {median:.2f}s < {MIN_MEDIAN_RUN_TIME:g}s on an LLM run")
    return problems


@click.command()
@click.argument("db_path", metavar="DB")
@click.argument("run", metavar="RUN")
def main(db_path, run):
    """Check that RUN in DB is healthy; exit 1 and list problems otherwise."""
    import duckdb

    con = duckdb.connect(db_path, read_only=True)
    try:
        try:
            problems = check_health(con, run)
        except KeyError:
            raise click.ClickException(f"run {run!r} not found in {db_path}") from None
    finally:
        con.close()
    if problems:
        for p in problems:
            click.echo(f"UNHEALTHY: {p}")
        sys.exit(1)
    click.echo(f"run {run} healthy")
