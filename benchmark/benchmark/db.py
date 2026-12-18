"""DuckDB output: schema definition and result persistence.

Output tables: ``runs``, ``units`` (ground truth), ``classifications``
(SkillSpector verdict), ``issues``, ``components``, plus an ``evaluation`` view
that labels every scan TP/FP/TN/FN/ERROR.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
from collections.abc import Mapping

from .config import MALICIOUS_RECOMMENDATION
from .models import ScanResult

_SCHEMA = """
CREATE TABLE runs (
    run_id TEXT PRIMARY KEY,
    started_at TIMESTAMP,
    finished_at TIMESTAMP,
    dataset_path TEXT,
    provider TEXT,
    model TEXT,
    region TEXT,
    use_llm BOOLEAN,
    workers INTEGER,
    sample_limit INTEGER,
    description TEXT,
    config_json TEXT
);
CREATE TABLE units (
    run_id TEXT,
    unit_path TEXT,
    category TEXT,
    source_path TEXT,
    display_name TEXT,
    is_malicious BOOLEAN,
    label TEXT,
    best_guess_label TEXT,
    label_source TEXT,
    attack_vector TEXT,
    behavior TEXT,
    insertion_strategy TEXT,
    corpus TEXT,
    sample_type TEXT
);
CREATE TABLE classifications (
    run_id TEXT,
    unit_path TEXT,
    classification TEXT,
    is_malicious BOOLEAN,
    risk_score INTEGER,     -- 0-100 score behind the verdict (severity, not a probability)
    risk_severity TEXT,
    run_time DOUBLE,
    status TEXT,
    error TEXT,
    num_issues INTEGER,
    llm_calls_attempted INTEGER,
    llm_calls_succeeded INTEGER,  -- < attempted: some LLM batches were dropped (e.g. 429s)
    verifier_status VARCHAR,  -- Terra verifier outcome (ok/refused/error/not_blocked/...)
    verifier_dropped INTEGER  -- findings the verifier dropped
);
CREATE TABLE issues (
    run_id TEXT,
    unit_path TEXT,
    issue_index INTEGER,
    rule_id TEXT,
    category TEXT,
    pattern TEXT,
    severity TEXT,
    confidence DOUBLE,
    file TEXT,
    start_line INTEGER,
    end_line INTEGER,
    intent TEXT,
    explanation TEXT,
    tags VARCHAR[]  -- e.g. 'llm-unconfirmed': kept by the severity floor, not meta-confirmed
);
CREATE TABLE components (
    run_id TEXT,
    unit_path TEXT,
    path TEXT,
    type TEXT,
    lines INTEGER,
    executable BOOLEAN,
    size_bytes BIGINT
);
"""

# Ground truth (units.is_malicious) vs SkillSpector's verdict
# (classifications.is_malicious), labeled per scan.
_EVAL_VIEW = """
CREATE VIEW evaluation AS
SELECT
    u.run_id,
    u.unit_path,
    u.category,
    u.corpus,
    u.attack_vector,
    u.behavior,
    u.is_malicious AS truth_malicious,
    c.is_malicious AS predicted_malicious,
    c.classification,
    c.risk_score,
    c.risk_severity,
    c.status,
    CASE
        WHEN c.status = 'Error' OR c.is_malicious IS NULL THEN 'ERROR'
        WHEN u.is_malicious AND c.is_malicious THEN 'TP'
        WHEN u.is_malicious AND NOT c.is_malicious THEN 'FN'
        WHEN NOT u.is_malicious AND c.is_malicious THEN 'FP'
        ELSE 'TN'
    END AS outcome
FROM units u
JOIN classifications c USING (run_id, unit_path);
"""


# Columns added after the first schema; ALTERed onto older DBs when they are opened.
_MIGRATIONS = (
    "ALTER TABLE classifications ADD COLUMN IF NOT EXISTS llm_calls_attempted INTEGER",
    "ALTER TABLE classifications ADD COLUMN IF NOT EXISTS llm_calls_succeeded INTEGER",
    "ALTER TABLE classifications ADD COLUMN IF NOT EXISTS verifier_status VARCHAR",
    "ALTER TABLE classifications ADD COLUMN IF NOT EXISTS verifier_dropped INTEGER",
    "ALTER TABLE issues ADD COLUMN IF NOT EXISTS tags VARCHAR[]",
    "ALTER TABLE runs ADD COLUMN IF NOT EXISTS config_json TEXT",
)


def column_or_null(con, table: str, column: str) -> str:
    """``column`` if ``table`` has it, else the SQL literal ``NULL``, for a SELECT list.

    Only ``open_db`` (the write path) applies ``_MIGRATIONS``. A tool that opens a DB
    read-only reads one written before a migrated column existed as it is, and gets the NULL
    that a migrated DB would hold for those rows.
    """
    (n,) = con.execute(
        "SELECT count(*) FROM duckdb_columns()"
        " WHERE database_name = current_database() AND schema_name = current_schema()"
        " AND table_name = ? AND column_name = ?",
        [table, column],
    ).fetchone()
    return column if n else "NULL"


_SECRET_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD")

# Recorded env (``config_snapshot``) that cannot change what a scan decides: it may differ
# between the sessions of one run. Everything else recorded is "verdict env": resume pins it,
# ``arms`` and ``screen`` show it. Fail closed: a new knob (fork flag, model slot, sampling
# setting) is pinned without being listed; only an exemption here needs a decision.
OPERATIONAL_ENV = frozenset(
    {
        "SKILLSPECTOR_LOG_LEVEL",
        "SKILLSPECTOR_BENCH_AUTH_WAIT",  # set by `benchmark --auth-wait-seconds`
        "SKILLSPECTOR_MAX_LLM_CONCURRENCY",  # parallelism only (llm_analyzer_base)
        "SKILLSPECTOR_SSL_VERIFY",  # TLS verification (anthropic_proxy)
        "SKILLSPECTOR_STRICT_MODEL_VALIDATION",  # raise vs warn on an unknown model
    }
)


def is_verdict_env(name: str) -> bool:
    """True for recorded env whose value can change a scan's verdict.

    That is every variable ``config_snapshot`` records (``SKILLSPECTOR_*`` and
    ``MODEL_OVERRIDE``, minus secrets) except ``OPERATIONAL_ENV``.
    """
    recorded = name.startswith("SKILLSPECTOR_") or name == "MODEL_OVERRIDE"
    secret = any(m in name for m in _SECRET_MARKERS)
    return recorded and not secret and name not in OPERATIONAL_ENV


def config_snapshot(environ: Mapping[str, str], git_sha: str) -> str:
    """JSON of the run's git sha plus its SKILLSPECTOR_* / MODEL_OVERRIDE env, minus secrets."""
    env = {
        k: v
        for k, v in sorted(environ.items())
        if (k.startswith("SKILLSPECTOR_") or k == "MODEL_OVERRIDE")
        and not any(m in k for m in _SECRET_MARKERS)
    }
    return json.dumps({"git_sha": git_sha, "env": env})


def current_git_sha() -> str:
    """Short HEAD sha of the repo holding this module, ``-dirty`` if ``src`` has changes.

    Resolved from this file's path, not the cwd. Returns "unknown" if git fails.
    """
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    try:
        sha = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout.strip()  # fmt: skip
        dirty = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain", "--", "src"],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout.strip()  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if not sha:
        return "unknown"
    return f"{sha}-dirty" if dirty else sha


# Every table keyed by run_id -- deleting a run means clearing its rows in all of
# them (there is no FK cascade in the schema).
_RUN_TABLES = ("runs", "units", "classifications", "issues", "components")


def classification_status(res: ScanResult, no_llm: bool) -> str:
    """How SkillSpector produced this verdict (the user's status enum)."""
    if res.scan_status != "ok":
        return "Error"
    if no_llm:
        return "StaticAnalysis"
    if res.llm_requested and not res.llm_available:
        return "StaticAnalysisFallback"
    return "LLM"


def known_run_ids(con) -> list[str]:
    """Every run_id in the DB, newest first -- for resolution and error messages."""
    return [
        r[0] for r in con.execute("SELECT run_id FROM runs ORDER BY started_at DESC").fetchall()
    ]


def resolve_run_id(con, ref: str) -> str:
    """Resolve a run-id reference against the runs table: exact, else unique prefix.

    Raises SystemExit (with the known ids) if the reference is unknown or matches
    more than one run.
    """
    if con.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [ref]).fetchone():
        return ref
    known = known_run_ids(con)
    matches = [r for r in known if r.startswith(ref)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise SystemExit(f"run id {ref!r} not found. known run ids: {known or '(none)'}")
    raise SystemExit(f"run id {ref!r} is ambiguous; matches: {matches}")


def open_db(path: pathlib.Path, run_id: str | None):
    """Open the DuckDB file, creating the schema on first use.

    Returns ``(con, done_unit_paths, extending)``.

    ``run_id`` is None -> a new run: the schema is created if the file is new
    (a new run is otherwise appended into an existing benchmark DB), and an
    empty done-set is returned -- the caller assigns a fresh run_id and inserts
    the ``runs`` row. ``run_id`` is set -> extend that run: it must already
    exist in the file, and the set of unit_paths already classified cleanly is
    returned so they are skipped.
    """
    import duckdb

    con = duckdb.connect(str(path))
    tables = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
    if "runs" not in tables:
        if run_id is not None:
            raise SystemExit(
                f"cannot extend run {run_id}: {path} has no benchmark results. "
                "Omit --run-id to start a new run."
            )
        con.execute(_SCHEMA)
        con.execute(_EVAL_VIEW)
        return con, set(), False
    for stmt in _MIGRATIONS:
        con.execute(stmt)
    if run_id is None:
        return con, set(), False  # append a new run into the existing DB
    if not con.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [run_id]).fetchone():
        known = known_run_ids(con)
        raise SystemExit(f"run id {run_id} not found in {path}. known run ids: {known or '(none)'}")
    done = {
        r[0]
        for r in con.execute(
            "SELECT unit_path FROM classifications WHERE run_id = ? AND status <> 'Error'",
            [run_id],
        ).fetchall()
    }
    return con, done, True


def purge_incomplete(con, run_id: str) -> None:
    """Drop rows for units that did NOT classify cleanly, so a resume re-scans
    them without leaving duplicate/partial rows behind."""
    bad = [
        r[0]
        for r in con.execute(
            "SELECT unit_path FROM classifications WHERE run_id = ? AND status = 'Error'",
            [run_id],
        ).fetchall()
    ]
    if not bad:
        return
    con.execute("CREATE TEMP TABLE _purge(unit_path VARCHAR)")
    con.executemany("INSERT INTO _purge VALUES (?)", [[p] for p in bad])
    for table in ("classifications", "units", "issues", "components"):
        con.execute(
            f"DELETE FROM {table} WHERE run_id = ? "  # noqa: S608 - fixed table names
            "AND unit_path IN (SELECT unit_path FROM _purge)",
            [run_id],
        )
    con.execute("DROP TABLE _purge")


def run_row_counts(con, run_id: str) -> dict[str, int]:
    """Rows attributable to ``run_id`` in each run-scoped table -- for the delete preview."""
    return {
        table: con.execute(
            f"SELECT count(*) FROM {table} WHERE run_id = ?",  # noqa: S608 - fixed table names
            [run_id],
        ).fetchone()[0]
        for table in _RUN_TABLES
    }


def delete_runs(con, run_ids: list[str]) -> None:
    """Delete every row for the given ``run_ids`` across all run-scoped tables.

    Runs in a single transaction so a batch delete is all-or-nothing. ``run_ids``
    must be exact ids already resolved against the ``runs`` table; duplicates are
    ignored and an empty list is a no-op.
    """
    ids = list(dict.fromkeys(run_ids))
    if not ids:
        return
    placeholders = ",".join("?" * len(ids))
    con.execute("BEGIN TRANSACTION")
    try:
        for table in _RUN_TABLES:
            con.execute(
                f"DELETE FROM {table} WHERE run_id IN ({placeholders})",  # noqa: S608 - fixed table names
                ids,
            )
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise


def _line_or_none(value: object) -> int | None:
    """Coerce a reported line number to an INT32-safe int, else None (stored as NULL)."""
    if isinstance(value, bool):
        return None
    try:
        if isinstance(value, int):
            n = value
        elif isinstance(value, float):
            if not value.is_integer():
                return None
            n = int(value)
        elif isinstance(value, str):
            n = int(value.strip())
        else:
            return None
    except (ValueError, OverflowError):
        return None
    return n if 0 <= n <= 2**31 - 1 else None


def _text(value: object, limit: int = 4000) -> str:
    """Coerce a reported free-text field to a str of at most ``limit`` chars.

    Some models return a JSON object or list where the schema says string; store it as JSON instead of crashing.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        value = json.dumps(value, default=str, ensure_ascii=False)
    return value[:limit]


def record_result(con, run_id: str, res: ScanResult, no_llm: bool) -> None:
    """Record one scan result atomically: all rows land, or none do (error re-raised)."""
    con.execute("BEGIN TRANSACTION")
    try:
        _record_result_rows(con, run_id, res, no_llm)
    except BaseException:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")


def _record_result_rows(con, run_id: str, res: ScanResult, no_llm: bool) -> None:
    u = res.unit
    con.execute(
        "INSERT INTO units VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [
            run_id,
            u.unit_path,
            u.category,
            u.source_path,
            u.display_name,
            u.is_malicious,
            u.label,
            u.best_guess_label,
            u.label_source,
            u.attack_vector,
            u.behavior,
            u.insertion_strategy,
            u.corpus,
            u.sample_type,
        ],
    )
    ok = res.scan_status == "ok"
    predicted = (res.risk_recommendation == MALICIOUS_RECOMMENDATION) if ok else None
    con.execute(
        "INSERT INTO classifications (run_id, unit_path, classification, is_malicious, "
        "risk_score, risk_severity, run_time, status, error, num_issues, "
        "llm_calls_attempted, llm_calls_succeeded, verifier_status, verifier_dropped) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [
            run_id,
            u.unit_path,
            res.risk_recommendation if ok else None,
            predicted,
            res.risk_score,
            res.risk_severity,
            res.scan_seconds,
            classification_status(res, no_llm),
            res.error_message,
            res.num_issues,
            res.llm_calls_attempted,
            res.llm_calls_succeeded,
            res.verifier_status,
            res.verifier_dropped,
        ],
    )
    for idx, issue in enumerate(res.issues):
        loc = issue.get("location", {}) or {}
        con.execute(
            "INSERT INTO issues (run_id, unit_path, issue_index, rule_id, category, pattern, "
            "severity, confidence, file, start_line, end_line, intent, explanation, tags) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                run_id,
                u.unit_path,
                idx,
                issue.get("id"),
                issue.get("category"),
                issue.get("pattern"),
                issue.get("severity"),
                issue.get("confidence"),
                loc.get("file"),
                _line_or_none(loc.get("start_line")),
                _line_or_none(loc.get("end_line")),
                issue.get("intent"),
                _text(issue.get("explanation")),
                list(issue.get("tags") or []),
            ],
        )
    for comp in res.components:
        con.execute(
            "INSERT INTO components VALUES (?,?,?,?,?,?,?)",
            [
                run_id,
                u.unit_path,
                comp.get("path"),
                comp.get("type"),
                comp.get("lines"),
                bool(comp.get("executable")),
                comp.get("size_bytes"),
            ],
        )


def print_summary(con, run_id: str) -> None:
    rows = con.execute(
        "SELECT outcome, count(*) FROM evaluation WHERE run_id = ? GROUP BY outcome",
        [run_id],
    ).fetchall()
    counts = dict(rows)
    tp, fp, tn, fn = (counts.get(k, 0) for k in ("TP", "FP", "TN", "FN"))
    err = counts.get("ERROR", 0)
    print("\n=== classification summary (verdict = DO_NOT_INSTALL) ===")
    print(f"  TP={tp}  FP={fp}  TN={tn}  FN={fn}  errors={err}")
    if tp + fp:
        print(f"  precision = {tp / (tp + fp):.3f}")
    if tp + fn:
        print(f"  recall    = {tp / (tp + fn):.3f}")
    total = tp + fp + tn + fn
    if total:
        print(f"  accuracy  = {(tp + tn) / total:.3f}  (over {total} scored units)")
    # Errored/timed-out scans carry no call counts (NULL), so they're reported
    # separately: under heavy throttling that's where the lost calls go.
    partial, counted, calls, lost, errored = con.execute(
        "SELECT count(*) FILTER (WHERE llm_calls_succeeded < llm_calls_attempted), "
        "count(llm_calls_attempted), "
        "coalesce(sum(llm_calls_attempted), 0), "
        "coalesce(sum(llm_calls_attempted - llm_calls_succeeded), 0), "
        "count(*) FILTER (WHERE status = 'Error') "
        "FROM classifications WHERE run_id = ?",
        [run_id],
    ).fetchone()
    if partial:
        uncounted = f"; {errored} errored/timed-out scans not counted" if errored else ""
        print(
            f"  lost LLM calls: {lost}/{calls} calls ({lost / calls:.1%}) in "
            f"{partial}/{counted} scans ({partial / counted:.1%}){uncounted}\n"
            "    ~1-2% of calls is normal at 96 workers; well above that (or many "
            "timeouts) suggests throttling -- lower --workers"
        )
