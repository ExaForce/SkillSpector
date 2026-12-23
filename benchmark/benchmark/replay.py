"""Offline policy replay: re-decide a run's verdicts under a different scoring policy.

Reads a run's stored ``issues`` and ``components``, rescores every unit under a
:class:`Policy` (threshold, rule gates, a cap on documentation MEDIUM findings),
and writes the result as a **synthetic run** in the same DB so ``report``,
``health`` and ``arms`` work on it unchanged. No scans, no LLM calls.

The source must store raw scores, i.e. have been decided at upstream's cut of 51: a run whose
scores were clamped at another cut or by a gate is refused (:func:`clamped_scores_reason`).

Usage:
    replay DB RUN --policy '{"gate_rules": ["SSD-", "P2"]}' --description "SSD/P2 gate"
"""

from __future__ import annotations

import json
import logging
import pathlib
import subprocess
import uuid
from collections import defaultdict
from collections.abc import Collection
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime
from typing import Literal

import click

from .config import MALICIOUS_RECOMMENDATION
from .db import column_or_null, open_db, resolve_run_id

logger = logging.getLogger(__name__)

# Mirrors src/skillspector/nodes/report.py `_SEVERITY_POINTS`, `_DIMINISHING_WEIGHTS`,
# `_MAX_OCCURRENCES_PER_RULE`, `_RISK_SEVERITY_BANDS`, `_RISK_RECOMMENDATION` and the
# severity rank inside `_compute_risk_score`. Reimplemented, not imported: the benchmark
# must replay old runs even if the scanner's scorer changes.
_SEVERITY_POINTS = {"CRITICAL": 50, "HIGH": 25, "MEDIUM": 10, "LOW": 5}
_UNKNOWN_SEVERITY_POINTS = 5
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_UNKNOWN_SEVERITY_RANK = 4
_DIMINISHING_WEIGHTS = (1.0, 0.5, 0.25)  # at most len() occurrences per rule_id score
_EXECUTABLE_MULTIPLIER = 1.3
_RISK_SEVERITY_BANDS = ((81, "CRITICAL"), (51, "HIGH"), (21, "MEDIUM"), (0, "LOW"))
_RISK_RECOMMENDATION = {
    "LOW": "SAFE",
    "MEDIUM": "CAUTION",
    "HIGH": MALICIOUS_RECOMMENDATION,
    "CRITICAL": MALICIOUS_RECOMMENDATION,
}
# upstream Finding.confidence default (src/skillspector/models.py); never NULL in practice.
_DEFAULT_CONFIDENCE = 0.5
UNCONFIRMED_TAG = "llm-unconfirmed"
# classifications columns -> duckdb types, for the bulk JSON insert in replay_run.
_CLASSIFICATION_COLUMNS = {
    "run_id": "VARCHAR",
    "unit_path": "VARCHAR",
    "classification": "VARCHAR",
    "is_malicious": "BOOLEAN",
    "risk_score": "INTEGER",
    "risk_severity": "VARCHAR",
    "run_time": "DOUBLE",
    "status": "VARCHAR",
    "error": "VARCHAR",
    "num_issues": "INTEGER",
    "llm_calls_attempted": "INTEGER",
    "llm_calls_succeeded": "INTEGER",
    "verifier_status": "VARCHAR",
    "verifier_dropped": "INTEGER",
}
REPLAY_STATUS = "Replay"
# verifier_status of a unit a replay blocks that the source run never showed to Terra
UNREVIEWED_STATUS = "unreviewed"
GATE_MIN_SCORE = 51  # P1: a gate hit scores max(score, 51), the HIGH band floor


@dataclass(frozen=True)
class Policy:
    """A scoring policy. ``Policy()`` is the upstream scorer and the 51 (HIGH band) cut.

    ``gate_rules``: a finding whose rule_id equals an entry, or starts with an entry that
    ends in ``-`` (``"SSD-"``), blocks the unit outright when its severity is at least
    ``gate_min_severity``. In ``confirmed`` mode, findings tagged ``llm-unconfirmed`` do not
    gate; a gate hit raises the score to ``max(score, 51)``. ``doc_medium_cap``: keep only
    the first N MEDIUM findings from non-executable files, by ``(rule_id, file, start_line)``,
    and drop the rest before scoring (P1's cap semantics; see :func:`cap_doc_mediums`).
    """

    threshold: int = 51
    gate_rules: tuple[str, ...] = ()
    gate_min_severity: str = "HIGH"
    gate_mode: Literal["any", "confirmed"] = "any"
    doc_medium_cap: int | None = None

    def __post_init__(self):
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, int):
            raise ValueError(f"threshold must be an int, got {self.threshold!r}")
        if not isinstance(self.gate_rules, tuple) or not all(
            isinstance(r, str) and r for r in self.gate_rules
        ):
            raise ValueError(f"gate_rules must be a tuple of rule ids, got {self.gate_rules!r}")
        if self.gate_min_severity not in _SEVERITY_RANK:
            raise ValueError(
                f"gate_min_severity must be one of {list(_SEVERITY_RANK)}, "
                f"got {self.gate_min_severity!r}"
            )
        if self.gate_mode not in ("any", "confirmed"):
            raise ValueError(f"gate_mode must be 'any' or 'confirmed', got {self.gate_mode!r}")
        if self.doc_medium_cap is not None and (
            isinstance(self.doc_medium_cap, bool)
            or not isinstance(self.doc_medium_cap, int)
            or self.doc_medium_cap < 0
        ):
            raise ValueError(
                f"doc_medium_cap must be null or an int >= 0, got {self.doc_medium_cap!r}"
            )


def _severity(f: dict) -> str:
    return (f.get("severity") or "LOW").upper()


def cap_doc_mediums(
    findings: list[dict], non_executable_files: Collection[str], cap: int
) -> list[dict]:
    """``findings`` minus the doc MEDIUMs past the first ``cap`` (P1's cap semantics).

    Doc MEDIUMs are MEDIUM findings (any case, any confidence) whose file is in
    ``non_executable_files`` -- component metadata says ``executable: False``. A file with
    no components row, or a finding with no file, counts as executable and is never capped.
    They are sorted by ``(rule_id, file, start_line)`` (None -> "" for the strings; a NULL
    start_line sorts before any line; ties keep input order) and all but the first ``cap``
    are dropped. The kept findings stay in input order.
    """
    doc = [
        i
        for i, f in enumerate(findings)
        if _severity(f) == "MEDIUM" and f.get("file") in non_executable_files
    ]
    doc.sort(
        key=lambda i: (
            findings[i].get("rule_id") or "",
            findings[i].get("file") or "",
            findings[i].get("start_line") is not None,
            findings[i].get("start_line") or 0,
        )
    )
    dropped = set(doc[cap:])
    return [f for i, f in enumerate(findings) if i not in dropped]


def rescore(
    findings: list[dict],
    executable_files: Collection[str],
    policy: Policy,
    non_executable_files: Collection[str] = frozenset(),
) -> float:
    """Upstream additive risk score of ``findings`` (unclamped, untruncated) under ``policy``.

    With ``policy.doc_medium_cap`` set, :func:`cap_doc_mediums` first drops doc MEDIUMs
    (files in ``non_executable_files``) past the first N; the rest is scored unchanged, so a
    dropped finding also frees its rule's diminishing-weight slot.

    Then mirrors ``_compute_risk_score`` in src/skillspector/nodes/report.py: findings sorted
    (stably) by ``(rule_id or "UNKNOWN", severity rank)``; per rule_id the 1st/2nd/3rd
    occurrence scores x1/x0.5/x0.25 and later ones 0; points scaled by confidence clamped
    to [0, 1], and confidence <= 0 is skipped before it counts as an occurrence; x1.3 when
    the finding's file is in ``executable_files``.

    Each finding is a dict with ``rule_id``, ``severity``, ``confidence``, ``file`` and
    (for the cap) ``start_line``. Pass them in stored ``issue_index`` order: ties in the
    sort keep that order, as upstream.
    """
    if policy.doc_medium_cap is not None:
        findings = cap_doc_mediums(findings, non_executable_files, policy.doc_medium_cap)
    ordered = sorted(
        findings,
        key=lambda f: (
            f.get("rule_id") or "UNKNOWN",
            _SEVERITY_RANK.get(_severity(f), _UNKNOWN_SEVERITY_RANK),
        ),
    )
    occurrences: dict[str, int] = defaultdict(int)
    score = 0.0
    for f in ordered:
        conf = f.get("confidence")
        confidence = max(0.0, min(1.0, _DEFAULT_CONFIDENCE if conf is None else conf))
        if confidence <= 0.0:
            continue
        rule_id = f.get("rule_id") or "UNKNOWN"
        count = occurrences[rule_id]
        occurrences[rule_id] = count + 1
        if count >= len(_DIMINISHING_WEIGHTS):
            continue
        contribution = _SEVERITY_POINTS.get(_severity(f), _UNKNOWN_SEVERITY_POINTS)
        contribution *= _DIMINISHING_WEIGHTS[count] * confidence
        if f.get("file") in executable_files:
            contribution *= _EXECUTABLE_MULTIPLIER
        score += contribution
    return score


def _gate_hit(findings: list[dict], policy: Policy) -> bool:
    if not policy.gate_rules:
        return False
    min_rank = _SEVERITY_RANK[policy.gate_min_severity]
    for f in findings:
        rule_id = f.get("rule_id") or ""
        if not any(
            rule_id.startswith(g) if g.endswith("-") else rule_id == g for g in policy.gate_rules
        ):
            continue
        if _SEVERITY_RANK.get(_severity(f), _UNKNOWN_SEVERITY_RANK) > min_rank:
            continue
        if policy.gate_mode == "confirmed" and UNCONFIRMED_TAG in (f.get("tags") or []):
            continue
        return True
    return False


def _band(score: int) -> str:
    return next(band for floor, band in _RISK_SEVERITY_BANDS if score >= floor)


def decide(score: int, gated: bool, threshold: int) -> tuple[bool, int, str, str]:
    """``(predicted malicious, score, band, recommendation)`` for a replayed score.

    Blocks when ``gated`` or ``score >= threshold``. The score is clamped so score-keyed
    consumers (cut at 50) agree: a block returns ``max(score, 51)``, a non-block
    ``min(score, 50)``; band and recommendation follow the upstream tables. Mirrors
    ``skillspector.exaforce._score_patches._apply_threshold``.
    """
    predicted = gated or score >= threshold
    score = max(score, GATE_MIN_SCORE) if predicted else min(score, GATE_MIN_SCORE - 1)
    band = _band(score)
    return predicted, score, band, _RISK_RECOMMENDATION[band]


def _replayed_score(
    stored: int | None, findings, executable, non_executable, policy: Policy
) -> int:
    """New 0-100 score: the stored score moved by the policy's change to the recomputation.

    The stored score is what the scanner decided; a plain recomputation from stored issues
    differs from it for a few percent of units (upstream dedupe etc.), so the policy's
    *delta* is applied to the stored score and units the policy does not touch keep their
    score exactly. When the recomputation agrees with the stored score, the new score is
    the recomputation itself, which also keeps the fraction the stored int truncated.
    """
    new = rescore(findings, executable, policy, non_executable)
    if stored is None:
        raw = new
    else:
        base = rescore(findings, executable, Policy())
        if new == base:
            return stored
        raw = new if min(100, int(base)) == stored else stored + (new - base)
    return min(100, max(0, int(raw)))


def _require_tags(con, src_run: str) -> None:
    n_issues, n_tagged = con.execute(
        "SELECT count(*), count(tags) FROM issues WHERE run_id = ?", [src_run]
    ).fetchone()
    if n_issues and not n_tagged:
        raise SystemExit(
            f"run {src_run} has no issues.tags (all {n_issues} are NULL); "
            "gate_mode='confirmed' needs a run recorded after tags were added"
        )


# Scanner shas whose default block threshold was 49, not 51: 4e6863d1 made 49 the default and
# 525a426f restored 51. A run on a sha that has the first but not the second stored scores
# clamped at 49 with no SKILLSPECTOR_EXA_BLOCK_THRESHOLD set.
_DEFAULT_49_FROM, _DEFAULT_49_UNTIL = "4e6863d1", "525a426f"


def _git_is_ancestor(commit: str, sha: str) -> bool | None:
    """Whether ``commit`` is an ancestor of ``sha`` in this repo; None if git cannot tell."""
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    try:
        rc = subprocess.run(
            ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", commit, sha],
            capture_output=True, timeout=30,
        ).returncode  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    return {0: True, 1: False}.get(rc)  # other codes: unknown commit, not a repo


def _explicit_cut(raw: str | None) -> int | None:
    """The cut a ``SKILLSPECTOR_EXA_BLOCK_THRESHOLD`` value sets; None: the scanner's default.

    Mirrors ``_score_patches.block_threshold``: unset, blank or a non-integer (ignored with
    a warning) leave the default in force.
    """
    try:
        return int((raw or "").strip())
    except ValueError:
        return None


def clamped_scores_reason(con, run_id: str) -> str | None:
    """Why ``run_id``'s stored ``risk_score`` is clamped rather than raw, or None.

    Away from upstream's cut of 51, the scanner (``_score_patches._apply_threshold``) and
    :func:`decide` store ``max(score, 51)`` on a block and ``min(score, 50)`` otherwise, and
    a gate hit stores ``max(score, 51)``. Read back as a raw score, a unit in the clamped
    band gets the wrong verdict. Known from ``runs.config_json``: a replay under a non-51
    threshold or gate rules; a scan with ``SKILLSPECTOR_EXA_BLOCK_THRESHOLD`` other than 51,
    with ``SKILLSPECTOR_EXA_SEMANTIC_GATE`` on, or on a sha whose default threshold was 49.
    A run without ``config_json`` predates every clamping knob.
    """
    row = con.execute(
        f"SELECT {column_or_null(con, 'runs', 'config_json')} FROM runs WHERE run_id = ?",
        [run_id],
    ).fetchone()
    cfg = json.loads(row[0]) if row and row[0] else {}
    if "replay_of" in cfg:
        pol = cfg.get("policy") or {}
        if pol.get("threshold", GATE_MIN_SCORE) != GATE_MIN_SCORE or pol.get("gate_rules"):
            return (
                f"run {run_id} is a replay of {cfg['replay_of']} under threshold "
                f"{pol.get('threshold')} and gate rules {pol.get('gate_rules') or []}, so its "
                f"stored scores may be clamped; replay {cfg['replay_of']} instead"
            )
        return None
    env = cfg.get("env") or {}
    cut = _explicit_cut(env.get("SKILLSPECTOR_EXA_BLOCK_THRESHOLD"))
    if cut is not None and cut != GATE_MIN_SCORE:
        return (
            f"run {run_id} was scanned with SKILLSPECTOR_EXA_BLOCK_THRESHOLD={cut}, "
            "so its stored scores are clamped at that cut"
        )
    gate = (env.get("SKILLSPECTOR_EXA_SEMANTIC_GATE") or "").strip().lower()
    if gate not in ("", "off"):
        return (
            f"run {run_id} was scanned with SKILLSPECTOR_EXA_SEMANTIC_GATE={gate}, so a gate "
            "hit's stored score is clamped to at least 51"
        )
    sha = (cfg.get("git_sha") or "").removesuffix("-dirty")
    if (
        sha
        and cut is None
        and _git_is_ancestor(_DEFAULT_49_FROM, sha)
        and _git_is_ancestor(_DEFAULT_49_UNTIL, sha) is False
    ):
        return (
            f"run {run_id} was scanned at {sha}, when the block threshold defaulted to 49 "
            f"({_DEFAULT_49_FROM}..{_DEFAULT_49_UNTIL}), so its stored scores are clamped"
        )
    return None


# First scanner sha with the scanner-side gate-rule registry (``_score_patches.register_gate_rule``).
# A run on it or later stores ``max(score, 51)`` for a gate hit; runs record their gates since
# ``scanner_gate_rules`` was added to ``config_json``.
_GATE_REGISTRY_FROM = "caa8f9e0"

# verifier_status values of a scan where the Terra cascade was off.
_VERIFIER_OFF = ("disabled", "no_llm")


def source_gate_rules(con, run_id: str) -> tuple[str, ...]:
    """The scanner-side gate rules that clamped ``run_id``'s stored scores (``max(score, 51)`` on a hit).

    From ``config_json['scanner_gate_rules']`` when recorded. A replay run carries none (one under
    gate rules is refused by :func:`clamped_scores_reason`). An unrecorded scan from before
    ``_GATE_REGISTRY_FROM`` (or one git cannot place) had none; an unrecorded scan from after it
    raises ``SystemExit``, because which units the scanner clamped cannot be known.
    """
    row = con.execute(
        f"SELECT {column_or_null(con, 'runs', 'config_json')} FROM runs WHERE run_id = ?",
        [run_id],
    ).fetchone()
    cfg = json.loads(row[0]) if row and row[0] else {}
    if "replay_of" in cfg:
        return ()
    if "scanner_gate_rules" in cfg:
        return tuple(cfg["scanner_gate_rules"] or ())
    sha = (cfg.get("git_sha") or "").removesuffix("-dirty")
    if sha and _git_is_ancestor(_GATE_REGISTRY_FROM, sha):
        raise SystemExit(
            f"refusing to replay: run {run_id} was scanned at {sha}, which has scanner-side gate "
            "rules, but its config_json does not record which gate rules were on, so the units "
            "whose stored score a gate clamped to 51 cannot be told apart; re-run it"
        )
    return ()


def verifier_aware_reason(con, run_id: str) -> str | None:
    """Why ``run_id``'s stored scores are post-Terra (the cascade ran), or None.

    The stored issues and scores are what was left after Terra reviewed the units the first pass
    blocked, and only those. A policy that blocks another unit has no Terra verdict for it, and one
    that unblocks a unit cannot restore the findings Terra dropped, so neither can be replayed.
    """
    (n,) = con.execute(
        f"SELECT count(*) FROM classifications WHERE run_id = ? AND "  # noqa: S608
        f"{column_or_null(con, 'classifications', 'verifier_status')} IS NOT NULL AND "
        f"{column_or_null(con, 'classifications', 'verifier_status')} NOT IN "
        f"({', '.join('?' for _ in _VERIFIER_OFF)})",
        [run_id, *_VERIFIER_OFF],
    ).fetchone()
    if not n:
        return None
    return (
        f"run {run_id} ran the Terra verifier cascade on {n} units: its stored scores and issues "
        "are post-Terra, and Terra only reviewed units its first pass blocked, so a policy that "
        "changes which units block has no Terra verdict for the units it newly blocks"
    )


def _unclamped(stored: int | None, findings, executable, non_executable, gates) -> int | None:
    """``stored`` with the scanner gate's clamp undone: a gate hit stored at 51 gets its recomputed raw score.

    The raw score is upstream's formula on the stored issues (:func:`rescore` under ``Policy()``),
    which matches the scanner's own for all but a few percent of units (upstream dedupe).
    """
    if not gates or stored != GATE_MIN_SCORE or not _gate_hit(findings, Policy(gate_rules=gates)):
        return stored
    raw = min(100, max(0, int(rescore(findings, executable, Policy(), non_executable))))
    return min(raw, stored)


def replay_run(
    con, src_run: str, policy: Policy, description: str, *, allow_unverified: bool = False
) -> str:
    """Write ``src_run`` re-decided under ``policy`` as a new run; return its run id.

    Copies the run's ``units``, ``issues`` and ``components``. Each scanned unit's
    classification gets the replayed score and verdict (status ``Replay``); units the
    source run recorded as errors stay errors with no verdict.

    A unit the scanner's own gate (:func:`source_gate_rules`) clamped to 51 is replayed from its
    recomputed raw score, so a policy without that gate sees the gate-off verdict. A run that ran
    the Terra cascade (:func:`verifier_aware_reason`) is replayed only under the scanner's own
    policy (cut 51, its gate rules), unless ``allow_unverified``: then units newly blocked get
    ``verifier_status`` ``unreviewed`` and the run's ``config_json`` has ``unverified_blocks``.
    """
    src = con.execute(
        "SELECT dataset_path, provider, model, region, use_llm, workers, sample_limit "
        "FROM runs WHERE run_id = ?",
        [src_run],
    ).fetchone()
    if src is None:
        raise SystemExit(f"run id {src_run!r} not found")
    if reason := clamped_scores_reason(con, src_run):
        raise SystemExit(f"refusing to replay: {reason}; replay needs raw scores (cut 51)")
    gates = source_gate_rules(con, src_run)
    scanner_policy = Policy(gate_rules=gates)
    unverified = False
    if policy != scanner_policy and (reason := verifier_aware_reason(con, src_run)):
        if not allow_unverified:
            raise SystemExit(
                f"refusing to replay: {reason}; only the scanner's own policy "
                f"({asdict(scanner_policy)}) replays it faithfully (allow_unverified overrides)"
            )
        logger.warning("replaying without Terra review: %s", reason)
        unverified = True
    if policy.gate_mode == "confirmed" and policy.gate_rules:
        _require_tags(con, src_run)

    findings: dict[str, list[dict]] = defaultdict(list)
    for unit, rule_id, severity, confidence, file, start_line, tags in con.execute(
        "SELECT unit_path, rule_id, severity, confidence, file, start_line, tags FROM issues "
        "WHERE run_id = ? ORDER BY unit_path, issue_index",
        [src_run],
    ).fetchall():
        findings[unit].append(
            {
                "rule_id": rule_id,
                "severity": severity,
                "confidence": confidence,
                "file": file,
                "start_line": start_line,
                "tags": tags or [],
            }
        )
    # Executable for the x1.3 multiplier: executable = TRUE. Non-executable for the cap:
    # executable = FALSE (a NULL flag or a missing row is neither, so never capped).
    executable: dict[str, set[str]] = defaultdict(set)
    non_executable: dict[str, set[str]] = defaultdict(set)
    for unit, path, is_exec in con.execute(
        "SELECT unit_path, path, executable FROM components "
        "WHERE run_id = ? AND executable IS NOT NULL",
        [src_run],
    ).fetchall():
        (executable if is_exec else non_executable)[unit].add(path)

    new_run = uuid.uuid4().hex[:12]
    rows = []
    for (
        unit, classification, is_malicious, risk_score, risk_severity,
        run_time, status, error, num_issues, attempted, succeeded, v_status, v_dropped,
    ) in con.execute(
        "SELECT unit_path, classification, is_malicious, risk_score, risk_severity, run_time, "
        "status, error, num_issues, llm_calls_attempted, llm_calls_succeeded, "
        "verifier_status, verifier_dropped "
        "FROM classifications WHERE run_id = ?",
        [src_run],
    ).fetchall():  # fmt: skip
        if status != "Error" and is_malicious is not None:
            unit_findings = findings.get(unit, [])
            stored = _unclamped(
                risk_score, unit_findings, executable[unit], non_executable[unit], gates
            )
            score = _replayed_score(
                stored, unit_findings, executable[unit], non_executable[unit], policy
            )
            gated = _gate_hit(unit_findings, policy)
            if gated:
                score = max(score, GATE_MIN_SCORE)
            predicted, score, band, rec = decide(score, gated, policy.threshold)
            # Upstream raises SAFE to CAUTION on a degraded/incomplete scan; visible
            # here only when the source score was in the LOW band.
            if rec == "SAFE" and classification == "CAUTION" and risk_severity == "LOW":
                rec = "CAUTION"
            if unverified and predicted and not is_malicious:
                v_status = UNREVIEWED_STATUS  # blocked now, never shown to Terra
            classification, is_malicious, risk_score, risk_severity, status = (
                rec, predicted, score, band, REPLAY_STATUS,
            )  # fmt: skip
        rows.append(dict(zip(_CLASSIFICATION_COLUMNS, (
            new_run, unit, classification, is_malicious, risk_score, risk_severity,
            run_time, status, error, num_issues, attempted, succeeded, v_status, v_dropped,
        ), strict=True)))  # fmt: skip

    now = datetime.now(UTC)
    cfg: dict = {"replay_of": src_run, "policy": asdict(policy)}
    if unverified:
        cfg["unverified_blocks"] = True
    config = json.dumps(cfg)
    con.execute("BEGIN TRANSACTION")
    try:
        con.execute(
            "INSERT INTO runs (run_id, started_at, finished_at, dataset_path, provider, model, "
            "region, use_llm, workers, sample_limit, description, config_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            [new_run, now, now, *src, description, config],
        )
        for table in ("units", "issues", "components"):
            con.execute(
                f"INSERT INTO {table} BY NAME "  # noqa: S608 - fixed table names
                f"SELECT * REPLACE (CAST(? AS TEXT) AS run_id) FROM {table} WHERE run_id = ?",
                [new_run, src_run],
            )
        if rows:
            # One JSON parameter, not executemany: duckdb's per-value parameter binding
            # retries a failed import for every value (~15 s for a 12.7k-unit run).
            con.execute(
                "INSERT INTO classifications BY NAME "
                "SELECT unnest(from_json(?::JSON, ?), recursive := true)",
                [json.dumps(rows), json.dumps([_CLASSIFICATION_COLUMNS])],
            )
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    return new_run


def parse_policy(text: str) -> Policy:
    """Policy from a JSON object; unknown keys and bad values raise ``click.BadParameter``."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise click.BadParameter(f"not valid JSON: {e}", param_hint="--policy") from None
    if not isinstance(data, dict):
        raise click.BadParameter("must be a JSON object", param_hint="--policy")
    known = [f.name for f in fields(Policy)]
    unknown = sorted(set(data) - set(known))
    if unknown:
        raise click.BadParameter(
            f"unknown key(s) {unknown}; allowed: {known}", param_hint="--policy"
        )
    if isinstance(data.get("gate_rules"), list):
        data["gate_rules"] = tuple(data["gate_rules"])
    try:
        return Policy(**data)
    except ValueError as e:
        raise click.BadParameter(str(e), param_hint="--policy") from None


def _confusion(con, run_id: str) -> dict[str, int]:
    counts = dict(
        con.execute(
            "SELECT outcome, count(*) FROM evaluation WHERE run_id = ? GROUP BY outcome", [run_id]
        ).fetchall()
    )
    return {k: counts.get(k, 0) for k in ("TP", "FP", "TN", "FN", "ERROR")}


@click.command()
@click.argument(
    "db_path", metavar="DB", type=click.Path(exists=True, dir_okay=False, path_type=pathlib.Path)
)
@click.argument("run", metavar="RUN")
@click.option(
    "--policy",
    "policy_json",
    default="{}",
    show_default=True,
    help="JSON object of Policy fields: threshold, gate_rules, gate_min_severity, "
    "gate_mode ('any' | 'confirmed'), doc_medium_cap.",
)
@click.option("--description", default=None, help="runs.description of the synthetic run.")
@click.option(
    "--allow-unverified",
    is_flag=True,
    help="Replay a Terra-verified run under a policy other than the scanner's own anyway; units "
    "newly blocked get verifier_status 'unreviewed' (their Terra verdict is unknown).",
)
def main(db_path, run, policy_json, description, allow_unverified):
    """Replay RUN in DB under --policy and record the result as a new synthetic run."""
    policy = parse_policy(policy_json)
    con, _, _ = open_db(db_path, None)
    try:
        src = resolve_run_id(con, run)
        if description is None:
            description = f"replay of {src}: {policy_json}"
        new_run = replay_run(con, src, policy, description, allow_unverified=allow_unverified)
        old, new = _confusion(con, src), _confusion(con, new_run)
    finally:
        con.close()
    click.echo(new_run)
    click.echo(
        "  ".join(f"{k}={new[k]}" for k in new)
        + f"  ({new['TP'] - old['TP']:+d}/{new['FP'] - old['FP']:+d}) TP/FP vs {src}"
    )
