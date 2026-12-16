# SPDX-License-Identifier: Apache-2.0
"""Tests for the sequential futility screen (``uv run screen``).

Scans never run the real ``benchmark`` command: ``screen.BENCHMARK_CMD`` is replaced by a
small fake that writes rows into the temp DuckDB and prints the lines the real one prints.
"""

from __future__ import annotations

import json
import math
import os
import signal
import sys
import textwrap
import time
from collections import Counter
from datetime import datetime

import duckdb
import pytest
from click.testing import CliRunner
from test_db import _fresh_db

from benchmark import screen
from benchmark.db import _EVAL_VIEW, _SCHEMA
from benchmark.screen import (
    build_batches,
    identical_arms,
    judge,
    main,
    render_table,
    simulate,
    strata_for,
    unit_outcomes,
)

MAL = [f"Skills/malware/m{i:02d}" for i in range(15)]
BEN = [f"Skills/benign/b{i:02d}" for i in range(15)]
UNITS = MAL + BEN

# control: detects m00-m09, misses m10-m14, flags b00
CONTROL = {u: (True, i < 10) for i, u in enumerate(MAL)} | {
    u: (False, i == 0) for i, u in enumerate(BEN)
}
# positive treatment: detects every malicious unit, same single FP
POSITIVE = dict.fromkeys(MAL, (True, True)) | {u: (False, i == 0) for i, u in enumerate(BEN)}
# futile treatment: same TPs as control, flags every benign unit
FUTILE = {u: (True, i < 10) for i, u in enumerate(MAL)} | dict.fromkeys(BEN, (False, True))


def _insert_run(con, run_id, outcomes, *, started=None, sha="fake", behavior="exfil"):
    """One run; ``outcomes`` maps unit -> (truth, pred), pred None meaning an ERROR scan."""
    con.execute(
        "INSERT INTO runs (run_id, started_at, use_llm, config_json) VALUES (?, ?, TRUE, ?)",
        [run_id, started or datetime.now(), json.dumps({"git_sha": sha, "env": {}})],
    )
    for u, (truth, pred) in outcomes.items():
        con.execute(
            "INSERT INTO units (run_id, unit_path, is_malicious, behavior) VALUES (?, ?, ?, ?)",
            [run_id, u, truth, behavior if truth else None],
        )
        con.execute(
            "INSERT INTO classifications (run_id, unit_path, is_malicious, status)"
            " VALUES (?, ?, ?, ?)",
            [run_id, u, pred, "Error" if pred is None else "Completed"],
        )


# pinned output of build_batches for 10 units (u0-u5 stratum a, u6-u9 stratum b), size 3, seed 29
GOLDEN_BATCHES = [["u5", "u0", "u8"], ["u1", "u4", "u6"], ["u3", "u9"], ["u2", "u7"]]


FAKE_BENCHMARK = textwrap.dedent(
    """
    import argparse, json, os, pathlib, subprocess, sys, time
    from datetime import datetime

    p = argparse.ArgumentParser()
    p.add_argument("dataset")
    p.add_argument("-o")
    p.add_argument("--units-file")
    p.add_argument("--auth-wait-seconds")
    p.add_argument("--description")
    p.add_argument("--run-id")
    p.add_argument("--categories")
    a = p.parse_args()
    plan = json.loads(pathlib.Path(os.environ["FAKE_BENCH_PLAN"]).read_text())
    record = pathlib.Path(plan["record"])
    n_calls = len(record.read_text().splitlines()) if record.exists() else 0
    arm, bk = a.description.split()[-2:]
    rid = a.run_id or f"{arm}-{bk}"
    manifest = pathlib.Path(a.units_file).parent / "manifest.json"
    entry = {
        "argv": sys.argv[1:],
        "exa": {k: v for k, v in os.environ.items() if k.startswith("SKILLSPECTOR_EXA_")},
        "looks": len(json.loads(manifest.read_text())["looks"]) if manifest.exists() else None,
    }
    if a.run_id is None:
        print(f"starting run {rid}", flush=True)
    if plan.get("fail") == arm:
        print("boom", flush=True)
        sys.exit(3)
    if n_calls < plan.get("stall", 0):
        entry["child"] = subprocess.Popen(["sleep", "60"]).pid
        with record.open("a") as f:
            f.write(json.dumps(entry) + "\\n")
        time.sleep(60)
    with record.open("a") as f:
        f.write(json.dumps(entry) + "\\n")
    # heartbeats after the stall point keep a slow (loaded) but live fake from looking stalled
    print("heartbeat: importing", flush=True)
    import duckdb

    print("heartbeat: imported", flush=True)

    # "skip": units the real command would select out silently (--categories, not found)
    units = [x.strip() for x in open(a.units_file) if x.strip()]
    units = [u for u in units if u not in plan.get("skip", [])]
    con = duckdb.connect(a.o)
    print("heartbeat: connected", flush=True)
    if not con.execute("SELECT 1 FROM runs WHERE run_id = ?", [rid]).fetchone():
        con.execute(
            "INSERT INTO runs (run_id, started_at, config_json) VALUES (?, ?, ?)",
            [rid, datetime.now(), json.dumps({"git_sha": plan["git_sha"], "env": entry["exa"]})],
        )
    for u in units:
        truth, pred = plan["outcomes"][arm][u]
        con.execute(
            "INSERT INTO units (run_id, unit_path, is_malicious) VALUES (?, ?, ?)",
            [rid, u, truth],
        )
        con.execute(
            "INSERT INTO classifications (run_id, unit_path, is_malicious, status)"
            " VALUES (?, ?, ?, ?)",
            [rid, u, pred, "Error" if pred is None else "Completed"],
        )
        print(f"heartbeat: {u}", flush=True)
    con.close()
    print(f"wrote {a.o} (run id {rid})")
    """
)


class Bench:
    """A temp DB holding a reference run, a units file, and the fake ``benchmark`` command."""

    def __init__(self, tmp_path, monkeypatch):
        self.tmp = tmp_path
        self.dataset = tmp_path / "Dataset"
        self.dataset.mkdir()
        self.db = tmp_path / "bench.duckdb"
        con = duckdb.connect(str(self.db))
        con.execute(_SCHEMA)
        con.execute(_EVAL_VIEW)
        _insert_run(con, "ref", CONTROL)
        con.close()
        self.units_file = tmp_path / "units.txt"
        self.units_file.write_text("\n".join(UNITS) + "\n")
        self.out = tmp_path / "screens"
        self.record = tmp_path / "calls.jsonl"
        self.plan_path = tmp_path / "plan.json"
        fake = tmp_path / "fake_benchmark.py"
        fake.write_text(FAKE_BENCHMARK)
        monkeypatch.setattr(screen, "BENCHMARK_CMD", [sys.executable, str(fake)])
        monkeypatch.setenv("FAKE_BENCH_PLAN", str(self.plan_path))
        for k in [k for k in os.environ if k.startswith("SKILLSPECTOR_EXA_")]:
            monkeypatch.delenv(k)
        self.plan(CONTROL, POSITIVE)

    def plan(self, control, treatment, stall=0, fail=None, skip=(), git_sha="fake"):
        self.plan_path.write_text(
            json.dumps(
                {
                    "record": str(self.record),
                    "git_sha": git_sha,
                    "stall": stall,
                    "fail": fail,
                    "skip": list(skip),
                    "outcomes": {"control": control, "treatment": treatment},
                }
            )
        )

    def add_runs(self, *runs):
        con = duckdb.connect(str(self.db))
        for run_id, outcomes, kw in runs:
            _insert_run(con, run_id, outcomes, **kw)
        con.close()

    def invoke(self, *args, label="t", default_env=True):
        # Without a --treatment-env both arms run the same configuration, which the screen
        # stops after batch 1; tests about other behavior get a treatment flag by default.
        if default_env and "--treatment-env" not in args:
            args = (*args, "--treatment-env", "SKILLSPECTOR_EXA_BENCH=on")
        base = [str(self.dataset), "--db", str(self.db), "--units-file", str(self.units_file)]
        base += ["--ref-run", "ref", "--label", label, "--batch-size", "10"]
        base += ["--out-dir", str(self.out)]
        return CliRunner().invoke(main, [*base, *args])

    def calls(self):
        if not self.record.exists():
            return []
        return [json.loads(x) for x in self.record.read_text().splitlines()]

    def manifest(self, label="t"):
        return json.loads((self.out / label / "manifest.json").read_text())


@pytest.fixture
def bench(tmp_path, monkeypatch):
    return Bench(tmp_path, monkeypatch)


# --- pure parts -------------------------------------------------------------------------------


def test_build_batches_deterministic_and_proportional():
    sizes = {"benign": 400, "exfil": 333, "persist": 200, "unknown": 67}
    units, strata = [], {}
    for key, n in sizes.items():
        for i in range(n):
            u = f"{key}/{i:04d}"
            units.append(u)
            strata[u] = key
    batches = build_batches(units, strata)
    assert len(batches) == math.ceil(1000 / 150) == 7
    assert batches == build_batches(list(reversed(units)), strata, seed=29)
    assert batches != build_batches(units, strata, seed=30)
    flat = [u for b in batches for u in b]
    assert len(flat) == len(set(flat)) == 1000
    assert all(len(b) <= 150 for b in batches)
    for key in sizes:
        counts = [sum(strata[u] == key for u in b) for b in batches]
        assert max(counts) - min(counts) <= 1, (key, counts)
    # a unit missing from the strata map lands in 'unknown'
    assert sorted(u for b in build_batches(["x", "y"], {}) for u in b) == ["x", "y"]


def test_build_batches_golden():
    units = [f"u{i}" for i in range(10)]
    strata = {u: "a" if i < 6 else "b" for i, u in enumerate(units)}
    assert build_batches(units, strata, batch_size=3, seed=29) == GOLDEN_BATCHES


def test_strata_benign_behavior_corpus_unknown():
    con = _fresh_db()
    rows = [
        ("ref", "b", False, "exfil", "c0"),
        ("ref", "m1", True, "exfil", "c1"),
        ("ref", "m2", True, None, "c2"),
        ("ref", "m3", True, None, None),
        ("other", "zz", True, "persist", "c9"),
    ]
    for run_id, u, mal, behavior, corpus in rows:
        con.execute(
            "INSERT INTO units (run_id, unit_path, is_malicious, behavior, corpus)"
            " VALUES (?, ?, ?, ?, ?)",
            [run_id, u, mal, behavior, corpus],
        )
        con.execute(
            "INSERT INTO classifications (run_id, unit_path, is_malicious, status)"
            " VALUES (?, ?, FALSE, 'Completed')",
            [run_id, u],
        )
    got = strata_for(con, "ref", ["b", "m1", "m2", "m3", "zz"])
    assert got == {"b": "benign", "m1": "exfil", "m2": "c2", "m3": "unknown", "zz": "unknown"}


def test_unit_outcomes_means_and_errors():
    con = _fresh_db()
    _insert_run(con, "r1", {"m": (True, True), "b": (False, True), "e": (False, False)})
    _insert_run(con, "r2", {"m": (True, False), "b": (False, True), "e": (False, None)})
    got = unit_outcomes(con, ["r1", "r2"], ["m", "b", "e", "absent"])
    assert got == {"m": (0.5, 0.0, False), "b": (0.0, 1.0, False), "e": (0.0, 0.0, True)}


# Hand-computed fp-kind example (v1 fp rule). Units u1-u5 are benign and gain an FP; u6 is a
# steady TP.
#   fp:     d = 2*dTP - dFP = [-1]*5 + [0] -> D = -5, mean = -5/6,
#           sum sq dev = 5*(1/6)^2 + (5/6)^2 = 5/6, var = 1/6, SE = sqrt(1/6 * 6) = 1,
#           D + 2.8*SE = -2.2 < 0 (allowance 0) -> stop.
_C6 = {f"u{i}": (0.0, 0.0, False) for i in range(1, 6)} | {"u6": (1.0, 0.0, False)}
_T6 = {f"u{i}": (0.0, 1.0, False) for i in range(1, 6)} | {"u6": (1.0, 0.0, False)}
_U6 = [f"u{i}" for i in range(1, 7)]


def test_judge_formula_fp_kind():
    fp = judge(_C6, _T6, _U6, 6, batch=3, kind="fp")
    assert fp.D == -5
    assert fp.se == pytest.approx(1.0)
    assert fp.ucb == pytest.approx(-2.2)
    assert fp.allowance == 0
    assert fp.stop is True

    # mixed example: fp-kind d = [2, 2, 0, -1, 0, -2]
    c = {"a": (0, 0, False), "b": (0, 0, False), "c": (1, 0, False)}
    c |= {"d": (0, 0, False), "e": (0, 0, False), "f": (1, 0, False)}
    t = {"a": (1, 0, False), "b": (1, 0, False), "c": (1, 0, False)}
    t |= {"d": (0, 1, False), "e": (0, 0, False), "f": (0, 0, False)}
    mixed_fp = judge(c, t, list("abcdef"), 600, batch=5, kind="fp")
    assert mixed_fp.D == 1
    assert mixed_fp.se == pytest.approx(math.sqrt(15.4))  # var = (13 - 1/6)/5; *6
    assert mixed_fp.stop is False


# Recall kind (v2). n = 9 judged units of N = 12, so the SD factor is
#   K = 1/2 * (sqrt(N(N-n)/n) + sqrt(N(N+n)/n)) = 1/2 * (sqrt(4) + sqrt(28)) = 1 + sqrt(7).
_K = 1 + math.sqrt(7)
_U9 = [f"u{i}" for i in range(9)]
_C9 = dict.fromkeys(_U9, (0.0, 0.0, False))


def test_judge_recall_tp_clause():
    # dtp = [1, 0 x 8], dfp = 0: mean 1/9, sum sq dev = (8/9)^2 + 8*(1/9)^2 = 8/9,
    # var = (8/9)/8 = 1/9, sd = 1/3.  F_dtp = 12/9 = 4/3, SD_dtp = K/3,
    # F_dtp + 2.8*SD_dtp = 4/3 + 2.8*K/3 = 4.736 < 2*N_TP = 6 -> TP stop.
    t = dict(_C9) | {"u0": (1.0, 0.0, False)}
    look = judge(_C9, t, _U9, 12, batch=3, n_tp=3, n_fp=2)
    assert (look.n, look.n_errors, look.d_tp, look.d_fp) == (9, 0, 1, 0)
    assert (look.n_tp, look.n_fp) == (3, 2)
    assert look.f_dtp == pytest.approx(4 / 3)
    assert look.sd_dtp == pytest.approx(_K / 3)
    assert look.tp_ucb == pytest.approx(4 / 3 + 2.8 * _K / 3)
    # g = dtp here: F_g + 2.8*SD_g > 0, so the FP clause is not crossed
    assert look.f_g == pytest.approx(4 / 3) and look.sd_g == pytest.approx(_K / 3)
    assert look.g_ucb == pytest.approx(4 / 3 + 2.8 * _K / 3)
    assert look.f_dfp == 0 and look.sd_dfp == 0 and look.fp_lcb == 0
    assert look.clause == "TP" and look.stop is True
    # fewer than min_batches: crossed but no stop
    early = judge(_C9, t, _U9, 12, batch=2, n_tp=3, n_fp=2)
    assert early.clause == "TP" and early.stop is False
    # a lower N_TP clears it: 4.736 >= 2*2
    assert judge(_C9, t, _U9, 12, batch=3, n_tp=2, n_fp=2).stop is False


def test_judge_recall_fp_clause_needs_both_conditions():
    # every unit gains a TP; u0-u7 also gain an FP.
    # dtp = 1 everywhere: F_dtp = 12, SD_dtp = 0 -> TP clause not crossed (12 >= 6).
    # dfp = [1 x 8, 0]: mean 8/9, var = (8*(1/9)^2 + (8/9)^2)/8 = 1/9, sd = 1/3;
    #   F_dfp = 32/3, SD_dfp = K/3, F_dfp - 2.8*SD_dfp = 32/3 - 2.8*K/3 = 7.264.
    # g = [-7 x 8, 1]: mean -55/9, sd = 8/3; F_g = -220/3, SD_g = 8K/3,
    #   F_g + 2.8*SD_g = -220/3 + 2.8*8K/3 = -46.11 < 0.
    t = dict.fromkeys(_U9[:8], (1.0, 1.0, False)) | {"u8": (1.0, 0.0, False)}
    look = judge(_C9, t, _U9, 12, batch=3, n_tp=3, n_fp=2)
    assert (look.d_tp, look.d_fp) == (9, 8)
    assert look.f_dtp == pytest.approx(12) and look.sd_dtp == pytest.approx(0)
    assert look.tp_ucb == pytest.approx(12)
    assert look.f_dfp == pytest.approx(32 / 3) and look.sd_dfp == pytest.approx(_K / 3)
    assert look.fp_lcb == pytest.approx(32 / 3 - 2.8 * _K / 3)
    assert look.f_g == pytest.approx(-220 / 3) and look.sd_g == pytest.approx(8 * _K / 3)
    assert look.g_ucb == pytest.approx(-220 / 3 + 2.8 * 8 * _K / 3)
    assert look.clause == "FP" and look.stop is True
    # only F_g is low: the F_dFP lower bound 7.264 <= N_FP = 8, so no stop
    weak = judge(_C9, t, _U9, 12, batch=3, n_tp=3, n_fp=8)
    assert weak.g_ucb < 0 and weak.fp_lcb <= 8
    assert weak.clause is None and weak.stop is False


def test_judge_recall_floors_mode_turns_fp_clause_off():
    # the FP-clause example above, with N_FP unknown (fewer than 2 complete control replicates)
    t = dict.fromkeys(_U9[:8], (1.0, 1.0, False)) | {"u8": (1.0, 0.0, False)}
    look = judge(_C9, t, _U9, 12, batch=3, n_tp=3, n_fp=None)
    assert look.g_ucb < 0 and look.fp_lcb > 2  # would stop with the floor N_FP = 2
    assert look.n_fp is None and look.clause is None and look.stop is False
    table = render_table([look], [9])
    assert "FP clause off: N_FP unknown" in table and "FUTILE" not in table
    # the TP clause still applies
    t = dict(_C9) | {"u0": (1.0, 0.0, False)}
    assert judge(_C9, t, _U9, 12, batch=3, n_tp=3, n_fp=None).clause == "TP"


def test_judge_recall_fp_increase_paid_for_by_tps_does_not_stop():
    # N = n = 90: 80 units gain a TP, 10 gain an FP. g = [1 x 80, -8 x 10], mean 0 -> F_g = 0,
    # so F_g + z*SD_g >= 0 although F_dFP - z*SD_dFP = 10 - 2.8*60/sqrt(801) = 4.06 > N_FP = 2.
    units = [f"u{i}" for i in range(90)]
    c = dict.fromkeys(units, (0.0, 0.0, False))
    t = dict.fromkeys(units[:80], (1.0, 0.0, False)) | dict.fromkeys(units[80:], (0.0, 1.0, False))
    look = judge(c, t, units, 90, batch=3, n_tp=3, n_fp=2)
    assert look.f_g == pytest.approx(0) and look.g_ucb > 0
    assert look.f_dfp == pytest.approx(10)
    assert look.sd_dfp == pytest.approx(60 / math.sqrt(801))  # sd sqrt(80/801), K = 3*sqrt(5)
    assert look.fp_lcb == pytest.approx(10 - 2.8 * 60 / math.sqrt(801))
    assert look.fp_lcb > 2 and look.f_dtp == pytest.approx(80)
    assert look.clause is None and look.stop is False


def test_judge_recall_stops_null_and_needs_noise_floors():
    units = [f"u{i}" for i in range(50)]
    c = dict.fromkeys(units, (0.0, 0.0, False))
    look = judge(c, c, units, 50, batch=10, n_tp=3, n_fp=2)
    assert look.f_dtp == 0 and look.tp_ucb == 0 and look.clause == "TP" and look.stop is True
    with pytest.raises(ValueError, match="n_tp"):
        judge(c, c, units, 50, batch=10)


def test_judge_recall_fewer_than_two_units_never_stops():
    c, t = {"a": (0, 0, False)}, {"a": (0, 1, False)}
    for units in ([], ["a"]):
        look = judge(c, t, units, 10, batch=5, n_tp=3, n_fp=2)
        assert look.n == len(units) and look.stop is False and look.clause is None
        assert look.sd_dtp is None and look.sd_g is None and look.sd_dfp is None
        assert look.tp_ucb is None and look.g_ucb is None and look.fp_lcb is None
    assert "n/a" in render_table([look], [1])


def test_judge_fp_single_unit_has_zero_se():
    look = judge({"a": (0, 0, False)}, {"a": (0, 1, False)}, ["a"], 10, batch=3, kind="fp")
    assert (look.n, look.D, look.se) == (1, -1, 0.0)


def test_judge_excludes_errors():
    c = dict(_C9) | {"e1": (0.0, 0.0, True), "e2": (1.0, 0.0, False)}
    t = dict(_C9) | {"u0": (1.0, 0.0, False), "e1": (0.0, 1.0, False), "e2": (0.0, 0.0, True)}
    units = [*_U9, "e1", "e2"]
    look = judge(c, t, units, 12, batch=3, n_tp=3, n_fp=2)
    assert (look.n, look.n_errors) == (9, 2)
    assert look.d_tp == 1 and look.d_fp == 0
    assert look.tp_ucb == pytest.approx(4 / 3 + 2.8 * _K / 3)  # as without e1, e2
    table = render_table([look], [11])
    assert "| 3 | 11 | 9 | 2 |" in table
    assert "2·N_TP = 6" in table and "N_FP = 2" in table and "FUTILE (TP)" in table
    fp = judge(c, t, units, 12, batch=3, kind="fp")
    assert (fp.n, fp.n_errors, fp.D) == (9, 2, 2)


def test_never_stops_on_projected_gain_without_fp():
    # recall: a projected gain F_dTP >= 2*N_TP with no extra FP can cross neither clause
    for kind in ("recall", "fp"):
        for n in (1, 2, 5, 30, 300):
            units = [f"u{i}" for i in range(n)]
            c = dict.fromkeys(units, (0.0, 0.0, False))
            t = dict.fromkeys(units, (1.0, 0.0, False))
            for batch in range(1, 20):
                look = judge(
                    c, t, units, 300, z=0.0, batch=batch, min_batches=1, kind=kind, n_tp=3, n_fp=2
                )
                assert look.d_tp > 0 and look.stop is False
        # gains on a fifth of the units, zeros elsewhere: big SD, still positive
        units = [f"u{i}" for i in range(50)]
        c = dict.fromkeys(units, (0.0, 0.0, False))
        t = dict(c) | dict.fromkeys(units[:10], (1.0, 0.0, False))
        look = judge(c, t, units, 50, batch=10, min_batches=1, kind=kind, n_tp=3, n_fp=2)
        assert look.stop is False
    # fp kind: one huge gain, and no change at all, are not futile either
    t = dict(c) | {"u0": (1.0, 0.0, False)}
    assert judge(c, t, units, 50, batch=10, min_batches=1, kind="fp").stop is False
    assert judge(c, c, units, 50, batch=10, kind="fp").stop is False


def test_recall_near_threshold_promising_does_not_stop():
    # 150 of N = 300 judged, noisy control (means of 2 runs): 5 units gain a TP, 20 gain half
    # a TP, 20 lose half a TP, 1 gains an FP. F_dTP = 300*5/150 = 10 against 2*N_TP = 6, and
    # F_dFP = 2 <= N_FP = 2: PROMISING by arms logic, close to both thresholds.
    units = [f"u{i}" for i in range(150)]
    c = dict.fromkeys(units, (0.0, 0.0, False)) | dict.fromkeys(units[25:45], (0.5, 0.0, False))
    t = dict(c) | dict.fromkeys(units[:5], (1.0, 0.0, False))
    t |= dict.fromkeys(units[5:25], (0.5, 0.0, False)) | dict.fromkeys(
        units[25:45], (0.0, 0.0, False)
    )
    t |= {units[149]: (0.0, 1.0, False)}
    for batch in (3, 10, 16):
        look = judge(c, t, units, 300, batch=batch, n_tp=3, n_fp=2)
        assert look.f_dtp == pytest.approx(10) and look.f_dfp == pytest.approx(2)
        assert look.sd_dtp > 0 and look.sd_dfp > 0
        assert look.clause is None and look.stop is False


def test_stops_on_clear_futility_after_min_batches(bench):
    bench.add_runs(("C", CONTROL, {}), ("T", FUTILE, {}))
    con = duckdb.connect(str(bench.db), read_only=True)
    batches = build_batches(UNITS, strata_for(con, "ref", UNITS), batch_size=10)
    looks = simulate(con, batches, ["C"], ["T"], len(UNITS), n_tp=3, n_fp=2)
    con.close()
    assert [x.batch for x in looks] == [1, 2, 3]
    assert [x.stop for x in looks] == [False, False, True]
    # batch 2 is already past the boundary; only the minimum-batch rule holds it
    assert looks[1].clause is not None

    r = bench.invoke("--simulate", "--control-runs", "C", "--treatment-runs", "T")
    assert r.exit_code == 0, r.output
    assert "SCREEN: FUTILE at batch 3 (30 units)" in r.output
    assert not bench.calls()


# --- orchestration ----------------------------------------------------------------------------


def test_control_runs_must_cover_batch(bench):
    partial = {u: o for u, o in CONTROL.items() if u not in MAL[:5]}
    bench.add_runs(("C", partial, {}), ("T", POSITIVE, {}))
    r = bench.invoke("--control-runs", "C")
    assert r.exit_code != 0
    assert "5 of 30" in r.output and "C" in r.output
    assert not bench.calls()  # refused before any scan

    r = bench.invoke("--simulate", "--control-runs", "C", "--treatment-runs", "T")
    assert r.exit_code != 0 and "5 of 30" in r.output

    r = bench.invoke("--simulate", "--control-runs", "T", "--treatment-runs", "C")
    assert r.exit_code != 0 and "5 of 30" in r.output

    # full coverage from another day and sha: warned, not refused
    bench.add_runs(("OLD", CONTROL, {"started": datetime(2026, 1, 1), "sha": "old"}))
    r = bench.invoke("--control-runs", "OLD", label="old")
    assert r.exit_code == 0, r.output
    warnings = [x for x in r.output.splitlines() if x.startswith("WARNING")]
    assert any("2026-01-01" in w for w in warnings), r.output
    assert any("old" in w and "fake" in w for w in warnings), r.output
    arms = [c for c in bench.calls() if "--description" in c["argv"]]
    descs = [c["argv"][c["argv"].index("--description") + 1] for c in arms]
    assert descs == ["old treatment b1", "old treatment b2", "old treatment b3"]
    assert r.output.rstrip().splitlines()[-1] == (
        "arms: --control OLD --treatment treatment-b1+treatment-b2+treatment-b3"
    )


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_stall_kills_and_resumes(bench):
    bench.units_file.write_text("\n".join(UNITS[:5]) + "\n")
    bench.plan(CONTROL, POSITIVE, stall=1)
    r = bench.invoke("--stall-seconds", "1")
    assert r.exit_code == 0, r.output
    calls = bench.calls()
    assert len(calls) == 3  # control (stalled), control (resumed), treatment
    assert "--run-id" not in calls[0]["argv"]
    argv = calls[1]["argv"]
    assert argv[argv.index("--run-id") + 1] == "control-b1"
    assert (
        argv[argv.index("--units-file") + 1]
        == calls[0]["argv"][calls[0]["argv"].index("--units-file") + 1]
    )
    # the whole process group died, not just the direct child
    deadline = time.monotonic() + 3
    while _alive(calls[0]["child"]) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(calls[0]["child"])
    assert bench.manifest()["batches"][0]["control"] == ["control-b1"]


def test_stall_gives_up_after_two_retries(bench):
    bench.units_file.write_text("\n".join(UNITS[:5]) + "\n")
    bench.plan(CONTROL, POSITIVE, stall=99)
    r = bench.invoke("--stall-seconds", "1")
    assert r.exit_code != 0
    assert len(bench.calls()) == 3  # first try + 2 resumes
    assert "control-b1" in r.output and "stalled" in r.output
    for c in bench.calls():
        deadline = time.monotonic() + 3
        while _alive(c["child"]) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _alive(c["child"])


def test_scan_failure_records_run_id(bench):
    bench.plan(CONTROL, POSITIVE, fail="treatment")
    r = bench.invoke()
    assert r.exit_code != 0 and "scan failed" in r.output
    b1 = bench.manifest()["batches"][0]
    assert b1["control"] == ["control-b1"]
    assert b1["treatment"] == "treatment-b1" and b1["incomplete"] == "treatment"

    bench.plan(CONTROL, POSITIVE, fail="control")
    r = bench.invoke(label="c")
    assert r.exit_code != 0
    b1 = bench.manifest("c")["batches"][0]
    assert b1["control"] == ["control-b1"] and b1["incomplete"] == "control"


def test_manifest_saved_before_judging(bench, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("judge exploded")

    monkeypatch.setattr(screen, "judge", boom)
    r = bench.invoke()
    assert r.exit_code != 0
    b1 = bench.manifest()["batches"][0]
    assert b1["control"] == ["control-b1"] and b1["treatment"] == "treatment-b1"


def test_exit_on_signals_raises_systemexit_and_restores():
    before = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGHUP)
    with screen._exit_on_signals():
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with pytest.raises(SystemExit) as e:
                os.kill(os.getpid(), sig)
            assert e.value.code == 128 + sig
    assert (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGHUP)) == before


def test_stall_seconds_must_be_at_least_one(bench):
    r = bench.invoke("--stall-seconds", "0")
    assert r.exit_code != 0 and not bench.calls()


def test_extra_control_units_warn(bench):
    extra = CONTROL | {"Skills/malware/extra": (True, True)}
    bench.add_runs(("BIG", extra, {}))
    r = bench.invoke("--control-runs", "BIG")
    assert r.exit_code == 0, r.output
    assert any(
        x.startswith("WARNING") and "outside the units file" in x and "`arms` will refuse" in x
        for x in r.output.splitlines()
    ), r.output


def test_manifest_written_each_batch(bench):
    r = bench.invoke("--treatment-env", "SKILLSPECTOR_EXA_FOO=1")
    assert r.exit_code == 0, r.output
    calls = bench.calls()
    descs = [c["argv"][c["argv"].index("--description") + 1] for c in calls]
    assert descs == [f"t {arm} b{k}" for k in (1, 2, 3) for arm in ("control", "treatment")]
    # each scan saw the manifest with one look per finished batch
    assert [c["looks"] for c in calls] == [0, 0, 1, 1, 2, 2]
    assert [c["exa"] for c in calls] == [{}, {"SKILLSPECTOR_EXA_FOO": "1"}] * 3
    m = bench.manifest()
    assert [b["control"] for b in m["batches"]] == [[f"control-b{k}"] for k in (1, 2, 3)]
    assert [b["treatment"] for b in m["batches"]] == [f"treatment-b{k}" for k in (1, 2, 3)]
    assert sorted(u for b in m["batches"] for u in b["units"]) == sorted(UNITS)
    assert len(m["looks"]) == 3 and m["result"] == "PASSED"
    assert all((bench.out / "t" / b["file"]).exists() for b in m["batches"])
    assert (bench.out / "t" / "b01-control.log").exists()
    lines = r.output.rstrip().splitlines()
    assert lines[-2] == "SCREEN: PASSED (30 units)"
    assert lines[-1] == (
        "arms: --control control-b1+control-b2+control-b3"
        " --treatment treatment-b1+treatment-b2+treatment-b3"
    )
    # a second screen under the same label would clobber this record
    assert bench.invoke().exit_code != 0


def test_futile_screen_stops_scanning(bench):
    bench.plan(CONTROL, FUTILE)
    r = bench.invoke()
    assert r.exit_code == 0, r.output
    assert r.output.rstrip().splitlines()[-1] == "SCREEN: FUTILE at batch 3 (30 units)"
    assert "arms:" not in r.output
    assert bench.manifest()["result"] == "FUTILE"

    # with more batches than the stop point, later batches are never scanned
    bench.units_file.write_text("\n".join(UNITS) + "\n")
    r = bench.invoke("--batch-size", "6", label="small")
    assert r.exit_code == 0, r.output
    m = bench.manifest("small")
    stop = len(m["looks"])
    assert stop < len(m["batches"])
    assert m["looks"][-1]["stop"] is True
    descs = [c["argv"][c["argv"].index("--description") + 1] for c in bench.calls()]
    assert sum(d.startswith("small ") for d in descs) == 2 * stop


def test_simulate_matches_full_runs(bench):
    mixed = dict(POSITIVE) | {BEN[3]: (False, True), MAL[2]: (True, None), BEN[7]: (False, None)}
    bench.plan(CONTROL, mixed)
    r = bench.invoke()
    assert r.exit_code == 0, r.output
    m = bench.manifest()
    assert any(x["n_errors"] for x in m["looks"])

    bench.add_runs(("C", CONTROL, {}), ("T", mixed, {}))
    con = duckdb.connect(str(bench.db), read_only=True)
    batches = [b["units"] for b in m["batches"]]
    # the live screen scanned control per batch: floors mode, N_FP unknown
    looks = simulate(con, batches, ["C"], ["T"], len(UNITS), n_tp=3, n_fp=None)
    con.close()
    assert [vars(x) for x in looks] == m["looks"]

    s = bench.invoke("--simulate", "--control-runs", "C", "--treatment-runs", "T")
    assert s.exit_code == 0, s.output
    table = render_table(looks, [10, 20, 30])
    assert table in s.output and table in r.output
    assert "SCREEN: PASSED (30 units)" in s.output


def test_batches_follow_ref_run_strata(bench):
    con = duckdb.connect(str(bench.db), read_only=True)
    strata = strata_for(con, "ref", UNITS)
    con.close()
    assert Counter(strata.values()) == {"benign": 15, "exfil": 15}
    for b in build_batches(UNITS, strata, batch_size=10):
        assert Counter(strata[u] for u in b) == {"benign": 5, "exfil": 5}


def _split(outcomes, extra=None):
    """``outcomes`` in two disjoint halves (by UNITS order); ``extra`` joins the second."""
    first = {u: outcomes[u] for u in UNITS[::2]}
    second = {u: outcomes[u] for u in UNITS[1::2]} | (extra or {})
    return first, second


def test_noise_floors_from_reused_controls(bench):
    # C1: 10 TP, 1 FP. C2 (a union C2a+C2b): 15 TP, 5 FP in the units file, plus one TP and
    # one FP on units outside it, which must not count. Range: TP 5, FP 4.
    c2 = dict.fromkeys(MAL, (True, True)) | {u: (False, i < 5) for i, u in enumerate(BEN)}
    outside = {"Skills/malware/extra": (True, True), "Skills/benign/extra": (False, True)}
    c2a, c2b = _split(c2, outside)
    bench.add_runs(("C1", CONTROL, {}), ("C2a", c2a, {}), ("C2b", c2b, {}), ("T", CONTROL, {}))
    con = duckdb.connect(str(bench.db), read_only=True)
    try:
        assert screen.noise_floors_for(con, "C1,C2a+C2b", UNITS) == (
            5,
            4,
            "range over 2 reused control replicates",
        )
        assert screen.noise_floors_for(con, "C1", UNITS) == (
            3,
            None,
            "floors: 1 control replicate",
        )
        assert screen.noise_floors_for(con, None, UNITS) == (3, None, "floors: per-batch control")
    finally:
        con.close()

    r = bench.invoke("--simulate", "--control-runs", "C1,C2a+C2b", "--treatment-runs", "T")
    assert r.exit_code == 0, r.output
    header = r.output.splitlines()[0]
    assert "N_TP=5, N_FP=4 (range over 2 reused control replicates)" in header, r.output
    assert "2·N_TP = 10" in r.output and "N_FP = 4" in r.output

    r = bench.invoke("--simulate", "--control-runs", "C1", "--treatment-runs", "T")
    assert (
        "N_TP=3 (floors: 1 control replicate); FP clause off: N_FP unknown"
        in r.output.splitlines()[0]
    )

    r = bench.invoke(label="live")
    assert r.exit_code == 0, r.output
    assert (
        "N_TP=3 (floors: per-batch control); FP clause off: N_FP unknown"
        in r.output.splitlines()[0]
    )
    m = bench.manifest("live")
    assert (m["n_tp"], m["n_fp"], m["noise_floors"]) == (3, None, "floors: per-batch control")
    assert all((x["n_tp"], x["n_fp"]) == (3, None) for x in m["looks"])


# control detects only m00-m01; the treatment detects every malicious unit (+13 TP) and flags
# every benign unit (+15 FP): far past 8:1, but F_dTP stays above 2*N_TP = 6
_LOW = {u: (True, i < 2) for i, u in enumerate(MAL)} | dict.fromkeys(BEN, (False, False))
_FP_HEAVY = dict.fromkeys(MAL, (True, True)) | dict.fromkeys(BEN, (False, True))


def test_floors_mode_never_stops_on_fp_clause(bench):
    bench.add_runs(("L1", _LOW, {}), ("L2", _LOW, {}), ("T", _FP_HEAVY, {}))
    # 2 complete replicates: N_TP = 3, N_FP = 2 from their (zero) range, FP clause on
    r = bench.invoke("--simulate", "--control-runs", "L1,L2", "--treatment-runs", "T")
    assert r.exit_code == 0, r.output
    assert "SCREEN: FUTILE at batch 3 (30 units)" in r.output and "FUTILE (FP)" in r.output
    # 1 replicate: floors, FP clause off, so the same treatment passes
    r = bench.invoke("--simulate", "--control-runs", "L1", "--treatment-runs", "T")
    assert r.exit_code == 0, r.output
    assert "FP clause off: N_FP unknown" in r.output
    assert "SCREEN: PASSED (30 units)" in r.output
    # per-batch control scans: floors too
    bench.plan(_LOW, _FP_HEAVY)
    r = bench.invoke(label="live")
    assert r.exit_code == 0, r.output
    assert "SCREEN: PASSED (30 units)" in r.output


def test_control_replicates_must_each_cover_units_file(bench):
    half = {u: CONTROL[u] for u in UNITS[:15]}
    bench.add_runs(("C1", CONTROL, {}), ("H", half, {}), ("T", CONTROL, {}))
    for args in (
        ("--simulate", "--control-runs", "C1,H", "--treatment-runs", "T"),
        ("--control-runs", "C1,H"),
    ):
        r = bench.invoke(*args, label="half")
        assert r.exit_code != 0
        assert "control replicate H covers 15 of 30 units" in r.output, r.output
    assert not bench.calls()


def test_control_replicate_members_must_be_disjoint(bench):
    first = {u: CONTROL[u] for u in UNITS[:20]}
    last = {u: CONTROL[u] for u in UNITS[15:]}  # 5 units shared with ``first``
    bench.add_runs(("C1", CONTROL, {}), ("A", first, {}), ("B", last, {}), ("T", CONTROL, {}))
    for args in (
        ("--simulate", "--control-runs", "C1,A+B", "--treatment-runs", "T"),
        ("--control-runs", "C1,A+B"),
    ):
        r = bench.invoke(*args, label="overlap")
        assert r.exit_code != 0
        assert "control replicate A+B: run B shares 5 unit(s)" in r.output, r.output
    assert not bench.calls()


def test_fp_kind_ignores_noise_floors(bench):
    bench.add_runs(("C", CONTROL, {}), ("T", FUTILE, {}))
    r = bench.invoke("--simulate", "--kind", "fp", "--control-runs", "C", "--treatment-runs", "T")
    assert r.exit_code == 0, r.output
    assert "N_TP" not in r.output and "| D | SE |" in r.output


def test_provenance_warnings_read_a_db_recorded_before_migrations():
    from test_db import _pre_migration_db

    from benchmark.screen import provenance_warnings

    con = _pre_migration_db()
    con.execute("INSERT INTO runs (run_id, started_at) VALUES ('c', '2026-11-01 09:00:00')")
    con.execute("INSERT INTO runs (run_id, started_at) VALUES ('t', '2026-11-02 09:00:00')")
    warnings = provenance_warnings(con, ["c"], ["t"])
    assert len(warnings) == 1 and "2026-11-01" in warnings[0]


def test_scan_that_skips_batch_units_stops_the_screen(bench):
    """``benchmark`` drops units outside --categories or not in the dataset with only a log
    line; judged over fewer units, every projection would still use the full N."""
    con = duckdb.connect(str(bench.db), read_only=True)
    batches = build_batches(UNITS, strata_for(con, "ref", UNITS), batch_size=10)
    con.close()
    skipped = batches[0][:2]
    bench.plan(CONTROL, POSITIVE, skip=skipped)
    r = bench.invoke()
    assert r.exit_code != 0, r.output
    assert "control scan control-b1 of batch 1 holds 8 of 10 units: 2 were not scanned" in r.output
    assert "SCREEN:" not in r.output
    assert len(bench.calls()) == 1  # stopped after the first scan, before judging
    assert bench.manifest()["looks"] == []


def test_categories_pass_through_to_scans(bench):
    r = bench.invoke("--categories", "skill,code,prompt")
    assert r.exit_code == 0, r.output
    for c in bench.calls():
        assert c["argv"][c["argv"].index("--categories") + 1] == "skill,code,prompt"
    assert bench.manifest()["categories"] == "skill,code,prompt"

    r = bench.invoke(label="default")
    assert r.exit_code == 0, r.output
    assert all("--categories" not in c["argv"] for c in bench.calls()[-6:])
    assert bench.manifest("default")["categories"] is None


# --- PR #21 review: a flag exported in the shell must not leak into the other arm -------------


def test_refuses_when_shell_exports_a_flag_only_one_arm_sets(bench, monkeypatch):
    # The flag under test is exported in the shell: control would inherit the treatment.
    monkeypatch.setenv("SKILLSPECTOR_EXA_FOO", "1")
    r = bench.invoke("--treatment-env", "SKILLSPECTOR_EXA_FOO=1")
    assert r.exit_code != 0
    assert "SKILLSPECTOR_EXA_FOO" in r.output and "--control-env" in r.output, r.output
    assert bench.calls() == []  # refused before any scan
    assert not (bench.out / "t").exists()


def test_explicit_control_value_overrides_the_shell(bench, monkeypatch):
    monkeypatch.setenv("SKILLSPECTOR_EXA_FOO", "1")
    r = bench.invoke(
        "--treatment-env", "SKILLSPECTOR_EXA_FOO=1", "--control-env", "SKILLSPECTOR_EXA_FOO=0"
    )
    assert r.exit_code == 0, r.output
    assert [c["exa"] for c in bench.calls()] == [
        {"SKILLSPECTOR_EXA_FOO": "0"},
        {"SKILLSPECTOR_EXA_FOO": "1"},
    ] * 3


def test_prints_and_records_each_arms_verdict_env(bench, monkeypatch):
    # A flag neither arm sets is shared by both: allowed, but shown and recorded.
    monkeypatch.setenv("SKILLSPECTOR_EXA_SHARED", "on")
    monkeypatch.setenv("SKILLSPECTOR_LOG_LEVEL", "DEBUG")  # operational: not shown
    r = bench.invoke("--treatment-env", "SKILLSPECTOR_EXA_FOO=1")
    assert r.exit_code == 0, r.output
    lines = r.output.splitlines()
    control = next(x for x in lines if x.startswith("control env:"))
    treatment = next(x for x in lines if x.startswith("treatment env:"))
    assert "SKILLSPECTOR_EXA_SHARED='on'" in control and "FOO" not in control
    assert "SKILLSPECTOR_EXA_SHARED='on'" in treatment
    assert "SKILLSPECTOR_EXA_FOO='1'" in treatment
    assert "LOG_LEVEL" not in r.output
    m = bench.manifest()
    assert m["verdict_env"]["control"] == {"SKILLSPECTOR_EXA_SHARED": "on"}
    assert m["verdict_env"]["treatment"] == {
        "SKILLSPECTOR_EXA_FOO": "1",
        "SKILLSPECTOR_EXA_SHARED": "on",
    }


def test_secrets_are_never_printed_or_recorded(bench, monkeypatch):
    monkeypatch.setenv("SKILLSPECTOR_API_KEY", "sekrit-1")
    monkeypatch.setenv("OPENAI_API_KEY", "sekrit-2")
    r = bench.invoke("--treatment-env", "OPENAI_API_KEY=other")  # leaks into control
    assert r.exit_code != 0 and "OPENAI_API_KEY" in r.output
    assert "sekrit" not in r.output
    r = bench.invoke("--treatment-env", "SKILLSPECTOR_EXA_FOO=1", label="ok")
    assert r.exit_code == 0, r.output
    assert "sekrit" not in r.output and "API_KEY" not in r.output
    assert "sekrit" not in (bench.out / "ok" / "manifest.json").read_text()


# --- identical arms: the treatment ran exactly the control's configuration -------------------


def test_stops_after_batch_1_when_both_scanned_arms_are_identical(bench):
    flag = "SKILLSPECTOR_EXA_FOO=1"
    r = bench.invoke("--treatment-env", flag, "--control-env", flag)
    assert r.exit_code != 0
    assert "identical" in r.output and "SKILLSPECTOR_EXA_FOO" in r.output, r.output
    assert len(bench.calls()) == 2  # batch 1's control and treatment, then stop
    m = bench.manifest()
    assert m["result"] == "IDENTICAL_ARMS" and m["looks"] == []


def test_stops_when_the_treatment_matches_reused_controls(bench):
    bench.add_runs(("C1", CONTROL, {}), ("C2", CONTROL, {}))  # recorded env {}, sha "fake"
    r = bench.invoke("--control-runs", "C1,C2", default_env=False)  # forgot --treatment-env
    assert r.exit_code != 0 and "identical" in r.output, r.output
    assert len(bench.calls()) == 1


def test_a_treatment_flag_or_a_new_sha_is_not_identical(bench):
    bench.add_runs(("C1", CONTROL, {}), ("C2", CONTROL, {}))
    assert bench.invoke("--control-runs", "C1,C2").exit_code == 0  # default treatment flag
    bench.plan(CONTROL, POSITIVE, git_sha="new")  # a code change: same env, other sha
    r = bench.invoke("--control-runs", "C1,C2", default_env=False, label="code")
    assert r.exit_code == 0, r.output


@pytest.mark.parametrize("sha", ["fake-dirty", "unknown"])
def test_identical_check_fails_open_without_a_clean_sha(bench, sha):
    # Uncommitted src changes may be the candidate: same env does not mean same scanner.
    bench.plan(CONTROL, POSITIVE, git_sha=sha)
    flag = "SKILLSPECTOR_EXA_FOO=1"
    r = bench.invoke("--treatment-env", flag, "--control-env", flag)
    assert r.exit_code == 0, r.output


def test_identical_arms_ignores_operational_env_and_needs_recorded_config():
    con = _fresh_db()
    for rid, env in (("c", {"SKILLSPECTOR_LOG_LEVEL": "ERROR"}), ("t", {})):
        con.execute(
            "INSERT INTO runs (run_id, config_json) VALUES (?, ?)",
            [rid, json.dumps({"git_sha": "abc", "env": env})],
        )
    con.execute("INSERT INTO runs (run_id) VALUES ('old')")  # before config_json existed
    assert identical_arms(con, ["c"], "t") is not None
    assert identical_arms(con, ["c", "old"], "t") is None
