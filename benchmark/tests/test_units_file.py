import hashlib
import json
import os
from types import SimpleNamespace

import click
import pytest

from benchmark import main as bm


def _units(*paths):
    return [SimpleNamespace(unit_path=p) for p in paths]


def test_read_units_file_ignores_comments_and_blanks(tmp_path):
    f = tmp_path / "u.txt"
    f.write_text("# header\na\n\n  b  \n# c\na\n")
    assert bm.read_units_file(f) == ["a", "b"]


def test_units_file_reports_missing(capsys):
    units = _units("a", "b", "c")
    selected, missing = bm.select_units(units, ["c", "zzz", "a"])
    assert [u.unit_path for u in selected] == ["c", "a"]
    assert missing == 1
    bm.print_units_file_selection(len(selected), missing)
    assert "1 not found" in capsys.readouterr().out


def test_failures_only_with_units_file_is_usage_error(tmp_path):
    f = tmp_path / "u.txt"
    f.write_text("a\n")
    with pytest.raises(click.UsageError):
        bm._run_benchmark(
            SimpleNamespace(
                dataset_path=None,
                from_run="x",
                failures_only=True,
                units_file=str(f),
                output="o.duckdb",
                run_id=None,
                overwrite=False,
                dataset=None,
            )
        )


# --- resume verification (final-review Important #1, ruling R18) ---------------------------

_LIVE_ENV = {
    "SKILLSPECTOR_BENCH_AUTH_WAIT": "0",
    "SKILLSPECTOR_LOG_LEVEL": "ERROR",
    "SKILLSPECTOR_MODEL": "m1",
    "SKILLSPECTOR_PROVIDER": "openai",
}


def _cfg(env, units_file="absent", git_sha="abc"):
    cfg = {"git_sha": git_sha, "env": env}
    if units_file != "absent":
        cfg["units_file"] = units_file
    return json.dumps(cfg)


def test_resume_mismatches_identical_is_empty():
    uf = {"path": "/x/u.txt", "sha256": "aa"}
    assert bm.resume_config_mismatches(_cfg(_LIVE_ENV, uf), _cfg(_LIVE_ENV, uf)) == []


def test_resume_mismatches_lists_exa_flag_added_removed_changed():
    old = {**_LIVE_ENV, "SKILLSPECTOR_EXA_GONE": "on", "SKILLSPECTOR_EXA_CHG": "any"}
    new = {**_LIVE_ENV, "SKILLSPECTOR_EXA_CHG": "confirmed", "SKILLSPECTOR_EXA_NEW": "1"}
    got = bm.resume_config_mismatches(_cfg(old, None), _cfg(new, None))
    assert len(got) == 3
    assert any("SKILLSPECTOR_EXA_GONE" in m and "on" in m and "unset" in m for m in got)
    assert any("SKILLSPECTOR_EXA_CHG" in m and "any" in m and "confirmed" in m for m in got)
    assert any("SKILLSPECTOR_EXA_NEW" in m and "unset" in m for m in got)


def test_resume_mismatches_pins_model_provider_and_override():
    new = {**_LIVE_ENV, "SKILLSPECTOR_MODEL": "m2", "MODEL_OVERRIDE": "m2"}
    del new["SKILLSPECTOR_PROVIDER"]
    got = bm.resume_config_mismatches(_cfg(_LIVE_ENV, None), _cfg(new, None))
    assert sorted(m.split(":")[0] for m in got) == [
        "MODEL_OVERRIDE",
        "SKILLSPECTOR_MODEL",
        "SKILLSPECTOR_PROVIDER",
    ]


def test_resume_mismatches_ignores_operational_env_and_git_sha():
    new = {
        **_LIVE_ENV,
        "SKILLSPECTOR_BENCH_AUTH_WAIT": "1800",
        "SKILLSPECTOR_LOG_LEVEL": "DEBUG",
        "SKILLSPECTOR_MAX_LLM_CONCURRENCY": "2",
        "SKILLSPECTOR_SSL_VERIFY": "false",
        "SKILLSPECTOR_STRICT_MODEL_VALIDATION": "true",
    }
    assert bm.resume_config_mismatches(_cfg(_LIVE_ENV, None), _cfg(new, None, "def")) == []


def test_resume_mismatches_pin_an_unknown_knob():
    # Fail closed: a knob nobody listed (SKILLSPECTOR_TEMPERATURE, read by the uncommitted
    # output-integrity analyzer and on PR #20's branch) still pins the run.
    new = {**_LIVE_ENV, "SKILLSPECTOR_TEMPERATURE": "0", "SKILLSPECTOR_SOMETHING_ELSE": "x"}
    got = bm.resume_config_mismatches(_cfg(_LIVE_ENV, None), _cfg(new, None))
    assert sorted(m.split(":")[0] for m in got) == [
        "SKILLSPECTOR_SOMETHING_ELSE",
        "SKILLSPECTOR_TEMPERATURE",
    ]


def test_resume_mismatches_lists_units_file_change():
    a = {"path": "/x/u.txt", "sha256": "aa"}
    for new in ({"path": "/x/u.txt", "sha256": "bb"}, {"path": "/y/u.txt", "sha256": "aa"}, None):
        got = bm.resume_config_mismatches(_cfg(_LIVE_ENV, a), _cfg(_LIVE_ENV, new))
        assert len(got) == 1 and got[0].startswith("units_file"), (new, got)
    # Stored run used no units file; this invocation passes one.
    got = bm.resume_config_mismatches(_cfg(_LIVE_ENV), _cfg(_LIVE_ENV, a))
    assert len(got) == 1 and got[0].startswith("units_file")


def test_resume_mismatches_missing_units_file_key_means_none():
    # Runs recorded before units_file was added (e.g. the live baseline-v2 run) resume cleanly
    # from the same shell env when no --units-file is passed.
    current = {**_LIVE_ENV, "SKILLSPECTOR_BENCH_AUTH_WAIT": "1800"}
    assert bm.resume_config_mismatches(_cfg(_LIVE_ENV), _cfg(current, None)) == []


def test_run_config_json_records_units_file(tmp_path):
    f = tmp_path / "u.txt"
    f.write_bytes(b"a\nb\n")
    env = {"SKILLSPECTOR_EXA_X": "on", "PATH": "/bin"}
    cfg = json.loads(bm.run_config_json(env, "abc", str(f)))
    assert cfg == {
        "git_sha": "abc",
        "env": {"SKILLSPECTOR_EXA_X": "on"},
        "units_file": {
            "path": str(f.resolve()),
            "sha256": hashlib.sha256(b"a\nb\n").hexdigest(),
        },
        "scanner_gate_rules": ["SSD-5"],  # the SSD-5 gate is on unless set to off
    }
    assert json.loads(bm.run_config_json(env, "abc", None))["units_file"] is None


def test_run_config_json_records_the_scanner_gate_rules_of_its_env():
    off = {"SKILLSPECTOR_EXA_SSD5_GATE": "off"}
    assert json.loads(bm.run_config_json(off, "abc", None))["scanner_gate_rules"] == []
    assert json.loads(bm.run_config_json({}, "abc", None))["scanner_gate_rules"] == ["SSD-5"]


def _resume_db(tmp_path, config_json):
    """DB with run 'r1' that has one clean unit 'u1' and one errored unit 'u2'."""
    from benchmark.db import open_db

    path = tmp_path / "r.duckdb"
    con, _, _ = open_db(path, None)
    con.execute("INSERT INTO runs (run_id, config_json) VALUES ('r1', ?)", [config_json])
    for unit, status, pred in (("u1", "LLM", True), ("u2", "Error", None)):
        con.execute(
            "INSERT INTO units (run_id, unit_path, is_malicious) VALUES ('r1', ?, TRUE)", [unit]
        )
        con.execute(
            "INSERT INTO classifications (run_id, unit_path, is_malicious, status) "
            "VALUES ('r1', ?, ?, ?)",
            [unit, pred, status],
        )
    con.close()
    return path


def _resume_args(path, dataset, units=("u1",), units_file=None):
    return SimpleNamespace(
        dataset_path=str(dataset),
        from_run=None,
        failures_only=False,
        units_file=units_file,
        output=str(path),
        run_id="r1",
        overwrite=False,
        dataset=None,
        workers=1,
        categories="skill",
        limit=0,
        description=None,
        no_llm=True,
        timeout=1.0,
        auth_wait_seconds=0,
        max_tasks_per_child=1,
    )


@pytest.fixture
def resume_env(monkeypatch, tmp_path):
    """Stub discovery/config so _run_benchmark reaches the resume check without scanning."""
    for k in [k for k in os.environ if k.startswith("SKILLSPECTOR_") or k == "MODEL_OVERRIDE"]:
        monkeypatch.delenv(k)
    for k, v in _LIVE_ENV.items():
        monkeypatch.setenv(k, v)
    unit = SimpleNamespace(
        unit_path="u1", category="skill", group="g", is_malicious=True, label=None
    )
    monkeypatch.setattr(bm, "discover", lambda root: [unit])
    monkeypatch.setattr(bm, "configure_run", lambda no_llm, timeout: ({}, "", "", ""))
    monkeypatch.setattr(bm, "current_git_sha", lambda: "abc")
    return tmp_path


def _classified(path):
    import duckdb

    con = duckdb.connect(str(path), read_only=True)
    try:
        return sorted(r[0] for r in con.execute("SELECT unit_path FROM classifications").fetchall())
    finally:
        con.close()


def test_resume_refuses_when_exa_flag_differs(resume_env):
    path = _resume_db(resume_env, _cfg({**_LIVE_ENV, "SKILLSPECTOR_EXA_GATE": "any"}, None))
    with pytest.raises(click.UsageError, match=r"SKILLSPECTOR_EXA_GATE.*any.*unset"):
        bm._run_benchmark(_resume_args(path, resume_env))
    # Refused before purge_incomplete: the errored unit's rows are still there.
    assert _classified(path) == ["u1", "u2"]


def test_resume_refuses_when_units_file_differs(resume_env):
    f = resume_env / "u.txt"
    f.write_text("u1\n")
    stored = {"path": str(f.resolve()), "sha256": hashlib.sha256(b"other\n").hexdigest()}
    path = _resume_db(resume_env, _cfg(_LIVE_ENV, stored))
    with pytest.raises(click.UsageError, match="units_file"):
        bm._run_benchmark(_resume_args(path, resume_env, units_file=str(f)))
    # And when the run used a units file but this invocation omits it.
    with pytest.raises(click.UsageError, match="units_file"):
        bm._run_benchmark(_resume_args(path, resume_env))


def test_resume_proceeds_when_config_matches(resume_env, capsys):
    path = _resume_db(resume_env, _cfg({**_LIVE_ENV, "SKILLSPECTOR_BENCH_AUTH_WAIT": "1800"}))
    assert bm._run_benchmark(_resume_args(path, resume_env)) == 0
    out = capsys.readouterr().out
    assert "extending run r1" in out and "nothing to scan" in out
    assert "cannot verify" not in out


def test_resume_without_recorded_config_warns_and_proceeds(resume_env, capsys):
    path = _resume_db(resume_env, None)
    assert bm._run_benchmark(_resume_args(path, resume_env)) == 0
    out = capsys.readouterr().out
    assert "cannot verify" in out and "nothing to scan" in out


# --- PR #21 review: env the fork reads outside SKILLSPECTOR_EXA_* ------------------------------


def test_resume_mismatches_pin_fork_knobs_and_per_slot_models():
    knobs = {
        "SKILLSPECTOR_META_SEVERITY_FLOOR": "upstream",  # _filter_patches
        "SKILLSPECTOR_FREQUENCY_PENALTY": "0",  # _sampling_patches
        "SKILLSPECTOR_REASONING_EFFORT": "high",  # providers.chat_models
        "SKILLSPECTOR_MODEL_SSD": "m9",  # constants: per-analyzer model slot
        "SKILLSPECTOR_MODEL_REGISTRY": "/x/reg.json",  # providers.registry
    }
    got = bm.resume_config_mismatches(_cfg({**_LIVE_ENV, **knobs}, None), _cfg(_LIVE_ENV, None))
    assert sorted(m.split(":")[0] for m in got) == sorted(knobs)


def test_resume_refuses_when_meta_severity_floor_dropped(resume_env):
    # The review's scenario: the run started under the upstream floor; the resume shell
    # does not set it, so the default (semantic) would apply to the rest of the run.
    path = _resume_db(
        resume_env, _cfg({**_LIVE_ENV, "SKILLSPECTOR_META_SEVERITY_FLOOR": "upstream"}, None)
    )
    with pytest.raises(click.UsageError, match=r"SKILLSPECTOR_META_SEVERITY_FLOOR.*upstream"):
        bm._run_benchmark(_resume_args(path, resume_env))


# --- PR #21 review: the SSO-abort resume hint must pass the resume check ----------------------


class _InlinePool:
    """ProcessPoolExecutor stand-in that runs each task on submit (stubs need no pickling)."""

    def __init__(self, **_):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def submit(self, fn, *args):
        from concurrent.futures import Future

        f = Future()
        try:
            f.set_result(fn(*args))
        except Exception as e:  # noqa: BLE001
            f.set_exception(e)
        return f

    def shutdown(self, **_):
        pass


def _abort_hint(stderr: str) -> list[str]:
    import shlex

    line = next(x for x in stderr.splitlines() if "--run-id" in x and "-o" in x)
    return shlex.split(line)[1:]  # drop the program name


def test_sso_abort_hint_resumes_a_units_file_run(resume_env, monkeypatch, capsys):
    from click.testing import CliRunner

    from benchmark.models import ScanResult, Unit

    units = [
        Unit(unit_path=p, category="skill", source_path=p, display_name=p, is_malicious=True)
        for p in ("u1", "u2", "u3")
    ]
    monkeypatch.setattr(bm, "discover", lambda root: units)
    monkeypatch.setattr(bm, "ProcessPoolExecutor", _InlinePool)
    monkeypatch.setattr(bm, "tqdm", lambda it, **_: it)
    monkeypatch.setattr(
        bm, "scan_worker", lambda u, cfg: ScanResult(unit=u, scan_status="auth_failed")
    )
    uf = resume_env / "batch dir" / "batch-01.txt"  # a space: the hint must quote it
    uf.parent.mkdir()
    uf.write_text("u1\nu3\n")
    out = resume_env / "o.duckdb"
    args = _resume_args(out, resume_env, units_file=str(uf))
    args.run_id, args.no_llm, args.limit = None, False, 5
    assert bm._run_benchmark(args) == 3
    hint = _abort_hint(capsys.readouterr().err)
    assert "--categories" in hint and hint[hint.index("--categories") + 1] == "skill"
    assert "--limit" in hint and hint[hint.index("--limit") + 1] == "5"

    # Run the printed command as-is: it must get past the resume check.
    res = CliRunner().invoke(bm.run, hint)
    assert "refusing to extend" not in res.output, res.output
    assert "extending run" in res.output, res.output
    assert "selected 2 units" in res.output
