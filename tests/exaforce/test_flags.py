"""The default-on cascade flags read the usual off words as off, and log a value they don't know."""

import logging

import pytest

from skillspector.exaforce import (
    _credential_rules,
    _ssd_output_manipulation,
    _verifier,
)

FLAGS = [
    (_verifier.ENV_VAR, _verifier.enabled),
    (_ssd_output_manipulation.ENV_VAR, _ssd_output_manipulation.enabled),
    (_ssd_output_manipulation.GATE_ENV_VAR, _ssd_output_manipulation.gate_enabled),
    (_credential_rules.CREDENTIAL_RULES_ENV, _credential_rules._enabled),
]


@pytest.mark.parametrize(("env_var", "enabled"), FLAGS, ids=[f[0] for f in FLAGS])
def test_flag_values(monkeypatch, caplog, env_var, enabled):
    for raw in ("off", " OFF ", "false", "0", "no", "disabled"):
        monkeypatch.setenv(env_var, raw)
        assert enabled() is False, raw
    for raw in ("", "on", "True", "1", "yes", "enabled"):
        monkeypatch.setenv(env_var, raw)
        assert enabled() is True, raw
    monkeypatch.delenv(env_var)
    assert enabled() is True
    assert caplog.records == []

    monkeypatch.setenv(env_var, "offf")
    with caplog.at_level(logging.WARNING):
        assert enabled() is True
    assert [env_var in r.getMessage() for r in caplog.records] == [True]
