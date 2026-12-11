# SPDX-License-Identifier: Apache-2.0
"""Temperature controls: the global SKILLSPECTOR_TEMPERATURE and the per-model setter."""

from __future__ import annotations

import pytest
from langchain_openai import ChatOpenAI
from pydantic import BaseModel

from skillspector.exaforce import _sampling_patches as sp


def _chat() -> ChatOpenAI:
    return ChatOpenAI(model="m", api_key="x", base_url="http://localhost:1")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("  ", None),
        ("0", 0.0),
        ("0.3", 0.3),
        ("abc", None),
        ("-1", 0.0),
        ("5", 2.0),
    ],
)
def test_parse_temperature(raw, expected):
    assert sp.parse_temperature(raw, "X") == expected


def test_set_temperature_override_rules():
    m = _chat()
    assert m.temperature is None
    sp.set_temperature(m, None)
    assert m.temperature is None
    sp.set_temperature(m, 0.4, override=False)
    assert m.temperature == 0.4
    sp.set_temperature(m, 0.9, override=False)
    assert m.temperature == 0.4
    sp.set_temperature(m, 0.1)
    assert m.temperature == 0.1
    assert sp.set_temperature("not a model", 0.1) == "not a model"


def test_global_env_applies_only_when_set(monkeypatch):
    monkeypatch.delenv(sp.TEMPERATURE_ENV_VAR, raising=False)
    assert sp._with_sampling(_chat()).temperature is None
    monkeypatch.setenv(sp.TEMPERATURE_ENV_VAR, "0.2")
    assert sp._with_sampling(_chat()).temperature == 0.2


def test_temperature_set_after_structured_output_reaches_the_request():
    class Schema(BaseModel):
        x: int

    m = _chat()
    structured = m.with_structured_output(Schema)
    sp.set_temperature(m, 0.25)
    binding = structured.first
    assert binding.bound is m
    assert m._get_request_payload([("user", "hi")], **binding.kwargs)["temperature"] == 0.25
