# SPDX-License-Identifier: Apache-2.0
"""Temperature controls: the global SKILLSPECTOR_TEMPERATURE and the per-model setter."""

from __future__ import annotations

import pytest
from langchain_anthropic import ChatAnthropic
from langchain_aws import ChatBedrockConverse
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
        ("nan", None),
        ("NaN", None),
        ("inf", None),
        ("-inf", None),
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


@pytest.mark.parametrize("raw", ["nan", "inf", "-inf"])
def test_frequency_penalty_rejects_non_finite(monkeypatch, raw):
    monkeypatch.setenv(sp.ENV_VAR, raw)
    assert sp.resolve_frequency_penalty() == sp.DEFAULT_FREQUENCY_PENALTY


def _payload_temperature(m: ChatOpenAI) -> object:
    return m._get_request_payload([("user", "hi")]).get("temperature")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"model": "gpt-5", "reasoning_effort": "high"},
        {"model": "gpt-5-mini"},
        {"model": "o1"},
        {"model": "o3-mini"},
        {"model": "o4-mini-2025-04-16"},
        {"model": "openai.gpt-5.6-luna"},  # bedrock-mantle name
        {"model": "openai.gpt-5.6-terra"},
    ],
)
def test_temperature_skipped_on_openai_reasoning_models(kwargs):
    """These models 400 on any temperature but 1; langchain's own constructor drops it."""
    m = ChatOpenAI(api_key="x", base_url="http://localhost:1", **kwargs)
    before = _payload_temperature(m)  # langchain sets 1 on o1, the only value it accepts
    assert before in (None, 1)
    sp.set_temperature(m, 0.2)
    assert _payload_temperature(m) == before


@pytest.mark.parametrize(
    "kwargs",
    [
        {"model": "gpt-4o"},
        {"model": "gpt-5-chat-latest"},
        {"model": "gpt-5.1", "reasoning_effort": "none"},
        {"model": "openai.gpt-oss-120b"},
        {"model": "nvidia.nemotron-super-3-120b"},
        {"model": "nvidia.nemotron-super-3-120b", "reasoning_effort": "low"},
        {"model": "gemma-4-31b-it"},
    ],
)
def test_temperature_kept_on_models_that_accept_it(kwargs):
    m = ChatOpenAI(api_key="x", base_url="http://localhost:1", **kwargs)
    sp.set_temperature(m, 0.2)
    assert _payload_temperature(m) == 0.2


def _anthropic() -> ChatAnthropic:
    return ChatAnthropic(api_key="x", model_name="claude-sonnet-4-5", max_tokens_to_sample=10)


def _converse() -> ChatBedrockConverse:
    return ChatBedrockConverse(
        model="anthropic.claude-sonnet-4-5", provider="anthropic", region_name="us-east-1"
    )


def test_anthropic_temperature_clamped_to_one():
    m = sp.set_temperature(_anthropic(), 1.7)
    assert m._get_request_payload([("user", "hi")])["temperature"] == 1.0
    m = sp.set_temperature(_anthropic(), 0.3)
    assert m._get_request_payload([("user", "hi")])["temperature"] == 0.3


def test_bedrock_converse_temperature_clamped_to_one():
    m = sp.set_temperature(_converse(), 1.7)
    assert m._converse_params()["inferenceConfig"]["temperature"] == 1.0


def test_openai_compatible_keeps_values_above_one():
    m = sp.set_temperature(_chat(), 1.7)
    assert _payload_temperature(m) == 1.7


def test_global_env_on_anthropic_is_clamped(monkeypatch):
    monkeypatch.setenv(sp.TEMPERATURE_ENV_VAR, "1.5")
    assert sp._with_sampling(_anthropic()).temperature == 1.0
