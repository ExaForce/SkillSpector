# SPDX-License-Identifier: Apache-2.0
"""Apply a small frequency penalty to OpenAI-compatible chat models (fork behavior).

Why: under strict ``json_schema`` structured output, nemotron-super-3-120b
intermittently falls into a degenerate decode state and emits whitespace until
it hits ``max_completion_tokens`` — JSON permits unlimited whitespace between
tokens, so the grammar never forces a stop. The call then raises
``LengthFinishReasonError``, ``arun_batches`` drops the batch, and agentguard
discards the whole scan's LLM findings.

Measured on ``nvidia.nemotron-super-3-120b`` via bedrock-mantle (5,400 paired
calls over a prod-shaped corpus, plus an independent 3,000-call two-arm run):

    penalty  runaway rate   malformed rule_id
      0.0    0.78 %         0.00 %
      0.05   0.22 %         0.00 %
      0.1    0.00 %         0.00 %     <- default
      0.2    0.11 %         0.00 %
      0.3    0.22 %         1.05 %
      0.5    0.00 %         1.49 %

Pooled any-penalty vs none: 0.78 % -> 0.11 %, Fisher p = 0.0013.

0.1 is the smallest value that reached zero runaways with no observed damage to
structured output. Higher values corrupt ``rule_id`` (``''``, ``'SQ'``,
``'SQP-'``) because the penalty discounts tokens already emitted and a findings
response repeats ``rule_id``/``severity``/``start_line`` once per finding — so
the corruption grows with findings per response (0 % at 1-2 findings, ~3 % at
4+), i.e. it is worst on exactly the files with the most to report.

Set ``SKILLSPECTOR_FREQUENCY_PENALTY`` to override; ``0`` disables the patch.

Temperature: upstream never sets one, so every call runs at the endpoint's default. Measured
on nemotron, per-unit EXA-OI verdicts at that default flip between identical runs often
enough to swamp prompt changes. ``SKILLSPECTOR_TEMPERATURE`` sets it for every chat model
(unset = endpoint default, i.e. no change); an analyzer may set its own with
:func:`set_temperature`, which wins over the global value. Values a provider would reject
with a 400, failing every batch, are never sent: OpenAI reasoning models (o-series, non-chat
gpt-5) get no temperature, and Anthropic and Bedrock Converse models are clamped to [0, 1].
"""

from __future__ import annotations

import math
import os
import re

from langchain_anthropic import ChatAnthropic
from langchain_aws import ChatBedrockConverse
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_openai.chat_models.base import BaseChatOpenAI

import skillspector.llm_analyzer_base as llm_base
import skillspector.llm_utils as llm_utils
from skillspector.logging_config import get_logger

from ._patchlib import wrap_module_callable

logger = get_logger(__name__)

DEFAULT_FREQUENCY_PENALTY = 0.1
ENV_VAR = "SKILLSPECTOR_FREQUENCY_PENALTY"
# OpenAI-compatible endpoints accept [-2.0, 2.0]; anything outside is a 400 at
# request time, which would surface as a batch failure — the thing this patch
# exists to prevent. Clamp instead.
_MIN, _MAX = -2.0, 2.0


def resolve_frequency_penalty() -> float | None:
    """Return the penalty to apply, or ``None`` to leave models untouched."""
    raw = os.environ.get(ENV_VAR, "").strip()
    if not raw:
        return DEFAULT_FREQUENCY_PENALTY
    try:
        value = float(raw)
    except ValueError:
        logger.warning(
            "%s=%r is not a number — using the default %s.",
            ENV_VAR,
            raw,
            DEFAULT_FREQUENCY_PENALTY,
        )
        return DEFAULT_FREQUENCY_PENALTY
    if not math.isfinite(value):
        logger.warning(
            "%s=%r is not finite — using the default %s.",
            ENV_VAR,
            raw,
            DEFAULT_FREQUENCY_PENALTY,
        )
        return DEFAULT_FREQUENCY_PENALTY
    if value == 0.0:
        return None
    clamped = min(max(value, _MIN), _MAX)
    if clamped != value:
        logger.warning("%s=%s is out of range — clamped to %s.", ENV_VAR, value, clamped)
    return clamped


TEMPERATURE_ENV_VAR = "SKILLSPECTOR_TEMPERATURE"
_TEMP_MIN, _TEMP_MAX = 0.0, 2.0
# Anthropic (direct or through Bedrock) and the other Bedrock Converse models accept [0, 1].
_UNIT_RANGE_MODELS = (ChatAnthropic, ChatBedrockConverse)
# OpenAI reasoning models reject any temperature but 1: o-series and gpt-5 except the -chat
# variants. A provider prefix such as bedrock-mantle's ``openai.gpt-5.6-luna`` is allowed.
_OPENAI_REASONING_MODEL = re.compile(r"(?:^|[./])(?:o\d+(?:-|$)|gpt-5)")
_warned: set[tuple[str, str]] = set()


def _warn_once(key: tuple[str, str], msg: str, *args: object) -> None:
    if key not in _warned:
        _warned.add(key)
        logger.warning(msg, *args)


def _rejects_temperature(model: BaseChatModel) -> bool:
    """True for OpenAI reasoning models, which answer 400 to a temperature other than 1.

    Mirrors ``ChatOpenAI.validate_temperature``, which drops the value at construction but
    does not run when the field is assigned afterwards, as here; unlike it, this also
    matches o-series names and provider-prefixed names.
    """
    if not isinstance(model, BaseChatOpenAI):
        return False
    name = (model.model_name or "").lower()
    if "chat" in name or not _OPENAI_REASONING_MODEL.search(name):
        return False
    effort = model.reasoning_effort or (model.reasoning or {}).get("effort")
    return effort != "none"


def parse_temperature(raw: str | None, source: str) -> float | None:
    """Parse a temperature setting; ``None``/blank means "leave the endpoint default"."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        logger.warning("%s=%r is not a number — leaving temperature unset.", source, raw)
        return None
    if not math.isfinite(value):
        logger.warning("%s=%r is not finite — leaving temperature unset.", source, raw)
        return None
    clamped = min(max(value, _TEMP_MIN), _TEMP_MAX)
    if clamped != value:
        logger.warning("%s=%s is out of range — clamped to %s.", source, value, clamped)
    return clamped


def set_temperature(model: object, value: float | None, *, override: bool = True) -> object:
    """Set ``temperature`` on *model* when it has such a field.

    A structured-output runnable built from *model* keeps a reference to the same object
    and reads the field at request time, so setting it after ``with_structured_output``
    still takes effect. With ``override=False`` an existing value is kept.

    A value the provider would reject is not sent as is: a non-finite value or an OpenAI
    reasoning model leaves the model untouched, and Anthropic and Bedrock Converse models
    are clamped to 1.
    """
    if value is None or not isinstance(model, BaseChatModel):
        return model
    if "temperature" not in type(model).model_fields:
        return model
    if not override and model.temperature is not None:  # type: ignore[attr-defined]
        return model
    kind = type(model).__name__
    if not math.isfinite(value):
        _warn_once((kind, "nan"), "temperature=%s is not finite — not applied to %s.", value, kind)
        return model
    if _rejects_temperature(model):
        name = model.model_name  # type: ignore[attr-defined]
        _warn_once(
            (kind, name),
            "%s accepts no temperature but 1 — leaving the endpoint default.",
            name,
        )
        return model
    if isinstance(model, _UNIT_RANGE_MODELS) and value > 1.0:
        _warn_once((kind, "max"), "temperature=%s is above 1 for %s — clamped to 1.", value, kind)
        value = 1.0
    model.temperature = value  # type: ignore[attr-defined]
    logger.debug("Applied temperature=%s to %s", value, type(model).__name__)
    return model


def _with_temperature(model: object) -> object:
    value = parse_temperature(os.environ.get(TEMPERATURE_ENV_VAR), TEMPERATURE_ENV_VAR)
    return set_temperature(model, value, override=False)


def _with_sampling(model: object) -> object:
    return _with_temperature(_with_frequency_penalty(model))


def _with_frequency_penalty(model: object) -> object:
    """Set ``frequency_penalty`` on *model* when the model supports it.

    Providers whose chat models have no such field (Anthropic, Bedrock Converse,
    and the agent-CLI adapter) are returned untouched, so the patch is a no-op
    outside OpenAI-compatible endpoints rather than a source of 400s.
    """
    penalty = resolve_frequency_penalty()
    if penalty is None or not isinstance(model, BaseChatModel):
        return model
    if "frequency_penalty" not in type(model).model_fields:
        return model
    if model.frequency_penalty is not None:  # type: ignore[attr-defined]
        return model  # an explicit upstream/caller value wins
    model.frequency_penalty = penalty  # type: ignore[attr-defined]
    logger.debug("Applied frequency_penalty=%s to %s", penalty, type(model).__name__)
    return model


def apply() -> None:
    # Both LLM entry points live in llm_utils, but llm_analyzer_base binds
    # ``get_chat_model`` by value at import time, so patching llm_utils alone
    # would miss every analyzer. ``chat_completion`` (mcp_tool_poisoning's TP4
    # check) resolves ``get_chat_model`` from llm_utils globals at call time and
    # is therefore covered by the llm_utils patch.
    for module in (llm_utils, llm_base):
        wrap_module_callable(
            module,
            "get_chat_model",
            _with_sampling,
            expected_params=("model",),
        )
