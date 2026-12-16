# SPDX-License-Identifier: Apache-2.0
"""Shared ``is_code_example`` bypass for fork static analyzers.

Upstream checks a finding's context for code-example indicators ("such as", "e.g.", ...) twice:
``static_runner`` drops a markdown/text finding that matches, and
``meta_analyzer._fallback_filtered`` (``--no-llm``, and findings the LLM did not analyze) halves
its confidence. A fork analyzer whose finding contexts start with ``FORK_CONTEXT_PREFIX`` is
exempt from both. For the lure rules the context is the matched line, so the reason is evasion:
an attacker can append "# e.g." or "such as" to the lure line in a non-executable file, and the
drop would hide the finding or the downweight would halve its score points (a lone EXA-LU1
finding scores 11 instead of 22).
"""

from __future__ import annotations

import inspect

from skillspector.nodes.analyzers import common, static_runner

from ._patchlib import PatchDriftError, intercept_module_callable

FORK_CONTEXT_PREFIX = "[exaforce: "


def _code_example_interceptor(original, args: tuple, kwargs: dict) -> object:
    # apply() checked that ``context`` is the first parameter, so no per-call binding.
    context = args[0] if args else kwargs.get("context")
    if isinstance(context, str) and context.startswith(FORK_CONTEXT_PREFIX):
        return False
    return original(*args, **kwargs)


def apply() -> None:
    """Install the bypass (idempotent)."""
    params = list(inspect.signature(static_runner.is_code_example).parameters)
    if params[:1] != ["context"]:
        raise PatchDriftError(
            "static_runner.is_code_example no longer takes `context` first; "
            "upstream changed — update the exaforce patch."
        )
    # static_runner bound its own name at import (``from .common import is_code_example``) and
    # _scan_path calls that module global. meta_analyzer._fallback_filtered imports the name
    # from ``common`` each time it runs, so it sees the patched ``common`` attribute.
    for module in (static_runner, common):
        intercept_module_callable(
            module, "is_code_example", _code_example_interceptor, expected_params=("context",)
        )
