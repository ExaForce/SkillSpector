# SPDX-License-Identifier: Apache-2.0
"""On/off environment flags of the cascade patches (SSD-5, its gate, EXA-CH1, the verifier), on by default."""

from __future__ import annotations

import logging
import os

ON = frozenset({"", "on", "true", "1", "yes", "enabled"})
OFF = frozenset({"off", "false", "0", "no", "disabled"})


def flag_enabled(env_var: str, logger: logging.Logger) -> bool:
    """False when *env_var* holds an ``OFF`` value; an unrecognised value is logged and means on."""
    raw = os.environ.get(env_var, "").strip().lower()
    if raw in OFF:
        return False
    if raw not in ON:
        logger.warning("%s=%r is not 'on' or 'off' — using 'on'.", env_var, raw)
    return True
