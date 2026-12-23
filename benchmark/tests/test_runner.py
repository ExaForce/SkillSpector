# SPDX-License-Identifier: Apache-2.0
"""Tests for turning a JSON report into a ScanResult."""

from __future__ import annotations

import signal
import time

import pytest

from benchmark import runner
from benchmark.models import Unit
from benchmark.runner import _report_to_result

_UNIT = Unit(
    unit_path="Skills/x", category="skill", source_path="/x", display_name="x", is_malicious=True
)


def test_report_to_result_reads_verifier():
    report = {
        "metadata": {
            "exaforce_verifier": {
                "status": "ok",
                "dropped": [{"rule_id": "SSD-1"}, {"rule_id": "A"}],
            }
        }
    }
    res = _report_to_result(_UNIT, report, 1.0)
    assert (res.verifier_status, res.verifier_dropped) == ("ok", 2)


def test_report_to_result_without_verifier_block():
    res = _report_to_result(_UNIT, {"metadata": {}}, 1.0)
    assert (res.verifier_status, res.verifier_dropped) == (None, None)


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="needs SIGALRM")
def test_scan_timeout_survives_except_exception_in_the_scan(monkeypatch):
    """The scanner, the verifier and the OpenAI SDK all catch ``Exception`` around their calls."""

    def scan(unit, use_llm):
        try:
            time.sleep(5)
        except Exception:
            pass
        return {}

    monkeypatch.setattr(runner, "_classify_unit", scan)
    result = runner.scan_worker(_UNIT, {"use_llm": False, "mint_bedrock": False, "timeout": 0.05})
    assert result.scan_status == "timeout"
