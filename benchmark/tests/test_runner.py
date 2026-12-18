# SPDX-License-Identifier: Apache-2.0
"""Tests for turning a JSON report into a ScanResult."""

from __future__ import annotations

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
