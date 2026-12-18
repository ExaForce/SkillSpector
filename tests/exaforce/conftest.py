import subprocess
import sys
import textwrap

import pytest


@pytest.fixture
def run_in_subprocess():
    """Run *code* in a fresh interpreter; return stdout, assert clean exit."""

    def _run(code: str) -> str:
        result = subprocess.run(
            [sys.executable, "-c", textwrap.dedent(code)],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    return _run


@pytest.fixture(autouse=True)
def _rearm_verifier_breaker():
    """The verifier's per-process circuit breaker must not leak between tests."""
    from skillspector.exaforce import _verifier

    _verifier.reset_unavailable()
    yield
    _verifier.reset_unavailable()
