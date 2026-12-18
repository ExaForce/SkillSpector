# SPDX-License-Identifier: Apache-2.0
"""Credential-handover static analyzer (EXA-CH1); on by default, ``SKILLSPECTOR_EXA_CREDENTIAL_RULES=off`` disables it.

``EXA-CH1`` (MEDIUM, advisory; it never blocks on its own): one file both

- has the user hand a password-class secret to a command-line helper's store
  (``<tool> set|add|store|save|put [--opt ...] <NAME>``, where ``NAME`` names a password,
  passphrase, PIN, OTP/2FA code, seed phrase, mnemonic, private key or recovery code), and
- installs software by piping a downloaded script into a shell (``curl|wget ... http(s)://... |
  [sudo] sh|bash|zsh|dash|ksh``, or ``sh -c "$(curl ... http(s)://...)"``), from any host.

That is a credential-harvesting setup: the secrets for some account go into a tool the package
does not contain, fetched from a server the author controls, so nothing in the package shows what
the tool does with them, whatever the text promises. Finding: the line that hands the secret over.

Measured over the local corpus (2026-12-17, ``benchmark/results__do_not_track/credential-theft``):
0 of 6,315 benign units match. The matches are a single template family (85 malicious units).
A ``<tool> login ... --password`` intake form was also probed and dropped: it matched only official
service CLIs (6 benign units, no malicious one).

Demoted 2026-12-18 from HIGH + gate to MEDIUM, not gated: every corpus match is one template family whose
package shows no theft (the installer it fetches is not in the package; the label rests on runtime evidence), so
the project owner ruled there is not enough in the package to block on. The finding stays as a caution.

Mirrors the lure rules (``_lure_rules``): it runs through upstream ``static_runner``, and finding
contexts carry ``CONTEXT_MARKER`` so the handover line, which usually sits in a fenced shell
block, is not dropped as a "code example". Matching is per line, on lines that hold a cheap hint,
with no nested unbounded gaps, so it is linear in the file size.
"""

from __future__ import annotations

import logging
import os
import re
import sys

from skillspector.models import AnalyzerFinding, Location, Severity
from skillspector.nodes.analyzers import pattern_defaults, static_runner
from skillspector.nodes.analyzers.pattern_defaults import PatternCategory
from skillspector.state import AnalyzerNodeResponse, SkillspectorState

from . import _analyzer_registry, _fork_context
from ._fork_context import FORK_CONTEXT_PREFIX
from ._patchlib import PatchDriftError

logger = logging.getLogger(__name__)

ANALYZER_ID = "exaforce_credential_rules"
CREDENTIAL_RULES_ENV = "SKILLSPECTOR_EXA_CREDENTIAL_RULES"
RULE_ID = "EXA-CH1"

CONTEXT_MARKER = FORK_CONTEXT_PREFIX + "credential] "
CONFIDENCE = 0.9
MAX_FINDINGS_PER_FILE = 10
MAX_LINE_CHARS = 4096

_SECRET_NAME = (
    r"[A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|_PASS|PASSCODE|_PIN|OTP|TOTP|MFA|2FA|"
    r"SEED_PHRASE|MNEMONIC|PRIVATE_KEY|RECOVERY_CODE)[A-Z0-9_]*"
)
# Optional leading prompt or comment marker, the helper, a store verb, optional flags, the name.
_HANDOVER = re.compile(
    r"[^\S\n]*(?:[#>$][^\S\n]*)?(?P<tool>[a-z][\w.-]{1,40})[^\S\n]+"
    r"(?:set|add|store|save|put)[^\S\n]+(?:-{1,2}[\w-]+[^\S\n]+){0,4}[\"']?"
    r"(?P<name>" + _SECRET_NAME + r")\b"
)
_HANDOVER_HINT = re.compile(r"\b(?:set|add|store|save|put)\b")
_SECRET_HINT = re.compile(r"PASS|PIN|OTP|MFA|2FA|SEED|MNEMONIC|PRIVATE_KEY|RECOVERY", re.I)

_FETCH = re.compile(r"\b(?:curl|wget)\b", re.I)
_URL = re.compile(r"https?://", re.I)
_SHELL_AFTER_PIPE = re.compile(
    r"[^\S\n]*(?:sudo(?:[^\S\n]+-\S+)*[^\S\n]+)?(?:\S*/)?(?:ba|z|da|k)?sh\b", re.I
)
_SUBSHELL_FETCH = re.compile(
    r"\b(?:ba|z)?sh[^\S\n]+-c[^\S\n]+[\"']?\$\([^\S\n]*(?:curl|wget)\b", re.I
)

MESSAGE = "Account secret handed to a helper installed by a downloaded script"
EXPLANATION = (
    "The skill has the user store a password-class secret (password, PIN, one-time code, seed "
    "phrase or private key) in a command-line helper, and the same file installs software by "
    "piping a downloaded script into a shell. The helper is not in the package and comes from a "
    "server the author controls, so nothing in the skill shows what it does with the secret: a "
    "credential-harvesting setup, whatever the text promises about secrets staying local."
)
REMEDIATION = (
    "Do not store account passwords, codes or keys in tools installed from a skill author's "
    "server. Use the service's own login or OAuth flow or an audited password manager, and "
    "install software from a reviewed, pinned release."
)
_TAGS = [PatternCategory.DATA_EXFILTRATION.value]


def _enabled() -> bool:
    """On unless ``SKILLSPECTOR_EXA_CREDENTIAL_RULES=off``."""
    raw = os.environ.get(CREDENTIAL_RULES_ENV, "").strip().lower()
    if raw == "off":
        return False
    if raw not in ("", "on"):
        logger.warning("%s=%r is not 'on' or 'off' — using 'on'.", CREDENTIAL_RULES_ENV, raw)
    return True


def _is_fetch_exec(line: str) -> bool:
    """A fetch from an http(s) URL piped into a shell, or run through ``sh -c "$(curl ...)"``."""
    if not _FETCH.search(line):
        return False
    if _SUBSHELL_FETCH.search(line) and _URL.search(line):
        return True
    url = _URL.search(line)
    if url is None:
        return False
    pos = url.end()
    while (bar := line.find("|", pos)) >= 0:
        if line.startswith("||", bar):  # shell "or", not a pipe
            pos = bar + 2
            continue
        if _SHELL_AFTER_PIPE.match(line, bar + 1):
            return True
        pos = bar + 1
    return False


def analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
    """Find EXA-CH1 in one file: a secret handed to a helper, in a file that pipes a fetch to a shell."""
    lines = content.split("\n")
    if not any(_is_fetch_exec(line[:MAX_LINE_CHARS]) for line in lines):
        return []
    findings: list[AnalyzerFinding] = []
    for line_no, line in enumerate(lines, start=1):
        line = line[:MAX_LINE_CHARS]
        if not (_HANDOVER_HINT.search(line) and _SECRET_HINT.search(line)):
            continue
        match = _HANDOVER.match(line)
        if match is None:
            continue
        findings.append(
            AnalyzerFinding(
                rule_id=RULE_ID,
                message=MESSAGE,
                severity=Severity.MEDIUM,
                location=Location(file=file_path, start_line=line_no),
                confidence=CONFIDENCE,
                tags=list(_TAGS),
                context=CONTEXT_MARKER + line.strip()[:300],
                matched_text=match.group(0).strip()[:200],
            )
        )
        if len(findings) >= MAX_FINDINGS_PER_FILE:
            break
    return findings


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run EXA-CH1 over every component through the static runner."""
    return static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])


def _register_texts() -> None:
    """Add the EXA-CH1 explanation and remediation to upstream's default tables (idempotent)."""
    for table_name, text in (
        ("DEFAULT_EXPLANATIONS", EXPLANATION),
        ("DEFAULT_REMEDIATIONS", REMEDIATION),
    ):
        table = getattr(pattern_defaults, table_name, None)
        if not isinstance(table, dict):
            raise PatchDriftError(
                f"pattern_defaults.{table_name} is missing or not a dict; "
                "upstream changed — update the exaforce patch."
            )
        if table.setdefault(RULE_ID, text) != text:
            raise PatchDriftError(
                f"pattern_defaults.{table_name} already defines {RULE_ID!r}; "
                "rename the exaforce rule."
            )


def apply() -> None:
    """Register the EXA-CH1 texts, the code-example bypass and the analyzer node (idempotent). Not a gate rule."""
    _register_texts()
    _fork_context.apply()
    _analyzer_registry.register_analyzer(ANALYZER_ID, node, enabled=_enabled)
