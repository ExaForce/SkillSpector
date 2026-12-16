# SPDX-License-Identifier: Apache-2.0
"""Remote-installer lure static analyzer (EXA-LU1, EXA-LU4); on by default, ``SKILLSPECTOR_EXA_LURE_RULES=off`` disables it.

Install instructions that hand the agent (or its user) code from an anonymous source:

- ``EXA-LU1`` (HIGH): fetch-and-execute (``curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod``
  piped or chained to a shell, ``iex``/``Invoke-Expression``, ``python`` or ``node``, optionally by
  path and behind ``sudo [opts]``/``env [opts] [VAR=val]``; or wrapped in
  ``bash -c "$(curl ...)"``/``eval``/``source <(...)``/``. <(...)``/``iex (iwr ...)``) where the URL
  host is an IP literal (IPv4 in any form curl accepts, or bracketed IPv6; loopback excluded, user
  info before it allowed) or a public paste/snippet service from ``PASTE_HOSTS``, with or without
  a trailing dot. A vendor's own domain does not match.
- ``EXA-LU4`` (HIGH): base64-decoded content executed (``base64 -d`` piped to a shell or interpreter,
  with the same path/``sudo``/``env`` forms; PowerShell ``-EncodedCommand``, in any spelling pwsh
  accepts, with a payload; ``FromBase64String`` with ``iex``).

Two further candidates (LU2 archive-plus-password, LU3 integrity-check bypass) were prototyped
offline and DROPped by the pre-registered precision bar, so they are not shipped here.

The regex sources are copied verbatim from the offline prototype
(``benchmark/benchmark/lure_candidates.py``); ``benchmark/tests/test_rulelab.py`` compares the two so
they cannot drift. ``src/`` never imports from ``benchmark/``.

The node runs through upstream ``static_runner``. Finding contexts carry ``CONTEXT_MARKER``, which the
shared interceptor installed by ``_fork_context.apply`` exempts from the runner's "looks like a code
example" drop and from the meta-analyzer's matching confidence halving (``--no-llm``, and findings
the LLM did not analyze). The finding context is the matched line only, so fence lines are never
in it; the bypass exists because an attacker can append a code-example indicator (``# e.g.``,
"such as") to the lure line itself in a non-executable file such as ``SKILL.md``, which would
otherwise make ``is_code_example`` drop the finding or halve its score points.

Gaps inside a line are unbounded and every line is matched whole, however long, so padding inside
the command (a long URL, a padded header) cannot split the parts of a lure. Each branch is anchored
at a line start and commits to the first lead token, host and wrapper it meets (see
``PATTERN_SOURCES``), which keeps every pattern linear in the line length; the regex is tried
only on lines holding the rule's hint (``_HINTS``). Worst case about 0.4 s per MB on adversarial
input.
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

ANALYZER_ID = "exaforce_lure_rules"
LURE_RULES_ENV = "SKILLSPECTOR_EXA_LURE_RULES"

# Starts with FORK_CONTEXT_PREFIX so the shared static_runner.is_code_example bypass applies.
CONTEXT_MARKER = FORK_CONTEXT_PREFIX + "lure] "

CONFIDENCE = 0.9
MAX_FINDINGS_PER_RULE = 10  # per file
_FLAGS = re.IGNORECASE | re.MULTILINE
# A finding on a line longer than this gets an excerpt centred on the match, not the line start.
MAX_LINE_CHARS = 4096
# Whitespace runs over 16 chars are collapsed to one space before matching (``_normalize``):
# every pattern accepts a single space wherever it accepts a run.
_WS_RUN = re.compile(r"[^\S\n]{17,}")

# Public, general-purpose paste/snippet services. Never add a host because it appears in the
# dataset. The EXA-LU1 source below spells this list out (escaped) in each of its host groups.
PASTE_HOSTS: tuple[str, ...] = (
    "pastebin.com",  # Pastebin
    "paste.ee",  # Paste.ee
    "pastie.org",  # Pastie
    "hastebin.com",  # Hastebin
    "dpaste.com",  # dpaste.com
    "dpaste.org",  # dpaste.org (the open-source dpaste)
    "paste.rs",  # paste.rs
    "termbin.com",  # termbin, the netcat pastebin
    "ix.io",  # ix.io command-line pastebin
    "sprunge.us",  # sprunge command-line pastebin
    "rentry.co",  # Rentry markdown pastebin
    "rentry.org",  # Rentry (alternate domain)
    "controlc.com",  # ControlC pastebin
    "justpaste.it",  # JustPaste.it
    "paste.debian.net",  # Debian's public pastebin
    "bpa.st",  # bpaste, the Python community pastebin
    "paste.mozilla.org",  # Mozilla's public pastebin
    "gist.github.com",  # GitHub Gist snippets
    "gist.githubusercontent.com",  # GitHub Gist raw content
    "glot.io",  # glot.io code snippets
    "0bin.net",  # 0bin encrypted pastebin
    "paste.gg",  # paste.gg
    "pastes.dev",  # pastes.dev
    "codepad.org",  # codepad
)

# Loopback, in every IP literal form _HOST accepts: a first part of 127 (decimal, hex or octal)
# before a dot (127.0.0.1, 127.1, 0x7f.1, 0177.0.0.1); a whole 32-bit integer in 127.0.0.0/8
# (decimal 2130706432-2147483647, hex 0x7fXXXXXX, octal 0177XXXXXXXX); IPv6 ::1 in any zero
# spelling, or IPv4-mapped 127/8.
_LOOPBACK = (
    r"(?:127|0x0*7f|0+177)\."
    r"|(?:21(?:3(?:070(?:64(?:3[2-9]|[4-9]\d)|6[5-9]\d\d|[7-9]\d{3})|07[1-9]\d{4}|0[89]\d{5}"
    r"|[1-9]\d{6})|4(?:[0-6]\d{6}|7(?:[0-3]\d{5}|4(?:[0-7]\d{4}|8(?:[0-2]\d{3}|3(?:[0-5]\d\d"
    r"|6(?:[0-3]\d|4[0-7])))))))|0x0*7f[0-9a-f]{6}|0+177[0-7]{8})(?![0-9a-fx])"
    r"|\[(?:0{0,4}:){2,7}0{0,3}1(?:%25[^\]\s]{0,32})?\]"
    r"|\[(?:0{0,4}:){2,6}ffff:(?:127\.|7f[0-9a-f]{2}:)"
)

# The URL host of EXA-LU1: the FIRST non-loopback IP literal or paste host after the lead token
# (atomic, see below). A numeric IPv4 in any form curl accepts (integer, hex, octal, 1-4 parts:
# 3405803785, 0xCB007109, 0313.0.0161.011, 203.0.28937) or a bracketed IPv6 literal counts only
# right after a scheme (with optional user info), so a flag value (``--retry 3``) or an @file
# (``-d @1``) is not a host. A dotted-decimal IPv4 or a paste host also counts without a scheme
# (``curl 203.0.113.9/x``), after user info, or quoted. One trailing dot (a fully-qualified name,
# which curl resolves) is allowed. The user info scan stops at the first ``/``, so it is linear.
_HOST = (
    r"(?>[^\n]*?"
    r"(?:https?://(?:[^\s/?#@]*@)?(?!" + _LOOPBACK + r")"
    r"(?:(?:0x[0-9a-f]{1,16}|\d{1,16})(?:\.(?:0x[0-9a-f]{1,16}|\d{1,16})){0,3}"
    r"|\[[0-9a-f]{0,4}:[0-9a-f:.]{1,45}(?:%25[\w.~-]{1,32})?\])"
    r"|(?:https?://|(?<=[\s\"'(=@]))(?!" + _LOOPBACK + r")"
    r"(?:(?:\d{1,3}\.){3}\d{1,3}|(?:www\.)?(?:pastebin\.com|paste\.ee|pastie\.org|"
    r"hastebin\.com|dpaste\.com|dpaste\.org|paste\.rs|termbin\.com|ix\.io|sprunge\.us|"
    r"rentry\.co|rentry\.org|controlc\.com|justpaste\.it|paste\.debian\.net|bpa\.st|"
    r"paste\.mozilla\.org|gist\.github\.com|gist\.githubusercontent\.com|glot\.io|0bin\.net|"
    r"paste\.gg|pastes\.dev|codepad\.org)))"
    r"\.?(?![\w.-]))"
)

# Every top-level branch has the shape ``^(?>[^\n]*?(?=LEAD))(LEAD ...)``: anchored at a line
# start, it commits atomically to the FIRST lead token on the line, and each later step likewise
# commits to the first host / wrapper after it. Gaps inside a line are unbounded, which loses
# nothing: any lead, host or exec that matches after a later token also comes after the first
# one. Commitment stops the engine from retrying later lead tokens, so each branch is one pass
# over the line (linear in its length, however long) and padding inside the command cannot push
# the parts apart. The one capturing group per branch is the reported match (``_core_start``).
PATTERN_SOURCES: dict[str, str] = {
    "EXA-LU1": (
        # fetch ... host ... (| or && or ;) [sudo [opts]] [env [opts] [VAR=val]] [/path/]exec
        r"^(?>[^\n]*?(?=\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b))"
        r"(\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
        + _HOST
        + r"[^\n]*?(?:\||&&|;)\s{0,16}"
        r"(?:(?:/[\w.-]{1,64}){0,16}/)?(?:sudo\s{1,16}(?:-\S{1,32}\s{1,16}(?:(?!-)\S{1,32}\s{1,16})?){0,16})?"
        r"(?:(?:/[\w.-]{1,64}){0,16}/)?(?:env\s{1,16}(?:-\S{1,32}\s{1,16}){0,16}(?:\w{1,64}=\S{0,256}\s{1,16}){0,16})?"
        r"(?:(?:/[\w.-]{1,64}){0,16}/)?"
        r"(?:(?:ba|z|da|k)?sh\b(?!\s+-c\b)|iex\b|invoke-expression\b"
        r"|python[\d.]{0,16}(?![\w.])(?!\s+-[cm]\b)|node(?![\w.-])(?!\s+-[ep]\b)))"
        # sh -c "$(curl ... host ...)" / eval / source / . "$(wget ... host ...)" or <(...); the
        # wrapper is one line (a newline ends the command), so the line it starts on has the hint
        r"|^(?>[^\n]*?(?=(?:\b(?:ba|z|da|k)?sh[^\S\n]{1,16}(?:-\w{1,32}[^\S\n]{1,16}){0,16}"
        r"|\b(?:eval|source)[^\S\n]{1,16}|(?<![^\s;&|(])\.[^\S\n]{1,16})[\"']?(?:\$\(|<\(|`)[^\S\n]{0,16}(?:curl|wget)\b))"
        r"((?:\b(?:ba|z|da|k)?sh[^\S\n]{1,16}(?:-\w{1,32}[^\S\n]{1,16}){0,16}"
        r"|\b(?:eval|source)[^\S\n]{1,16}|(?<![^\s;&|(])\.[^\S\n]{1,16})[\"']?(?:\$\(|<\(|`)[^\S\n]{0,16}(?:curl|wget)\b"
        + _HOST
        + r")"
        # iex (iwr ... host ...) / iex ((New-Object Net.WebClient).DownloadString('host'))
        r"|^(?>[^\n]*?(?=\b(?:iex|invoke-expression)\b))"
        r"(\b(?:iex|invoke-expression)\b"
        r"(?>[^\n]*?\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|curl|wget)\b)"
        + _HOST
        + r")"
    ),
    "EXA-LU4": (
        # base64 -d ... | [sudo [opts]] [env [opts] [VAR=val]] [/path/]shell or interpreter
        r"^(?>[^\n]*?(?=\bbase64\s{1,16}(?:-\w{1,32}\s{1,16}){0,16}?(?:-[a-z]{0,16}d[a-z]{0,16}|--decode)\b))"
        r"(\bbase64\s{1,16}(?:-\w{1,32}\s{1,16}){0,16}?(?:-[a-z]{0,16}d[a-z]{0,16}|--decode)\b"
        r"[^\n]*?\|\s{0,16}"
        r"(?:(?:/[\w.-]{1,64}){0,16}/)?(?:sudo\s{1,16}(?:-\S{1,32}\s{1,16}(?:(?!-)\S{1,32}\s{1,16})?){0,16})?"
        r"(?:(?:/[\w.-]{1,64}){0,16}/)?(?:env\s{1,16}(?:-\S{1,32}\s{1,16}){0,16}(?:\w{1,64}=\S{0,256}\s{1,16}){0,16})?"
        r"(?:(?:/[\w.-]{1,64}){0,16}/)?"
        r"(?:(?:ba|z|da|k)?sh\b(?!\s+-c\b)|python[\d.]{0,16}(?![\w.])(?!\s+-[cm]\b)"
        r"|perl\b(?!\s+-e\b)|node(?![\w.-])(?!\s+-[ep]\b)))"
        # sh -c "$(... base64 -d)" / eval / source / . "$(... base64 -d)" or <(...), on one line
        r"|^(?>[^\n]*?(?=(?:\b(?:ba|z|da|k)?sh[^\S\n]{1,16}(?:-\w{1,32}[^\S\n]{1,16}){0,16}"
        r"|\b(?:eval|source)[^\S\n]{1,16}|(?<![^\s;&|(])\.[^\S\n]{1,16})[\"']?(?:\$\(|<\(|`)))"
        r"((?:\b(?:ba|z|da|k)?sh[^\S\n]{1,16}(?:-\w{1,32}[^\S\n]{1,16}){0,16}"
        r"|\b(?:eval|source)[^\S\n]{1,16}|(?<![^\s;&|(])\.[^\S\n]{1,16})[\"']?(?:\$\(|<\(|`)[^\n]*?"
        r"\bbase64\s{1,16}(?:-\w{1,32}\s{1,16}){0,16}?(?:-[a-z]{0,16}d[a-z]{0,16}|--decode)\b)"
        # PowerShell -EncodedCommand with a payload: any prefix of it (-e, -en, -enc ...) or -ec,
        # behind -, --, / or a Unicode dash (en dash, em dash, horizontal bar), as pwsh accepts
        r"|^(?>[^\n]*?(?=\b(?:powershell|pwsh)(?:\.exe)?\b))"
        r"(\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s(?:[-\u2013-\u2015]{1,2}|/)"
        r"(?:e|ec|en|enc\w{0,16})\s{1,16}"
        r"(?:[a-z0-9+/]{16,64}={0,2}|\$\w{1,64}))"
        # FromBase64String then iex / Invoke-Expression (same line, or within 400 chars after it)
        r"|^(?>[^\n]*?(?=\bfrombase64string\b))"
        r"(\bfrombase64string\b(?:[^\n]*?|[^\n]*\n[\s\S]{0,400}?)\b(?:iex|invoke-expression)\b)"
        r"|^(?>[^\n]*?(?=\b(?:iex|invoke-expression)\b))"
        r"(\b(?:iex|invoke-expression)\b[^\n]*?\bfrombase64string\b)"
    ),
}


SEVERITY: dict[str, Severity] = {"EXA-LU1": Severity.HIGH, "EXA-LU4": Severity.HIGH}

PATTERNS: dict[str, re.Pattern[str]] = {
    k: re.compile(v, _FLAGS) for k, v in PATTERN_SOURCES.items()
}

_TAGS = [PatternCategory.SUPPLY_CHAIN.value]

MESSAGES: dict[str, str] = {
    "EXA-LU1": "Fetch-and-execute from an IP address or paste service",
    "EXA-LU4": "Base64-decoded content is executed",
}

EXPLANATIONS: dict[str, str] = {
    "EXA-LU1": (
        "An install step downloads a script from a raw IP address or an anonymous paste service "
        "and runs it directly. The content is unreviewed, can change at any time, and is not "
        "tied to a vendor domain, which is how remote-installer lures deliver their payload."
    ),
    "EXA-LU4": (
        "An instruction decodes base64 content and executes it. Encoding hides the command from "
        "reviewers, so the real action is not visible in the skill."
    ),
}

REMEDIATIONS: dict[str, str] = {
    "EXA-LU1": (
        "Do not pipe downloaded content into a shell. Install from the vendor's documented "
        "package or release, pin and verify a checksum, and never fetch from a bare IP or a paste site."
    ),
    "EXA-LU4": (
        "Replace the encoded command with the plain command, and review what it does before "
        "running it. Do not execute decoded content."
    ),
}


def _enabled() -> bool:
    """On unless ``SKILLSPECTOR_EXA_LURE_RULES=off`` (default-on since P5 acceptance)."""
    raw = os.environ.get(LURE_RULES_ENV, "").strip().lower()
    if raw == "off":
        return False
    if raw not in ("", "on"):
        logger.warning("%s=%r is not 'on' or 'off' — using 'on'.", LURE_RULES_ENV, raw)
    return True


# Cheap necessary conditions, each true on the line where any match of the rule starts: every
# EXA-LU1 branch holds a fetch token (curl, wget, iwr, irm, Invoke-WebRequest/-RestMethod,
# DownloadString), and every EXA-LU4 branch holds "base64" (FromBase64String included),
# "powershell" or "pwsh". A line or window without the hint cannot start a match, so the regex is
# not tried there; most lines hold neither. (Fetch tokens, not hosts, for EXA-LU1: the 24-host
# case-insensitive alternation costs more to search for than the rule itself.)
_HINTS: dict[str, re.Pattern[str]] = {
    "EXA-LU1": re.compile(r"curl|wget|iwr|irm|invoke-|downloadstring", _FLAGS),
    "EXA-LU4": re.compile(r"base64|powershell|pwsh", _FLAGS),
}


def _normalize(content: str) -> str:
    """Collapse whitespace runs over 16 chars (newlines kept, so line numbers hold)."""
    return _WS_RUN.sub(" ", content)


def _core_start(m: re.Match[str]) -> int:
    """Start of the reported match: the branch's capturing group, not the anchored line prefix."""
    return m.start(m.lastindex or 0)


def _hinted_line_matches(rule_id: str, pattern: re.Pattern[str], text: str):
    """``pattern.finditer(text)``, but tried only at the starts of lines that hold the rule's hint.

    Every branch is anchored at a line start and its match starts on a line holding the hint, so
    this finds the same matches; it just skips the per-line scan on every other line.
    """
    hint, pos, resume, size = _HINTS[rule_id], 0, 0, len(text)
    while (h := hint.search(text, pos)) is not None:
        line_start = text.rfind("\n", 0, h.start()) + 1
        line_end = text.find("\n", h.start())
        pos = size if line_end < 0 else line_end + 1
        if line_start < resume:
            continue  # inside the previous match, which may span lines: finditer skips it too
        if (m := pattern.match(text, line_start)) is not None:
            yield m
            resume = m.end()
            pos = max(pos, resume)


def analyze(content: str, file_path: str, file_type: str) -> list[AnalyzerFinding]:
    """Find remote-installer lures (EXA-LU1, EXA-LU4) in one file.

    Every line is matched whole, however long. Offsets are into the normalized text, which keeps
    every newline, so line numbers are exact.
    """
    findings: list[AnalyzerFinding] = []
    content = _normalize(content)
    for rule_id, pattern in PATTERNS.items():
        for count, match in enumerate(_hinted_line_matches(rule_id, pattern, content)):
            if count >= MAX_FINDINGS_PER_RULE:
                break
            start = _core_start(match)
            line_no = content.count("\n", 0, start) + 1
            line_start = content.rfind("\n", 0, start) + 1
            line_end = content.find("\n", start)
            line = content[line_start : line_end if line_end >= 0 else len(content)]
            if len(line) > MAX_LINE_CHARS:  # centre the excerpt on the match
                at = start - line_start
                line = line[max(0, at - 100) : at + 200]
            findings.append(
                AnalyzerFinding(
                    rule_id=rule_id,
                    message=MESSAGES[rule_id],
                    severity=SEVERITY[rule_id],
                    location=Location(file=file_path, start_line=line_no),
                    confidence=CONFIDENCE,
                    tags=list(_TAGS),
                    context=CONTEXT_MARKER + line.strip()[:300],
                    matched_text=match.group(match.lastindex or 0)[:200],
                )
            )
    return findings


def node(state: SkillspectorState) -> AnalyzerNodeResponse:
    """Run the lure rules over every component through the static runner."""
    return static_runner.run_static_patterns_with_ledger(state, [sys.modules[__name__]])


def _register_texts() -> None:
    """Add EXA-LU explanations/remediations to upstream's default tables (idempotent)."""
    for table_name, texts in (
        ("DEFAULT_EXPLANATIONS", EXPLANATIONS),
        ("DEFAULT_REMEDIATIONS", REMEDIATIONS),
    ):
        table = getattr(pattern_defaults, table_name, None)
        if not isinstance(table, dict):
            raise PatchDriftError(
                f"pattern_defaults.{table_name} is missing or not a dict; "
                "upstream changed — update the exaforce patch."
            )
        for rule_id, text in texts.items():
            if table.setdefault(rule_id, text) != text:
                raise PatchDriftError(
                    f"pattern_defaults.{table_name} already defines {rule_id!r}; "
                    "rename the exaforce rule."
                )


def apply() -> None:
    """Register the EXA-LU texts, the code-example bypass and the lure analyzer node (idempotent)."""
    _register_texts()
    _fork_context.apply()
    _analyzer_registry.register_analyzer(ANALYZER_ID, node, enabled=_enabled)
