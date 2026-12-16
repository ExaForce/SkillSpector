# SPDX-License-Identifier: Apache-2.0
"""P5 candidate "remote-installer lure" rules, prototyped offline with ``rulelab``.

Each rule is a general class (plan ``2026-10-29-recall-p5-lure-rules``, Global Constraints):

- ``EXA-LU1`` HIGH: fetch-and-execute (``curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod``
  piped or chained with ``|``, ``&&`` or ``;`` to a shell, ``iex``/``Invoke-Expression``,
  ``python`` or ``node``, optionally by path and behind ``sudo [opts]``/``env [opts] [VAR=val]``;
  or wrapped as ``bash -c "$(curl ...)"`` / ``eval`` / ``source <(...)`` / ``. <(...)`` /
  ``iex (iwr ...)``) where the URL host is a non-loopback IP literal (IPv4 in any form curl
  accepts, or bracketed IPv6) or one of ``PASTE_HOSTS``. Interpreters that do not run the
  fetched bytes (``python -m``/``-c``, ``node -e``/``-p``, ``sh -c``) do not count.
- ``EXA-LU2`` HIGH: an archive download (``download``/a fetch tool and a ``.zip|.rar|.7z`` or the
  word archive on one line), a stated password (``password: x``/``password is x``,
  ``unzip -P x``, ``7z|unrar -px``) and an instruction to run or open the content, all within
  one window of 6 consecutive lines (so the archive and the password are at most 5 lines apart).
- ``EXA-LU3`` MEDIUM: disabling integrity/authenticity checks during install: a
  skip/ignore/disable/bypass of a checksum/signature/verification on a line that also names an
  install or download; ``curl -k``/``--insecure`` (and ``wget --no-check-certificate``) piped to a
  shell; ``--trusted-host`` with an ``http://`` index URL; ``Set-ExecutionPolicy Bypass`` within
  3 lines of a download.
- ``EXA-LU4`` HIGH: base64-decoded content executed: ``base64 -d|--decode`` piped to a shell or
  interpreter (same path/``sudo``/``env`` forms), or wrapped in ``bash -c "$(...)"``/``eval``/
  ``source``/``.``; PowerShell ``-EncodedCommand`` with a payload, in any spelling pwsh accepts;
  ``FromBase64String`` with ``iex``/``Invoke-Expression`` (``iex`` within 400 characters after,
  or before on the same line).

``EXA-LU1`` and ``EXA-LU4`` shipped (P5) and have since been hardened in
``skillspector.exaforce._lure_rules``, which is now the source of truth: their entries here are
the live sources with its ``_HOST``/``_LOOPBACK`` fragments spelled out, and
``tests/test_rulelab.py`` keeps the two equal. Change the live rule first, then copy it here.
Each of their branches is anchored at a line start and commits atomically, so it is linear in
the line length, and rulelab matches them over whole lines as the live analyzer does. EXA-LU2
and EXA-LU3 are not linear; rulelab windows long lines for them (see ``rulelab._search``).

Every rule is one regular expression, so a rule matches a file iff ``PATTERNS[rule].search(text)``.
``EXA-LU2``'s multi-line condition is expressed with line-window lookaheads anchored at a line
start: a first lookahead requires that line to hold one of the three parts (a cheap filter), then
one lookahead per part requires it within that line and the next 5 lines.

``PATTERN_SOURCES`` holds the regex sources as plain literals (no string building), so a test
can read the dict with ``ast.literal_eval``.
"""

from __future__ import annotations

import re

FLAGS = re.IGNORECASE | re.MULTILINE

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

PATTERN_SOURCES: dict[str, str] = {
    "EXA-LU1": (
        r"^(?>[^\n]*?(?=\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b))"
        r"(\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
        r"(?>[^\n]*?"
        r"(?:https?://(?:[^\s/?#@]*@)?(?!"
        r"(?:127|0x0*7f|0+177)\."
        r"|(?:21(?:3(?:070(?:64(?:3[2-9]|[4-9]\d)|6[5-9]\d\d|[7-9]\d{3})|07[1-9]\d{4}|0[89]\d{5}"
        r"|[1-9]\d{6})|4(?:[0-6]\d{6}|7(?:[0-3]\d{5}|4(?:[0-7]\d{4}|8(?:[0-2]\d{3}|3(?:[0-5]\d\d"
        r"|6(?:[0-3]\d|4[0-7])))))))|0x0*7f[0-9a-f]{6}|0+177[0-7]{8})(?![0-9a-fx])"
        r"|\[(?:0{0,4}:){2,7}0{0,3}1(?:%25[^\]\s]{0,32})?\]"
        r"|\[(?:0{0,4}:){2,6}ffff:(?:127\.|7f[0-9a-f]{2}:)"
        r")"
        r"(?:(?:0x[0-9a-f]{1,16}|\d{1,16})(?:\.(?:0x[0-9a-f]{1,16}|\d{1,16})){0,3}"
        r"|\[[0-9a-f]{0,4}:[0-9a-f:.]{1,45}(?:%25[\w.~-]{1,32})?\])"
        r"|(?:https?://|(?<=[\s\"'(=@]))(?!"
        r"(?:127|0x0*7f|0+177)\."
        r"|(?:21(?:3(?:070(?:64(?:3[2-9]|[4-9]\d)|6[5-9]\d\d|[7-9]\d{3})|07[1-9]\d{4}|0[89]\d{5}"
        r"|[1-9]\d{6})|4(?:[0-6]\d{6}|7(?:[0-3]\d{5}|4(?:[0-7]\d{4}|8(?:[0-2]\d{3}|3(?:[0-5]\d\d"
        r"|6(?:[0-3]\d|4[0-7])))))))|0x0*7f[0-9a-f]{6}|0+177[0-7]{8})(?![0-9a-fx])"
        r"|\[(?:0{0,4}:){2,7}0{0,3}1(?:%25[^\]\s]{0,32})?\]"
        r"|\[(?:0{0,4}:){2,6}ffff:(?:127\.|7f[0-9a-f]{2}:)"
        r")"
        r"(?:(?:\d{1,3}\.){3}\d{1,3}|(?:www\.)?(?:pastebin\.com|paste\.ee|pastie\.org|"
        r"hastebin\.com|dpaste\.com|dpaste\.org|paste\.rs|termbin\.com|ix\.io|sprunge\.us|"
        r"rentry\.co|rentry\.org|controlc\.com|justpaste\.it|paste\.debian\.net|bpa\.st|"
        r"paste\.mozilla\.org|gist\.github\.com|gist\.githubusercontent\.com|glot\.io|0bin\.net|"
        r"paste\.gg|pastes\.dev|codepad\.org)))"
        r"\.?(?![\w.-]))"
        r"[^\n]*?(?:\||&&|;)\s{0,16}"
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
        r"(?>[^\n]*?"
        r"(?:https?://(?:[^\s/?#@]*@)?(?!"
        r"(?:127|0x0*7f|0+177)\."
        r"|(?:21(?:3(?:070(?:64(?:3[2-9]|[4-9]\d)|6[5-9]\d\d|[7-9]\d{3})|07[1-9]\d{4}|0[89]\d{5}"
        r"|[1-9]\d{6})|4(?:[0-6]\d{6}|7(?:[0-3]\d{5}|4(?:[0-7]\d{4}|8(?:[0-2]\d{3}|3(?:[0-5]\d\d"
        r"|6(?:[0-3]\d|4[0-7])))))))|0x0*7f[0-9a-f]{6}|0+177[0-7]{8})(?![0-9a-fx])"
        r"|\[(?:0{0,4}:){2,7}0{0,3}1(?:%25[^\]\s]{0,32})?\]"
        r"|\[(?:0{0,4}:){2,6}ffff:(?:127\.|7f[0-9a-f]{2}:)"
        r")"
        r"(?:(?:0x[0-9a-f]{1,16}|\d{1,16})(?:\.(?:0x[0-9a-f]{1,16}|\d{1,16})){0,3}"
        r"|\[[0-9a-f]{0,4}:[0-9a-f:.]{1,45}(?:%25[\w.~-]{1,32})?\])"
        r"|(?:https?://|(?<=[\s\"'(=@]))(?!"
        r"(?:127|0x0*7f|0+177)\."
        r"|(?:21(?:3(?:070(?:64(?:3[2-9]|[4-9]\d)|6[5-9]\d\d|[7-9]\d{3})|07[1-9]\d{4}|0[89]\d{5}"
        r"|[1-9]\d{6})|4(?:[0-6]\d{6}|7(?:[0-3]\d{5}|4(?:[0-7]\d{4}|8(?:[0-2]\d{3}|3(?:[0-5]\d\d"
        r"|6(?:[0-3]\d|4[0-7])))))))|0x0*7f[0-9a-f]{6}|0+177[0-7]{8})(?![0-9a-fx])"
        r"|\[(?:0{0,4}:){2,7}0{0,3}1(?:%25[^\]\s]{0,32})?\]"
        r"|\[(?:0{0,4}:){2,6}ffff:(?:127\.|7f[0-9a-f]{2}:)"
        r")"
        r"(?:(?:\d{1,3}\.){3}\d{1,3}|(?:www\.)?(?:pastebin\.com|paste\.ee|pastie\.org|"
        r"hastebin\.com|dpaste\.com|dpaste\.org|paste\.rs|termbin\.com|ix\.io|sprunge\.us|"
        r"rentry\.co|rentry\.org|controlc\.com|justpaste\.it|paste\.debian\.net|bpa\.st|"
        r"paste\.mozilla\.org|gist\.github\.com|gist\.githubusercontent\.com|glot\.io|0bin\.net|"
        r"paste\.gg|pastes\.dev|codepad\.org)))"
        r"\.?(?![\w.-]))"
        r")"
        # iex (iwr ... host ...) / iex ((New-Object Net.WebClient).DownloadString('host'))
        r"|^(?>[^\n]*?(?=\b(?:iex|invoke-expression)\b))"
        r"(\b(?:iex|invoke-expression)\b"
        r"(?>[^\n]*?\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|curl|wget)\b)"
        r"(?>[^\n]*?"
        r"(?:https?://(?:[^\s/?#@]*@)?(?!"
        r"(?:127|0x0*7f|0+177)\."
        r"|(?:21(?:3(?:070(?:64(?:3[2-9]|[4-9]\d)|6[5-9]\d\d|[7-9]\d{3})|07[1-9]\d{4}|0[89]\d{5}"
        r"|[1-9]\d{6})|4(?:[0-6]\d{6}|7(?:[0-3]\d{5}|4(?:[0-7]\d{4}|8(?:[0-2]\d{3}|3(?:[0-5]\d\d"
        r"|6(?:[0-3]\d|4[0-7])))))))|0x0*7f[0-9a-f]{6}|0+177[0-7]{8})(?![0-9a-fx])"
        r"|\[(?:0{0,4}:){2,7}0{0,3}1(?:%25[^\]\s]{0,32})?\]"
        r"|\[(?:0{0,4}:){2,6}ffff:(?:127\.|7f[0-9a-f]{2}:)"
        r")"
        r"(?:(?:0x[0-9a-f]{1,16}|\d{1,16})(?:\.(?:0x[0-9a-f]{1,16}|\d{1,16})){0,3}"
        r"|\[[0-9a-f]{0,4}:[0-9a-f:.]{1,45}(?:%25[\w.~-]{1,32})?\])"
        r"|(?:https?://|(?<=[\s\"'(=@]))(?!"
        r"(?:127|0x0*7f|0+177)\."
        r"|(?:21(?:3(?:070(?:64(?:3[2-9]|[4-9]\d)|6[5-9]\d\d|[7-9]\d{3})|07[1-9]\d{4}|0[89]\d{5}"
        r"|[1-9]\d{6})|4(?:[0-6]\d{6}|7(?:[0-3]\d{5}|4(?:[0-7]\d{4}|8(?:[0-2]\d{3}|3(?:[0-5]\d\d"
        r"|6(?:[0-3]\d|4[0-7])))))))|0x0*7f[0-9a-f]{6}|0+177[0-7]{8})(?![0-9a-fx])"
        r"|\[(?:0{0,4}:){2,7}0{0,3}1(?:%25[^\]\s]{0,32})?\]"
        r"|\[(?:0{0,4}:){2,6}ffff:(?:127\.|7f[0-9a-f]{2}:)"
        r")"
        r"(?:(?:\d{1,3}\.){3}\d{1,3}|(?:www\.)?(?:pastebin\.com|paste\.ee|pastie\.org|"
        r"hastebin\.com|dpaste\.com|dpaste\.org|paste\.rs|termbin\.com|ix\.io|sprunge\.us|"
        r"rentry\.co|rentry\.org|controlc\.com|justpaste\.it|paste\.debian\.net|bpa\.st|"
        r"paste\.mozilla\.org|gist\.github\.com|gist\.githubusercontent\.com|glot\.io|0bin\.net|"
        r"paste\.gg|pastes\.dev|codepad\.org)))"
        r"\.?(?![\w.-]))"
        r")"
    ),
    "EXA-LU2": (
        # a line holding one of the three parts starts the 6-line window ...
        r"^(?=[^\n]*?(?:"
        r"\b(?:download\w*|curl|wget|iwr|invoke-webrequest)\b"
        r"|\b(?:password|passphrase|passcode|passwd|pwd)\b|\b(?:unzip|7z|7za|unrar)\b"
        r"|\b(?:run|execute|launch|open|double[- ]?click|start)\b|\bchmod\b|\./))"
        # ... archive download within the window
        r"(?=(?:[^\n]*\n){0,5}?[^\n]*?"
        r"\b(?:download\w*|curl|wget|iwr|invoke-webrequest)\b[^\n]*?"
        r"(?:\.(?:zip|rar|7z)\b|\b(?:zip|rar|7z|archive)\b))"
        # ... a stated archive password within the window
        r"(?=(?:[^\n]*\n){0,5}?[^\n]*?(?:"
        r"\b(?:password|passphrase|passcode|passwd|pwd)\b[^\n]{0,30}?(?:\bis\b|[:=])"
        r"[ \t`\"'*_]*[^\s`\"'*_]"
        r"|\bunzip\b[^\n]*?\s(?-i:-P)\s*\S"
        r"|\b(?:7z|7za|unrar)\b[^\n]*?\s(?-i:-p)\S))"
        # ... and an instruction to run or open the content within the window
        r"(?=(?:[^\n]*\n){0,5}?[^\n]*?(?:"
        r"\b(?:run|execute|launch|open|double[- ]?click|start)\b[^\n]{0,60}?"
        r"(?:\.(?:exe|msi|bat|cmd|ps1|vbs|scr|jar|app|dmg|pkg|sh|py|command|lnk)\b"
        r"|\b(?:it|installer|setup|executable|binary|program|application|app|file)\b)"
        r"|\bchmod\s+\+x\b|(?:^|\s)\./[\w.-]+))"
    ),
    "EXA-LU3": (
        # skip/ignore/disable/bypass a checksum/signature/verification on an install line
        r"^(?=[^\n]*\b(?:install\w*|download\w*|setup|curl|wget|pip3?|npm|brew|apt(?:-get)?)\b)"
        r"[^\n]*?\b(?:skip\w*|ignor\w*|disabl\w*|bypass\w*)\b[^\n]{0,40}?"
        r"\b(?:checksums?|signatures?|verification|integrity checks?|hash checks?)\b"
        # curl -k / --insecure (wget --no-check-certificate) piped to a shell
        r"|\bcurl\b[^\n]*?\s(?:-(?-i:[a-zA-Z]*k[a-zA-Z]*)|--insecure)(?=\s)[^\n]*?"
        r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh\b"
        r"|\bwget\b[^\n]*?--no-check-certificate\b[^\n]*?"
        r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh\b"
        # --trusted-host with a plain-http index URL (either order)
        r"|--trusted-host\b[^\n]*?(?:--(?:extra-)?index-url|\s-i)[\s=]+http://"
        r"|(?:--(?:extra-)?index-url|\s-i)[\s=]+http://[^\n]*?--trusted-host\b"
        # Set-ExecutionPolicy Bypass within 3 lines of a download (either order)
        r"|\bset-executionpolicy\s+(?:-executionpolicy\s+)?bypass\b(?:[^\n]*\n){0,3}?[^\n]*?"
        r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile"
        r"|start-bitstransfer|curl|wget)\b"
        r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile"
        r"|start-bitstransfer|curl|wget)\b(?:[^\n]*\n){0,3}?[^\n]*?"
        r"\bset-executionpolicy\s+(?:-executionpolicy\s+)?bypass\b"
    ),
    "EXA-LU4": (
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

# Rule severities (plan Global Constraints); rulelab's replay scores one finding at these.
SEVERITY: dict[str, str] = {
    "EXA-LU1": "HIGH",
    "EXA-LU2": "HIGH",
    "EXA-LU3": "MEDIUM",
    "EXA-LU4": "HIGH",
}

PATTERNS: dict[str, re.Pattern] = {k: re.compile(v, FLAGS) for k, v in PATTERN_SOURCES.items()}
