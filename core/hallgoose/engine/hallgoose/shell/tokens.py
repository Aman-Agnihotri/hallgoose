"""Tokenizers shared by the shell analysis.

Both are deliberately small and conservative: they keep Windows backslash
paths (unlike shlex in POSIX mode), and report unbalanced quoting as a parse
error so the caller can fail closed.
"""

from __future__ import annotations

import re

PARSE_ERROR = "__PARSE_ERROR__"
_REDIR = re.compile(r"^([0-6*&]?(?:>>|>\||>))(&[0-9]+)?")


def _read_quoted(s: str, i: int, q: str, buf: list[str]) -> int | None:
    """Reads a quoted run starting after the opening quote; returns the index after it."""
    n = len(s)
    while i < n:
        ch = s[i]
        if q == '"' and ch == "\\" and i + 1 < n and s[i + 1] == '"':
            buf.append('"')
            i += 2
            continue
        if ch == q:
            return i + 1
        buf.append(ch)
        i += 1
    return None


def redirect_targets(cmd: str) -> list[str] | None:
    """Targets of output redirections (bash and PowerShell). None on a parse error.

    Skips fd duplications such as 2>&1. Quoted '>' characters and command
    substitutions are not redirections.
    """
    toks: list[tuple[str, str]] = []
    s = cmd
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
            continue
        if c in ("'", '"'):
            buf: list[str] = []
            j = _read_quoted(s, i + 1, c, buf)
            if j is None:
                return None
            toks.append(("WORD", "".join(buf)))
            i = j
            continue
        m = _REDIR.match(s[i:])
        if m:
            op, dup = m.group(1), m.group(2)
            toks.append(("OP", op + dup) if dup else ("REDIR", op))
            i += len(m.group(0))
            continue
        if s[i:i + 2] in ("&&", "||", "$(", "@("):
            toks.append(("OP", s[i:i + 2]))
            i += 2
            continue
        if c in ";|&(){}<":
            toks.append(("OP", c))
            i += 1
            continue
        buf = []
        while i < n and not s[i].isspace() and s[i] not in ";|&(){}<>":
            if s[i] in ("'", '"'):
                j = _read_quoted(s, i + 1, s[i], buf)
                if j is None:
                    return None
                i = j
                continue
            if s[i] in "0123456*&" and not buf and i + 1 < n and s[i + 1] == ">":
                break
            buf.append(s[i])
            i += 1
        if buf:
            toks.append(("WORD", "".join(buf)))

    out = []
    for idx, (kind, _val) in enumerate(toks):
        if kind != "REDIR" or idx + 1 >= len(toks):
            continue
        nkind, target = toks[idx + 1]
        if nkind == "OP" and target == "&" and idx + 2 < len(toks) and toks[idx + 2][1].isdigit():
            continue
        if target.startswith("&"):
            continue
        out.append(target)
    return out


def shell_words(cmd: str) -> list[str] | None:
    """Words and control operators of a command line. None on a parse error."""
    toks = []
    i, n = 0, len(cmd)
    while i < n:
        if cmd[i].isspace():
            i += 1
            continue
        if cmd[i:i + 2] in ("&&", "||", "$(", "@("):
            toks.append(cmd[i:i + 2])
            i += 2
            continue
        if cmd[i] in ";|(){}":
            toks.append(cmd[i])
            i += 1
            continue
        buf: list[str] = []
        while i < n and not cmd[i].isspace() and cmd[i] not in ";|(){}":
            if cmd[i] in ("'", '"'):
                j = _read_quoted(cmd, i + 1, cmd[i], buf)
                if j is None:
                    return None
                i = j
                continue
            buf.append(cmd[i])
            i += 1
        if buf:
            toks.append("".join(buf))
    return toks
