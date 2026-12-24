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


def shell_words(cmd: str, *, keep_newlines: bool = False, mark_quoted: bool = False) -> list | None:
    """Words and control operators of a command line. None on a parse error.

    When mark_quoted=True, returns (word, had_quotes) pairs and retains empty quoted
    words so callers can distinguish quoted operators from real ones and never skip
    empty option arguments.
    """
    toks = []
    i, n = 0, len(cmd)
    while i < n:
        if keep_newlines and cmd[i] in "\r\n":
            toks.append(("\n", False) if mark_quoted else "\n")
            i += 1
            continue
        if cmd[i].isspace():
            i += 1
            continue
        if cmd[i:i + 2] in ("&&", "||", "$(", "@("):
            op = cmd[i:i + 2]
            toks.append((op, False) if mark_quoted else op)
            i += 2
            continue
        if cmd[i] == "&" and not cmd.startswith("&>", i):
            toks.append(("&", False) if mark_quoted else "&")
            i += 1
            continue
        if cmd[i] in ";|(){}":
            ch = cmd[i]
            toks.append((ch, False) if mark_quoted else ch)
            i += 1
            continue
        buf: list[str] = []
        had_quotes = False
        while i < n and not cmd[i].isspace() and cmd[i] not in ";|(){}":
            if cmd[i] in ("'", '"'):
                had_quotes = True
                j = _read_quoted(cmd, i + 1, cmd[i], buf)
                if j is None:
                    return None
                i = j
                continue
            if cmd[i] == "&":
                if not buf and cmd.startswith("&>", i):
                    buf.append("&>")
                    i += 2
                    continue
                if buf and buf[-1] in "<>":
                    buf.append("&")
                    i += 1
                    continue
                break
            buf.append(cmd[i])
            i += 1
        if buf or (mark_quoted and had_quotes):
            w = "".join(buf)
            toks.append((w, had_quotes) if mark_quoted else w)
    return toks


# Message checks need the distinction between a quoted operator and a command
# boundary, and between a literal '$MSG' and an expansion. shell_words loses both.
_HEREDOC = re.compile(r'''"\$\(cat[ \t]+<<[ \t]*(['"])([A-Za-z_]\w*)\1[ \t]*\r?\n''')
_BOUNDARY = ";&|(){}\r\n"
BOUNDARY = re.compile("[" + _BOUNDARY + "]")
_REDIRECT = re.compile(r"(?:[0-9]+|[&*])?(?:>>?|<)(?:&[0-9]+)?")


def literal_block(s, i):
    """Recognise only a complete literal argument. Stop at the FIRST terminator."""
    m = _HEREDOC.match(s, i)
    if m:
        start = m.end()
        end = re.search(r"(?m)^" + re.escape(m[2]) + r"\r?$", s[start:])
        if not end:
            return None
        stop = start + end.start()
        tail = re.match(r'\n[ \t]*\)"', s[start + end.end():])
        if not tail:
            return None
        j = start + end.end() + tail.end()
    elif s.startswith(("@'\n", "@'\r\n"), i):
        start = s.index("\n", i) + 1
        end = re.search(r"(?m)^'@", s[start:])
        if not end:
            return None
        stop = start + end.start()
        # The adapters do not guarantee a shell dialect. In Bash the first
        # apostrophe closes the ordinary quote, exposing live operators.
        if "'" in s[start:stop]:
            return None
        j = stop + 2
    else:
        return None
    if j == len(s) or s[j].isspace() or s[j] in _BOUNDARY + "<>":
        return s[start:stop].rstrip("\r\n"), j
    return None


def invocations(s: str, *, allow_blocks=True, hidden=None):
    """Yield argv groups as (value, literal) pairs, excluding redirections.

    Input is the quote-preserving Git normalisation. This pass never replaces
    the independent checks on the original redirections and write targets.
    """
    argv = []
    redirect = False
    i = 0
    while i < len(s):
        if s[i] in _BOUNDARY and not s.startswith("&>", i):
            if argv:
                yield argv
            argv = []
            redirect = False
            i += 1
            continue
        if s[i].isspace():
            i += 1
            continue
        op = _REDIRECT.match(s, i)
        if op:
            # A process substitution supplies a path argument, including
            # when concatenated to --message= or another word.
            if s.startswith(("<(", ">("), i):
                if argv and i and not s[i - 1].isspace():
                    argv[-1] = (argv[-1][0], False)
                else:
                    argv.append(("", False))
            redirect = not re.search(r"&\d+$", op[0])
            i = op.end()
            continue
        block = literal_block(s, i) if allow_blocks else None
        if block:
            value, i = block
            literal = True
        else:
            buf = []
            literal = True
            while i < len(s) and not s[i].isspace() and s[i] not in _BOUNDARY + "<>":
                ch = s[i]
                variable = re.match(r"\$\{[A-Za-z_]\w*\}", s[i:]) if ch == "$" else None
                if variable:
                    literal = False
                    buf.append(variable[0])
                    i += len(variable[0])
                elif ch in "'\"":
                    j = _read_quoted(s, i + 1, ch, buf)
                    if j is None:
                        raise ValueError(PARSE_ERROR)
                    if hidden is not None:
                        # A quote from a comment or heredoc can hide a boundary.
                        # Keep the rest of that command even if an inner quote
                        # appears to close the outer one, as in: git 'commit'.
                        for sep in BOUNDARY.finditer(s, i + 1, j - 1):
                            hidden.append(sep.end())
                    if ch == '"' and re.search(r"[$`]", s[i:j]):
                        literal = False
                    i = j
                else:
                    if ch in "$`*?[\\" or s.startswith(('@"', "@(", "@'\n", "@'\r\n"), i):
                        literal = False
                    buf.append(ch)
                    i += 1
            value = "".join(buf)
        if not redirect:
            argv.append((value, literal))
        if i < len(s) and s[i] in "({" and not literal:
            # An expansion can split the remaining options across groups.
            # Keep an explicit unknown argument even if the partial word
            # was consumed by a non-message option or a redirection.
            argv.append(("$", False))
        redirect = False
    if argv:
        yield argv
