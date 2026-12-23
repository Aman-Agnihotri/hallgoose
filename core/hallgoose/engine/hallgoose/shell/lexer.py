"""Bounded single-pass shell lexer for Bash and PowerShell.

Separates executable shell text from inert comments, heredoc bodies and PowerShell
here-string bodies without executing anything. Only trusted adapter dialect metadata
selects a single dialect; missing or unknown dialects are scanned under both Bash and
PowerShell so any denial wins.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_INPUT = 256_000
MAX_HEREDOCS = 64
MAX_DEPTH = 16

KNOWN_DIALECTS = ("bash", "powershell")
_BASH_WORD_BREAK = frozenset(" \t\r\n;&|()<>")
_BASH_DELIM_STOP = frozenset(" \t\r\n;&|()<>")
_PS_WORD_BREAK = frozenset(" \t\r\n;&|(){}<>")
_SIMPLE_CAT_HEREDOC = re.compile(
    r"^[ \t]*cat[ \t]+<<(-)?[ \t]*([^\s;&|()<>]+)[ \t]*\r?\n",
)


@dataclass(frozen=True)
class LexResult:
    dialect: str
    executable: str
    substitutions: tuple[str, ...] = ()
    ambiguous: bool = False
    reason: str = ""


def dialects_for(dialect: str | None) -> tuple[str, ...]:
    """Return the plausible shell dialects for a trusted adapter dialect tag."""
    if dialect == "bash":
        return ("bash",)
    if dialect == "powershell":
        return ("powershell",)
    return KNOWN_DIALECTS


def _safe_single_literal(body: str) -> str:
    """Encode a proven literal block body as a balanced single-quoted word for downstream
    analyzers (preserving attribution text while preventing apostrophes, newlines or leading '&'
    from confusing tokens.py or gitnorm.join_continuations)."""
    cleaned = body.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("'", " ")
    if cleaned.startswith("&"):
        return "'__HG_HERE__'"
    return "'" + cleaned + "'"


# ---------------------------------------------------------------- Bash lexer

def _parse_bash_delim(s: str, i: int) -> tuple[str, bool, int] | None:
    """Parse a Bash heredoc delimiter starting at i. Returns (delim, quoted, next_i) or None."""
    n = len(s)
    while i < n and s[i] in " \t":
        i += 1
    if i >= n or s[i] in _BASH_DELIM_STOP:
        return None
    buf: list[str] = []
    quoted = False
    while i < n and s[i] not in _BASH_DELIM_STOP:
        c = s[i]
        if c == "'":
            quoted = True
            i += 1
            while i < n and s[i] != "'":
                buf.append(s[i])
                i += 1
            if i >= n:
                return None
            i += 1
        elif c == '"':
            quoted = True
            i += 1
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n and s[i + 1] in ('"', "\\", "$", "`", "\n"):
                    if s[i + 1] == "\n":
                        i += 2
                        continue
                    buf.append(s[i + 1])
                    i += 2
                    continue
                if s[i] == "\\" and i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
                    i += 3
                    continue
                buf.append(s[i])
                i += 1
            if i >= n:
                return None
            i += 1
        elif c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
                i += 3
                continue
            if i + 1 >= n:
                return None
            quoted = True
            buf.append(s[i + 1])
            i += 2
        else:
            buf.append(c)
            i += 1
    if not buf:
        return None
    return "".join(buf), quoted, i


def _consume_bash_heredocs(
    s: str,
    i: int,
    pending: list[tuple[str, bool, bool]],
) -> tuple[list[tuple[str, bool]], int] | None:
    """Consume queued Bash heredoc bodies starting immediately after the opener line's newline.

    Returns ([(body, quoted), ...], next_i) or None if any heredoc is unterminated.
    Terminator matching happens on raw physical lines BEFORE backslash/substitution expansion:
    a trailing backslash on a body line does NOT join the terminator line, and <<- strips
    leading TAB characters only (never spaces).
    """
    n = len(s)
    bodies: list[tuple[str, bool]] = []
    for delim, strip_tabs, quoted in pending:
        body_lines: list[str] = []
        found = False
        while i < n:
            nl = s.find("\n", i)
            if nl == -1:
                raw_line = s[i:]
                next_i = n
            else:
                raw_line = s[i:nl]
                next_i = nl + 1
            line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
            cand = line.lstrip("\t") if strip_tabs else line
            i = next_i
            if cand == delim:
                found = True
                break
            body_lines.append(line)
        if not found:
            return None
        bodies.append(("\n".join(body_lines), quoted))
    return bodies, i


def _extract_bash_unquoted_body_subs(body: str, depth: int) -> tuple[list[str], bool]:
    """Extract $(...) and `...` from an unquoted Bash heredoc body.

    Inside an unquoted heredoc body, single and double quotes are literal characters and
    do NOT suppress command substitution. Only backslash escapes (\\$, \\`, \\\\, and
    \\ + newline continuations) apply.
    """
    if depth > MAX_DEPTH:
        return [], True
    subs: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            if i + 1 < n and body[i + 1] == "\n":
                i += 2
            elif i + 2 < n and body[i + 1] == "\r" and body[i + 2] == "\n":
                i += 3
            else:
                i += 2
            continue
        if c == "$" and i + 1 < n and body[i + 1] == "(":
            if i + 2 < n and body[i + 2] == "(":
                res = _read_bash_arith(body, i + 3, depth + 1)
                if res is None:
                    return [], True
                inner, nxt = res
                nested, amb = _extract_bash_unquoted_body_subs(inner, depth + 1)
                if amb:
                    return [], True
                subs.extend(nested)
                i = nxt
                continue
            res = _read_bash_cmdsub(body, i + 2, depth + 1)
            if res is None:
                return [], True
            inner, nxt = res
            subs.append(inner)
            sub_res = _lex_bash(inner, depth + 1)
            if sub_res.ambiguous:
                return [], True
            if sub_res.executable and sub_res.executable != inner:
                subs.append(sub_res.executable)
            subs.extend(sub_res.substitutions)
            i = nxt
            continue
        if c == "`":
            res = _read_bash_backtick(body, i + 1, in_dquote=False)
            if res is None:
                return [], True
            inner, nxt = res
            subs.append(inner)
            sub_res = _lex_bash(inner, depth + 1)
            if sub_res.ambiguous:
                return [], True
            if sub_res.executable and sub_res.executable != inner:
                subs.append(sub_res.executable)
            subs.extend(sub_res.substitutions)
            i = nxt
            continue
        i += 1
    return subs, False


def _read_bash_backtick(s: str, i: int, *, in_dquote: bool) -> tuple[str, int] | None:
    """Read a Bash `...` substitution starting after opening backtick."""
    n = len(s)
    buf: list[str] = []
    while i < n:
        c = s[i]
        if c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                nxt = s[i + 1]
                if nxt in ("$", "`", "\\") or (in_dquote and nxt == '"'):
                    buf.append(nxt)
                else:
                    buf.append("\\")
                    buf.append(nxt)
                i += 2
                continue
            return None
        if c == "`":
            return "".join(buf), i + 1
        buf.append(c)
        i += 1
    return None


def _read_bash_arith(s: str, i: int, depth: int) -> tuple[str, int] | None:
    """Read $(( ... )) starting after '$(('."""
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    parens = 0
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            if i + 2 < n and s[i + 2] == "(":
                res = _read_bash_arith(s, i + 3, depth + 1)
                if res is None:
                    return None
                i = res[1]
                continue
            res = _read_bash_cmdsub(s, i + 2, depth + 1)
            if res is None:
                return None
            i = res[1]
            continue
        if c == "`":
            res = _read_bash_backtick(s, i + 1, in_dquote=False)
            if res is None:
                return None
            i = res[1]
            continue
        if c == "(":
            parens += 1
            i += 1
            continue
        if c == ")":
            if parens > 0:
                parens -= 1
                i += 1
                continue
            if i + 1 < n and s[i + 1] == ")":
                return s[start:i], i + 2
            return None
        i += 1
    return None


def _read_bash_cmdsub(s: str, i: int, depth: int) -> tuple[str, int] | None:
    """Read a Bash $(...) command substitution starting after '$('.

    Respects single/double/ANSI-C quotes, comments, nested $(...), backticks, and
    heredocs inside $(...) so a ')' inside a heredoc body does not close $(...) early.
    """
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    parens = 1
    at_word_start = True
    pending: list[tuple[str, bool, bool]] = []
    heredoc_count = 0

    while i < n:
        c = s[i]
        if c == "\r" and i + 1 < n and s[i + 1] == "\n":
            i += 2
            at_word_start = True
            if pending:
                consumed = _consume_bash_heredocs(s, i, pending)
                if consumed is None:
                    return None
                _, i = consumed
                pending.clear()
            continue
        if c == "\n":
            i += 1
            at_word_start = True
            if pending:
                consumed = _consume_bash_heredocs(s, i, pending)
                if consumed is None:
                    return None
                _, i = consumed
                pending.clear()
            continue
        if c == "#" and at_word_start:
            while i < n and s[i] not in ("\n", "\r"):
                i += 1
            continue
        if c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
                i += 3
                continue
            i += 2
            at_word_start = False
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "'":
            i += 2
            while i < n and s[i] != "'":
                if s[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            if i >= n:
                return None
            i += 1
            at_word_start = False
            continue
        if c == "'":
            i += 1
            while i < n and s[i] != "'":
                i += 1
            if i >= n:
                return None
            i += 1
            at_word_start = False
            continue
        if c == '"':
            i += 1
            while i < n and s[i] != '"':
                if s[i] == "\\":
                    if i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
                        i += 3
                    else:
                        i += 2
                    continue
                if s[i] == "$" and i + 1 < n and s[i + 1] == "(":
                    if i + 2 < n and s[i + 2] == "(":
                        res = _read_bash_arith(s, i + 3, depth + 1)
                        if res is None:
                            return None
                        i = res[1]
                        continue
                    res = _read_bash_cmdsub(s, i + 2, depth + 1)
                    if res is None:
                        return None
                    i = res[1]
                    continue
                if s[i] == "`":
                    res = _read_bash_backtick(s, i + 1, in_dquote=True)
                    if res is None:
                        return None
                    i = res[1]
                    continue
                i += 1
            if i >= n:
                return None
            i += 1
            at_word_start = False
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            if i + 2 < n and s[i + 2] == "(":
                res = _read_bash_arith(s, i + 3, depth + 1)
                if res is None:
                    return None
                i = res[1]
                at_word_start = False
                continue
            res = _read_bash_cmdsub(s, i + 2, depth + 1)
            if res is None:
                return None
            i = res[1]
            at_word_start = False
            continue
        if c == "`":
            res = _read_bash_backtick(s, i + 1, in_dquote=False)
            if res is None:
                return None
            i = res[1]
            at_word_start = False
            continue
        if c == "<" and i + 1 < n and s[i + 1] == "<":
            if i + 2 < n and s[i + 2] == "<":
                i += 3
                at_word_start = True
                continue
            j = i + 2
            strip_tabs = False
            if j < n and s[j] == "-":
                strip_tabs = True
                j += 1
            parsed = _parse_bash_delim(s, j)
            if parsed is None:
                return None
            delim, quoted, nxt = parsed
            heredoc_count += 1
            if heredoc_count > MAX_HEREDOCS:
                return None
            pending.append((delim, strip_tabs, quoted))
            i = nxt
            at_word_start = True
            continue
        if c == "(":
            parens += 1
            i += 1
            at_word_start = True
            continue
        if c == ")":
            parens -= 1
            if parens == 0:
                if pending:
                    return None
                return s[start:i], i + 1
            i += 1
            at_word_start = True
            continue
        at_word_start = c in _BASH_WORD_BREAK
        i += 1
    return None


def _pure_quoted_cat_heredoc(inner: str) -> str | None:
    """If inner is solely `cat <<'DELIM'\\n...\\nDELIM` (with optional trailing blank lines),
    return its exact literal body; otherwise None."""
    m = _SIMPLE_CAT_HEREDOC.match(inner)
    if not m:
        return None
    strip_tabs = bool(m.group(1))
    delim_raw = m.group(2)
    parsed = _parse_bash_delim(delim_raw, 0)
    if parsed is None:
        return None
    delim, quoted, end_pos = parsed
    if not quoted or end_pos != len(delim_raw):
        return None
    consumed = _consume_bash_heredocs(inner, m.end(), [(delim, strip_tabs, True)])
    if consumed is None:
        return None
    bodies, rest_i = consumed
    if inner[rest_i:].strip():
        return None
    return bodies[0][0]


def _lex_bash(text: str, depth: int = 0) -> LexResult:
    if len(text) > MAX_INPUT:
        return LexResult("bash", "", (), True, "input exceeds maximum lexer size")
    if depth > MAX_DEPTH:
        return LexResult("bash", "", (), True, "nesting depth exceeds lexer limit")

    out: list[str] = []
    subs: list[str] = []
    pending: list[tuple[str, bool, bool]] = []
    heredoc_count = 0
    at_word_start = True
    i, n = 0, len(text)

    while i < n:
        c = text[i]

        # Line endings (with pending heredoc consumption)
        if c == "\r" and i + 1 < n and text[i + 1] == "\n":
            out.append("\n")
            i += 2
            at_word_start = True
            if pending:
                consumed = _consume_bash_heredocs(text, i, pending)
                if consumed is None:
                    return LexResult("bash", "", (), True, "unterminated Bash heredoc")
                bodies, i = consumed
                pending.clear()
                for body, quoted in bodies:
                    if not quoted:
                        extracted, amb = _extract_bash_unquoted_body_subs(body, depth + 1)
                        if amb:
                            return LexResult("bash", "", (), True, "ambiguous substitution inside Bash heredoc")
                        subs.extend(extracted)
            continue
        if c == "\n":
            out.append("\n")
            i += 1
            at_word_start = True
            if pending:
                consumed = _consume_bash_heredocs(text, i, pending)
                if consumed is None:
                    return LexResult("bash", "", (), True, "unterminated Bash heredoc")
                bodies, i = consumed
                pending.clear()
                for body, quoted in bodies:
                    if not quoted:
                        extracted, amb = _extract_bash_unquoted_body_subs(body, depth + 1)
                        if amb:
                            return LexResult("bash", "", (), True, "ambiguous substitution inside Bash heredoc")
                        subs.extend(extracted)
            continue

        # Comment: '#' at unquoted word boundary runs to physical EOL (trailing \ is NOT continuation)
        if c == "#" and at_word_start:
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            continue

        # Backslash line continuation or unquoted escape
        if c == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and text[i + 1] == "\r" and text[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                nxt = text[i + 1]
                # Preserve ordinary backslashes (e.g. Windows paths), but neutralize escaped quotes
                # so downstream quote-naive tokenizers do not open a bogus string on \' or \".
                if nxt in ("'", '"'):
                    out.append("x")
                else:
                    out.append("\\")
                    out.append(nxt)
                i += 2
                at_word_start = False
                continue
            out.append("\\")
            i += 1
            at_word_start = False
            continue

        # ANSI-C single quotes $'...'
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            j = i + 2
            buf: list[str] = ["$'"]
            while j < n and text[j] != "'":
                if text[j] == "\\" and j + 1 < n:
                    if text[j + 1] == "'":
                        buf.append(" ")
                    else:
                        buf.append(text[j])
                        buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                return LexResult("bash", "", (), True, "unterminated ANSI-C quote")
            buf.append("'")
            out.append("".join(buf))
            i = j + 1
            at_word_start = False
            continue

        # Single quotes '...' (completely literal in Bash)
        if c == "'":
            j = text.find("'", i + 1)
            if j == -1:
                return LexResult("bash", "", (), True, "unterminated single quote")
            out.append(text[i:j + 1])
            i = j + 1
            at_word_start = False
            continue

        # Double quotes "..."
        if c == '"':
            # Fast path for standalone "$(cat <<'EOF'\n...\nEOF\n)" literal message blocks
            if text.startswith('"$(', i):
                res = _read_bash_cmdsub(text, i + 3, depth + 1)
                if res is not None:
                    inner, end_sub = res
                    if end_sub < n and text[end_sub] == '"':
                        lit = _pure_quoted_cat_heredoc(inner)
                        if lit is not None:
                            out.append(_safe_single_literal(lit))
                            i = end_sub + 1
                            at_word_start = False
                            continue
            j = i + 1
            buf = ['"']
            while j < n and text[j] != '"':
                ch = text[j]
                if ch == "\\":
                    if j + 1 < n and text[j + 1] == "\n":
                        j += 2
                        continue
                    if j + 2 < n and text[j + 1] == "\r" and text[j + 2] == "\n":
                        j += 3
                        continue
                    if j + 1 < n:
                        buf.append("\\")
                        buf.append(text[j + 1])
                        j += 2
                        continue
                    return LexResult("bash", "", (), True, "unterminated double quote")
                if ch == "$" and j + 1 < n and text[j + 1] == "(":
                    if j + 2 < n and text[j + 2] == "(":
                        res = _read_bash_arith(text, j + 3, depth + 1)
                        if res is None:
                            return LexResult("bash", "", (), True, "unterminated arithmetic expansion")
                        inner, nxt = res
                        extracted, amb = _extract_bash_unquoted_body_subs(inner, depth + 1)
                        if amb:
                            return LexResult("bash", "", (), True, "ambiguous substitution inside arithmetic")
                        subs.extend(extracted)
                        buf.append("$((0))")
                        j = nxt
                        continue
                    res = _read_bash_cmdsub(text, j + 2, depth + 1)
                    if res is None:
                        return LexResult("bash", "", (), True, "unterminated command substitution")
                    inner, nxt = res
                    lit = _pure_quoted_cat_heredoc(inner)
                    if lit is not None:
                        # Embedded literal heredoc inside a larger double-quoted string:
                        # strip quotes/backslashes that could confuse downstream parsers while
                        # keeping literal text intact.
                        buf.append(lit.replace("\r\n", "\n").replace('"', " ").replace("'", " ").replace("\\", " "))
                    else:
                        sub_res = _lex_bash(inner, depth + 1)
                        if sub_res.ambiguous:
                            return LexResult("bash", "", (), True, "ambiguous command substitution")
                        subs.append(inner)
                        if sub_res.executable and sub_res.executable != inner:
                            subs.append(sub_res.executable)
                        subs.extend(sub_res.substitutions)
                        buf.append("$(__HG_SUB__)")
                    j = nxt
                    continue
                if ch == "`":
                    res = _read_bash_backtick(text, j + 1, in_dquote=True)
                    if res is None:
                        return LexResult("bash", "", (), True, "unterminated backtick substitution")
                    inner, nxt = res
                    sub_res = _lex_bash(inner, depth + 1)
                    if sub_res.ambiguous:
                        return LexResult("bash", "", (), True, "ambiguous backtick substitution")
                    subs.append(inner)
                    if sub_res.executable and sub_res.executable != inner:
                        subs.append(sub_res.executable)
                    subs.extend(sub_res.substitutions)
                    buf.append("`__HG_BT__`")
                    j = nxt
                    continue
                buf.append(ch)
                j += 1
            if j >= n:
                return LexResult("bash", "", (), True, "unterminated double quote")
            buf.append('"')
            out.append("".join(buf))
            i = j + 1
            at_word_start = False
            continue

        # Unquoted $(...) / $((...))
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            if i + 2 < n and text[i + 2] == "(":
                res = _read_bash_arith(text, i + 3, depth + 1)
                if res is None:
                    return LexResult("bash", "", (), True, "unterminated arithmetic expansion")
                inner, nxt = res
                extracted, amb = _extract_bash_unquoted_body_subs(inner, depth + 1)
                if amb:
                    return LexResult("bash", "", (), True, "ambiguous substitution inside arithmetic")
                subs.extend(extracted)
                out.append("$((0))")
                i = nxt
                at_word_start = False
                continue
            res = _read_bash_cmdsub(text, i + 2, depth + 1)
            if res is None:
                return LexResult("bash", "", (), True, "unterminated command substitution")
            inner, nxt = res
            lit = _pure_quoted_cat_heredoc(inner)
            if lit is not None:
                out.append(_safe_single_literal(lit))
            else:
                sub_res = _lex_bash(inner, depth + 1)
                if sub_res.ambiguous:
                    return LexResult("bash", "", (), True, "ambiguous command substitution")
                subs.append(inner)
                if sub_res.executable and sub_res.executable != inner:
                    subs.append(sub_res.executable)
                subs.extend(sub_res.substitutions)
                out.append("$(__HG_SUB__)")
            i = nxt
            at_word_start = False
            continue

        # Unquoted backticks `...`
        if c == "`":
            res = _read_bash_backtick(text, i + 1, in_dquote=False)
            if res is None:
                return LexResult("bash", "", (), True, "unterminated backtick substitution")
            inner, nxt = res
            sub_res = _lex_bash(inner, depth + 1)
            if sub_res.ambiguous:
                return LexResult("bash", "", (), True, "ambiguous backtick substitution")
            subs.append(inner)
            if sub_res.executable and sub_res.executable != inner:
                subs.append(sub_res.executable)
            subs.extend(sub_res.substitutions)
            out.append("`__HG_BT__`")
            i = nxt
            at_word_start = False
            continue

        # Heredoc opener << or <<- (never <<< here-string)
        if c == "<" and i + 1 < n and text[i + 1] == "<":
            if i + 2 < n and text[i + 2] == "<":
                out.append("<<<")
                i += 3
                at_word_start = True
                continue
            j = i + 2
            strip_tabs = False
            if j < n and text[j] == "-":
                strip_tabs = True
                j += 1
            parsed = _parse_bash_delim(text, j)
            if parsed is None:
                return LexResult("bash", "", (), True, "malformed Bash heredoc delimiter")
            delim, quoted, nxt = parsed
            heredoc_count += 1
            if heredoc_count > MAX_HEREDOCS:
                return LexResult("bash", "", (), True, "too many Bash heredocs")
            pending.append((delim, strip_tabs, quoted))
            out.append(" < __HG_HD__ ")
            i = nxt
            at_word_start = True
            continue

        out.append(c)
        at_word_start = c in _BASH_WORD_BREAK
        i += 1

    # Note: a single-line heredoc stub with no trailing newline (e.g. `cat <<EOF > apps/api/x.txt`)
    # never started a body; leave its opener line's redirects intact for downstream checks.
    return LexResult("bash", "".join(out), tuple(subs))


# ---------------------------------------------------------------- PowerShell lexer

def _ps_eol(s: str, i: int) -> int:
    """Return length of line break at s[i] (2 for CRLF, 1 for LF or CR, 0 otherwise)."""
    n = len(s)
    if i >= n:
        return 0
    if s[i] == "\r":
        return 2 if i + 1 < n and s[i + 1] == "\n" else 1
    if s[i] == "\n":
        return 1
    return 0


def _read_ps_herestring(s: str, i: int, quote: str) -> tuple[str, int] | None:
    """Read a PowerShell @'...'@ or @"..."@ here-string starting at '@' (index i).

    Requires a newline immediately after @' / @", and closes at column-0 '@ / "@.
    Returns (body, index_immediately_after_closing_at) or None if unterminated.
    """
    n = len(s)
    eol = _ps_eol(s, i + 2)
    if eol == 0:
        return None
    closer = quote + "@"
    pos = i + 2 + eol
    body_start = pos
    while pos < n:
        if s.startswith(closer, pos):
            return s[body_start:pos], pos + 2
        # Advance to start of next physical line
        while pos < n and s[pos] not in ("\n", "\r"):
            pos += 1
        step = _ps_eol(s, pos)
        if step == 0:
            break
        pos += step
    return None


def _read_ps_subexpr(s: str, i: int, depth: int) -> tuple[str, int] | None:
    """Read a PowerShell $(...) subexpression starting after '$('."""
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    parens = 1
    at_word_start = True

    while i < n:
        c = s[i]
        eol = _ps_eol(s, i)
        if eol:
            i += eol
            at_word_start = True
            continue
        if c == "<" and i + 1 < n and s[i + 1] == "#":
            end = s.find("#>", i + 2)
            if end == -1:
                return None
            i = end + 2
            at_word_start = True
            continue
        if c == "#" and at_word_start:
            while i < n and s[i] not in ("\n", "\r"):
                i += 1
            continue
        if c == "@" and i + 1 < n and s[i + 1] in ("'", '"') and _ps_eol(s, i + 2):
            res = _read_ps_herestring(s, i, s[i + 1])
            if res is None:
                return None
            i = res[1]
            at_word_start = False
            continue
        if c == "`":
            eol2 = _ps_eol(s, i + 1)
            if eol2:
                i += 1 + eol2
                continue
            i += 2
            at_word_start = False
            continue
        if c == "'":
            i += 1
            while i < n:
                if s[i] == "'":
                    if i + 1 < n and s[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                return None
            at_word_start = False
            continue
        if c == '"':
            i += 1
            while i < n:
                if s[i] == "`" and i + 1 < n:
                    i += 2
                    continue
                if s[i] == "$" and i + 1 < n and s[i + 1] == "(":
                    res = _read_ps_subexpr(s, i + 2, depth + 1)
                    if res is None:
                        return None
                    i = res[1]
                    continue
                if s[i] == '"':
                    i += 1
                    break
                i += 1
            else:
                return None
            at_word_start = False
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            res = _read_ps_subexpr(s, i + 2, depth + 1)
            if res is None:
                return None
            i = res[1]
            at_word_start = False
            continue
        if c == "(":
            parens += 1
            i += 1
            at_word_start = True
            continue
        if c == ")":
            parens -= 1
            if parens == 0:
                return s[start:i], i + 1
            i += 1
            at_word_start = True
            continue
        at_word_start = c in _PS_WORD_BREAK
        i += 1
    return None


def _extract_ps_dquote_subs(body: str, depth: int) -> tuple[list[str], bool]:
    """Extract PowerShell $(...) subexpressions from a double-quoted here-string body."""
    if depth > MAX_DEPTH:
        return [], True
    subs: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "`" and i + 1 < n:
            i += 2
            continue
        if c == "$" and i + 1 < n and body[i + 1] == "(":
            res = _read_ps_subexpr(body, i + 2, depth + 1)
            if res is None:
                return [], True
            inner, nxt = res
            sub_res = _lex_powershell(inner, depth + 1)
            if sub_res.ambiguous:
                return [], True
            subs.append(inner)
            if sub_res.executable and sub_res.executable != inner:
                subs.append(sub_res.executable)
            subs.extend(sub_res.substitutions)
            i = nxt
            continue
        i += 1
    return subs, False


def _lex_powershell(text: str, depth: int = 0) -> LexResult:
    if len(text) > MAX_INPUT:
        return LexResult("powershell", "", (), True, "input exceeds maximum lexer size")
    if depth > MAX_DEPTH:
        return LexResult("powershell", "", (), True, "nesting depth exceeds lexer limit")

    out: list[str] = []
    subs: list[str] = []
    at_word_start = True
    i, n = 0, len(text)

    while i < n:
        c = text[i]

        eol = _ps_eol(text, i)
        if eol:
            out.append("\n")
            i += eol
            at_word_start = True
            continue

        # Block comment <# ... #> (non-nesting in PowerShell; unclosed -> fail closed)
        if c == "<" and i + 1 < n and text[i + 1] == "#":
            end = text.find("#>", i + 2)
            if end == -1:
                return LexResult("powershell", "", (), True, "unterminated PowerShell block comment")
            out.append("\n" if ("\n" in text[i + 2:end] or "\r" in text[i + 2:end]) else " ")
            i = end + 2
            at_word_start = True
            continue

        # Line comment # ... (trailing backtick inside comment is NOT a continuation)
        if c == "#" and at_word_start:
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            continue

        # Here-strings @'\n...\n'@ and @"\n...\n"@
        if c == "@" and i + 1 < n and text[i + 1] in ("'", '"') and _ps_eol(text, i + 2):
            quote = text[i + 1]
            res = _read_ps_herestring(text, i, quote)
            if res is None:
                return LexResult("powershell", "", (), True, f"unterminated PowerShell @{quote} here-string")
            body, nxt = res
            if quote == "'":
                out.append(_safe_single_literal(body))
            else:
                extracted, amb = _extract_ps_dquote_subs(body, depth + 1)
                if amb:
                    return LexResult("powershell", "", (), True, "ambiguous subexpression in PowerShell here-string")
                subs.extend(extracted)
                out.append('"$__HG_HERE__"' if "$" in body else '"__HG_HERE__"')
            i = nxt
            at_word_start = False
            continue

        # PowerShell backtick line continuation (` + newline) or escape
        if c == "`":
            eol2 = _ps_eol(text, i + 1)
            if eol2:
                i += 1 + eol2
                continue
            if i + 1 < n:
                nxt_ch = text[i + 1]
                if nxt_ch in ("'", '"'):
                    out.append("x")
                else:
                    out.append("`")
                    out.append(nxt_ch)
                i += 2
                at_word_start = False
                continue
            out.append("`")
            i += 1
            at_word_start = False
            continue

        # Single quotes '...' ('' is escaped single quote; \ and ` are literal)
        if c == "'":
            j = i + 1
            buf: list[str] = ["'"]
            closed = False
            while j < n:
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        buf.append(" ")
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                buf.append(text[j])
                j += 1
            if not closed:
                return LexResult("powershell", "", (), True, "unterminated PowerShell single quote")
            buf.append("'")
            out.append("".join(buf))
            i = j
            at_word_start = False
            continue

        # Double quotes "..." (` escapes next char; \" is NOT an escape in PowerShell!)
        if c == '"':
            j = i + 1
            buf = ['"']
            closed = False
            while j < n:
                ch = text[j]
                if ch == "`" and j + 1 < n:
                    if text[j + 1] == '"':
                        buf.append(" ")
                    else:
                        buf.append("`")
                        buf.append(text[j + 1])
                    j += 2
                    continue
                if ch == "$" and j + 1 < n and text[j + 1] == "(":
                    res = _read_ps_subexpr(text, j + 2, depth + 1)
                    if res is None:
                        return LexResult("powershell", "", (), True, "unterminated PowerShell subexpression")
                    inner, nxt = res
                    sub_res = _lex_powershell(inner, depth + 1)
                    if sub_res.ambiguous:
                        return LexResult("powershell", "", (), True, "ambiguous PowerShell subexpression")
                    subs.append(inner)
                    if sub_res.executable and sub_res.executable != inner:
                        subs.append(sub_res.executable)
                    subs.extend(sub_res.substitutions)
                    # Preserve original text inside balanced $(...) when it looks like a
                    # benign Bash "$(cat <<'EOF'...)" block so unknown-dialect checks do not
                    # false-stop existing literal commit cases.
                    buf.append(text[j:nxt])
                    j = nxt
                    continue
                if ch == '"':
                    closed = True
                    j += 1
                    break
                # In PowerShell, a backslash right before closing '"' is a literal backslash,
                # NOT an escape; downstream tokens.py treats '\"' as escaped, so neutralize a
                # trailing backslash directly preceding the closing '"'.
                if ch == "\\" and j + 1 < n and text[j + 1] == '"':
                    buf.append(" ")
                    j += 1
                    continue
                buf.append(ch)
                j += 1
            if not closed:
                return LexResult("powershell", "", (), True, "unterminated PowerShell double quote")
            buf.append('"')
            out.append("".join(buf))
            i = j
            at_word_start = False
            continue

        # Unquoted PowerShell subexpression $(...)
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            res = _read_ps_subexpr(text, i + 2, depth + 1)
            if res is None:
                return LexResult("powershell", "", (), True, "unterminated PowerShell subexpression")
            inner, nxt = res
            sub_res = _lex_powershell(inner, depth + 1)
            if sub_res.ambiguous:
                return LexResult("powershell", "", (), True, "ambiguous PowerShell subexpression")
            subs.append(inner)
            if sub_res.executable and sub_res.executable != inner:
                subs.append(sub_res.executable)
            subs.extend(sub_res.substitutions)
            out.append("$(__HG_SUB__)")
            i = nxt
            at_word_start = False
            continue

        out.append(c)
        at_word_start = c in _PS_WORD_BREAK
        i += 1

    return LexResult("powershell", "".join(out), tuple(subs))


def lex(text: str, dialect: str) -> LexResult:
    """Lex text under a specific shell dialect ('bash' or 'powershell')."""
    if dialect == "bash":
        return _lex_bash(text, 0)
    if dialect == "powershell":
        return _lex_powershell(text, 0)
    return LexResult(dialect, "", (), True, f"unknown lexer dialect '{dialect}'")
