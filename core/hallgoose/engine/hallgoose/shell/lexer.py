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
_PS_WORD_BREAK = frozenset(" \t\r\n;&|(){}[],=+-*/%!")
_PS_SQUOTE = frozenset("'\u2018\u2019\u201a\u201b")
_PS_DQUOTE = frozenset('"\u201c\u201d\u201e')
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
        return "' " + cleaned + "'"
    return "'" + cleaned + "'"


def _neutralize_trailing_backslashes(buf: list[str]) -> None:
    """Ensure a double-quoted buffer never ends with '\\' right before the closing '\"',
    preventing downstream quote-desync in tokens._read_quoted / pswrite.tokenize_stmts."""
    idx = len(buf) - 1
    while idx >= 0 and buf[idx].endswith("\\"):
        stripped = buf[idx].rstrip("\\")
        pad = " " * (len(buf[idx]) - len(stripped))
        buf[idx] = stripped + pad
        if stripped:
            break
        idx -= 1


# ---------------------------------------------------------------- Bash lexer

def _peek_bash_cont(s: str, i: int) -> int:
    """Skip zero or more Bash \\<LF> / \\<CRLF> line continuations starting at i."""
    n = len(s)
    while i < n and s[i] == "\\":
        if i + 1 < n and s[i + 1] == "\n":
            i += 2
        elif i + 2 < n and s[i + 1] == "\r" and s[i + 2] == "\n":
            i += 3
        else:
            break
    return i


def _parse_bash_delim(s: str, i: int) -> tuple[str, bool, int] | None:
    """Parse a Bash heredoc delimiter starting at i. Returns (delim, quoted, next_i) or None."""
    n = len(s)
    i = _peek_bash_cont(s, i)
    while i < n and s[i] in " \t":
        i = _peek_bash_cont(s, i + 1)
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
                if s[i] == "\\":
                    j = _peek_bash_cont(s, i)
                    if j != i:
                        i = j
                        continue
                    if i + 1 < n and s[i + 1] in ('"', "\\", "$", "`"):
                        buf.append(s[i + 1])
                        i += 2
                        continue
                buf.append(s[i])
                i += 1
            if i >= n:
                return None
            i += 1
        elif c == "\\":
            j = _peek_bash_cont(s, i)
            if j != i:
                i = j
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
    *,
    opener_crlf: bool,
) -> tuple[list[tuple[str, bool]], int] | None:
    """Consume queued Bash heredoc bodies starting immediately after the opener line's newline.

    Returns ([(body, quoted), ...], next_i) or None if any heredoc is unterminated or has
    mixed LF/CRLF terminator ambiguity (Linux Bash vs Windows igncr disagree on delim\\r\\n
    when the script uses LF). Terminator matching happens on raw physical lines BEFORE
    backslash/substitution expansion, and <<- strips leading TAB characters only (never spaces).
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
            has_cr = raw_line.endswith("\r")
            line = raw_line[:-1] if has_cr else raw_line
            cand = line.lstrip("\t") if strip_tabs else line
            i = next_i
            if cand == delim:
                if has_cr and not opener_crlf:
                    # Mixed LF opener + CRLF terminator: POSIX Bash keeps '\r' so it does
                    # NOT terminate, while Windows igncr strips '\r' and DOES terminate.
                    return None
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
    \\ + newline continuations) apply, including \\<LF> splitting $( or $((.
    """
    if depth > MAX_DEPTH:
        return [], True
    subs: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            j = _peek_bash_cont(body, i)
            if j != i:
                i = j
            else:
                i += 2
            continue
        if c == "$":
            j = _peek_bash_cont(body, i + 1)
            if j < n and body[j] == "(":
                k = _peek_bash_cont(body, j + 1)
                if k < n and body[k] == "(":
                    res = _read_bash_arith(body, k + 1, depth + 1)
                    if res is None:
                        return [], True
                    inner, nxt = res
                    nested, amb = _extract_bash_unquoted_body_subs(inner, depth + 1)
                    if amb:
                        return [], True
                    subs.extend(nested)
                    i = nxt
                    continue
                res = _read_bash_cmdsub(body, j + 1, depth + 1)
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
            j = _peek_bash_cont(s, i)
            if j != i:
                i = j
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


def _read_bash_param_exp(s: str, i: int, depth: int) -> tuple[str, int, list[str]] | None:
    """Read a Bash ${...} parameter expansion starting after '${', respecting nested quotes
    (POSIX allows \"${x:-"..."}\"), $(...), backticks, and nested ${...}."""
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    braces = 1
    subs: list[str] = []
    while i < n:
        c = s[i]
        if c == "\\":
            j = _peek_bash_cont(s, i)
            if j != i:
                i = j
            else:
                i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j == -1:
                return None
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                if s[j] == "\\":
                    k = _peek_bash_cont(s, j)
                    j = k if k != j else j + 2
                    continue
                if s[j] == "$":
                    k = _peek_bash_cont(s, j + 1)
                    if k < n and s[k] == "(":
                        m = _peek_bash_cont(s, k + 1)
                        if m < n and s[m] == "(":
                            res = _read_bash_arith(s, m + 1, depth + 1)
                            if res is None:
                                return None
                            j = res[1]
                            continue
                        res = _read_bash_cmdsub(s, k + 1, depth + 1)
                        if res is None:
                            return None
                        inner, j = res
                        sub_res = _lex_bash(inner, depth + 1)
                        if sub_res.ambiguous:
                            return None
                        subs.append(inner)
                        if sub_res.executable and sub_res.executable != inner:
                            subs.append(sub_res.executable)
                        subs.extend(sub_res.substitutions)
                        continue
                    if k < n and s[k] == "{":
                        res = _read_bash_param_exp(s, k + 1, depth + 1)
                        if res is None:
                            return None
                        _, j, nested_subs = res
                        subs.extend(nested_subs)
                        continue
                if s[j] == "`":
                    res = _read_bash_backtick(s, j + 1, in_dquote=True)
                    if res is None:
                        return None
                    inner, j = res
                    sub_res = _lex_bash(inner, depth + 1)
                    if sub_res.ambiguous:
                        return None
                    subs.append(inner)
                    if sub_res.executable and sub_res.executable != inner:
                        subs.append(sub_res.executable)
                    subs.extend(sub_res.substitutions)
                    continue
                j += 1
            if j >= n:
                return None
            i = j + 1
            continue
        if c == "$":
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "'":
                j = k + 1
                while j < n and s[j] != "'":
                    if s[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    j += 1
                if j >= n:
                    return None
                i = j + 1
                continue
            if k < n and s[k] == "(":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "(":
                    res = _read_bash_arith(s, m + 1, depth + 1)
                    if res is None:
                        return None
                    i = res[1]
                    continue
                res = _read_bash_cmdsub(s, k + 1, depth + 1)
                if res is None:
                    return None
                inner, i = res
                sub_res = _lex_bash(inner, depth + 1)
                if sub_res.ambiguous:
                    return None
                subs.append(inner)
                if sub_res.executable and sub_res.executable != inner:
                    subs.append(sub_res.executable)
                subs.extend(sub_res.substitutions)
                continue
            if k < n and s[k] == "{":
                res = _read_bash_param_exp(s, k + 1, depth + 1)
                if res is None:
                    return None
                _, i, nested_subs = res
                subs.extend(nested_subs)
                continue
        if c == "`":
            res = _read_bash_backtick(s, i + 1, in_dquote=False)
            if res is None:
                return None
            inner, i = res
            sub_res = _lex_bash(inner, depth + 1)
            if sub_res.ambiguous:
                return None
            subs.append(inner)
            if sub_res.executable and sub_res.executable != inner:
                subs.append(sub_res.executable)
            subs.extend(sub_res.substitutions)
            continue
        if c == "{":
            braces += 1
            i += 1
            continue
        if c == "}":
            braces -= 1
            if braces == 0:
                return s[start:i], i + 1, subs
            i += 1
            continue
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
            j = _peek_bash_cont(s, i)
            i = j if j != i else i + 2
            continue
        if c == "$":
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "(":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "(":
                    res = _read_bash_arith(s, m + 1, depth + 1)
                    if res is None:
                        return None
                    i = res[1]
                    continue
                res = _read_bash_cmdsub(s, k + 1, depth + 1)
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
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == ")":
                return s[start:i], k + 1
            return None
        i += 1
    return None


def _read_bash_cmdsub(s: str, i: int, depth: int) -> tuple[str, int] | None:
    """Read a Bash $(...) command substitution starting after '$('.

    Respects single/double/ANSI-C quotes, comments (to LF only), ${...}, case ... esac
    pattern terminators, nested $(...), backticks, \\<LF> continuations, and heredocs
    inside $(...) so a ')' inside a heredoc or case pattern does not close $(...) early.
    """
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    parens = 1
    case_depth = 0
    at_word_start = True
    pending: list[tuple[str, bool, bool]] = []
    heredoc_count = 0

    while i < n:
        c = s[i]
        if c == "\r" and i + 1 < n and s[i + 1] == "\n":
            i += 2
            at_word_start = True
            if pending:
                consumed = _consume_bash_heredocs(s, i, pending, opener_crlf=True)
                if consumed is None:
                    return None
                _, i = consumed
                pending.clear()
            continue
        if c == "\n":
            i += 1
            at_word_start = True
            if pending:
                consumed = _consume_bash_heredocs(s, i, pending, opener_crlf=False)
                if consumed is None:
                    return None
                _, i = consumed
                pending.clear()
            continue
        if c == "#" and at_word_start:
            while i < n and s[i] != "\n":
                i += 1
            continue
        if c == "\\":
            j = _peek_bash_cont(s, i)
            if j != i:
                i = j
                continue
            i += 2
            at_word_start = False
            continue
        if c == "$":
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "'":
                j = k + 1
                while j < n and s[j] != "'":
                    if s[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    j += 1
                if j >= n:
                    return None
                i = j + 1
                at_word_start = False
                continue
            if k < n and s[k] == "{":
                res = _read_bash_param_exp(s, k + 1, depth + 1)
                if res is None:
                    return None
                i = res[1]
                at_word_start = False
                continue
            if k < n and s[k] == "(":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "(":
                    res = _read_bash_arith(s, m + 1, depth + 1)
                    if res is None:
                        return None
                    i = res[1]
                    at_word_start = False
                    continue
                res = _read_bash_cmdsub(s, k + 1, depth + 1)
                if res is None:
                    return None
                i = res[1]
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
                    j = _peek_bash_cont(s, i)
                    i = j if j != i else i + 2
                    continue
                if s[i] == "$":
                    k = _peek_bash_cont(s, i + 1)
                    if k < n and s[k] == "{":
                        res = _read_bash_param_exp(s, k + 1, depth + 1)
                        if res is None:
                            return None
                        i = res[1]
                        continue
                    if k < n and s[k] == "(":
                        m = _peek_bash_cont(s, k + 1)
                        if m < n and s[m] == "(":
                            res = _read_bash_arith(s, m + 1, depth + 1)
                            if res is None:
                                return None
                            i = res[1]
                            continue
                        res = _read_bash_cmdsub(s, k + 1, depth + 1)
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
        if c == "`":
            res = _read_bash_backtick(s, i + 1, in_dquote=False)
            if res is None:
                return None
            i = res[1]
            at_word_start = False
            continue
        if c == "<":
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "<":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "<":
                    i = m + 1
                    at_word_start = True
                    continue
                j = m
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
        if at_word_start and c in ("c", "e"):
            if s.startswith("case", i) and (i + 4 >= n or s[i + 4] in _BASH_WORD_BREAK):
                case_depth += 1
                i += 4
                at_word_start = False
                continue
            if s.startswith("esac", i) and (i + 4 >= n or s[i + 4] in _BASH_WORD_BREAK):
                if case_depth > 0:
                    case_depth -= 1
                i += 4
                at_word_start = False
                continue
        if c == "(":
            parens += 1
            i += 1
            at_word_start = True
            continue
        if c == ")":
            if parens == 1 and case_depth > 0:
                i += 1
                at_word_start = True
                continue
            parens -= 1
            if parens == 0:
                if pending or case_depth > 0:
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
    opener_crlf = inner[:m.end()].endswith("\r\n")
    consumed = _consume_bash_heredocs(inner, m.end(), [(delim, strip_tabs, True)], opener_crlf=opener_crlf)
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
                consumed = _consume_bash_heredocs(text, i, pending, opener_crlf=True)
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
                consumed = _consume_bash_heredocs(text, i, pending, opener_crlf=False)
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

        # Comment: '#' at unquoted word boundary runs strictly to LF (lone \r and trailing \ do NOT end/continue it)
        if c == "#" and at_word_start:
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Backslash line continuation or unquoted escape
        if c == "\\":
            j = _peek_bash_cont(text, i)
            if j != i:
                i = j
                continue
            if i + 1 < n:
                nxt = text[i + 1]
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

        # Unquoted $'...', ${...}, $((...)), $(...) (including \<LF> continuations after $)
        if c == "$":
            k = _peek_bash_cont(text, i + 1)
            if k < n and text[k] == "'":
                j = k + 1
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
            if k < n and text[k] == "{":
                res = _read_bash_param_exp(text, k + 1, depth + 1)
                if res is None:
                    return LexResult("bash", "", (), True, "unterminated parameter expansion")
                inner, nxt, nested_subs = res
                subs.extend(nested_subs)
                if any(ch in inner for ch in ("'", '"', "`", "\n", "\r")) or "$(" in inner:
                    out.append("${__HG_PARAM__}")
                else:
                    out.append("${" + inner + "}")
                i = nxt
                at_word_start = False
                continue
            if k < n and text[k] == "(":
                m = _peek_bash_cont(text, k + 1)
                if m < n and text[m] == "(":
                    res = _read_bash_arith(text, m + 1, depth + 1)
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
                res = _read_bash_cmdsub(text, k + 1, depth + 1)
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
            j = i + 1
            buf = ['"']
            standalone_literal: str | None = None
            while j < n and text[j] != '"':
                ch = text[j]
                if ch == "\\":
                    k = _peek_bash_cont(text, j)
                    if k != j:
                        j = k
                        continue
                    if j + 1 < n:
                        buf.append("\\")
                        buf.append(text[j + 1])
                        j += 2
                        continue
                    return LexResult("bash", "", (), True, "unterminated double quote")
                if ch == "$":
                    k = _peek_bash_cont(text, j + 1)
                    if k < n and text[k] == "{":
                        res = _read_bash_param_exp(text, k + 1, depth + 1)
                        if res is None:
                            return LexResult("bash", "", (), True, "unterminated parameter expansion")
                        inner, nxt, nested_subs = res
                        subs.extend(nested_subs)
                        if any(x in inner for x in ("'", '"', "`", "\n", "\r", "\\")) or "$(" in inner:
                            buf.append("${__HG_PARAM__}")
                        else:
                            buf.append("${" + inner + "}")
                        j = nxt
                        continue
                    if k < n and text[k] == "(":
                        m = _peek_bash_cont(text, k + 1)
                        if m < n and text[m] == "(":
                            res = _read_bash_arith(text, m + 1, depth + 1)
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
                        res = _read_bash_cmdsub(text, k + 1, depth + 1)
                        if res is None:
                            return LexResult("bash", "", (), True, "unterminated command substitution")
                        inner, nxt = res
                        lit = _pure_quoted_cat_heredoc(inner)
                        if lit is not None:
                            if len(buf) == 1 and nxt < n and text[nxt] == '"':
                                standalone_literal = _safe_single_literal(lit)
                                j = nxt
                                break
                            buf.append(lit.replace("\r\n", " ").replace("\n", " ").replace('"', " ").replace("'", " ").replace("\\", " "))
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
            if standalone_literal is not None:
                out.append(standalone_literal)
            else:
                _neutralize_trailing_backslashes(buf)
                buf.append('"')
                out.append("".join(buf))
            i = j + 1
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

        # Heredoc opener << or <<- (never <<< here-string; handles \<LF> splitting < and <)
        if c == "<":
            k = _peek_bash_cont(text, i + 1)
            if k < n and text[k] == "<":
                m = _peek_bash_cont(text, k + 1)
                if m < n and text[m] == "<":
                    out.append("<<<")
                    i = m + 1
                    at_word_start = True
                    continue
                j = m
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

    # Single-line heredoc stub with no trailing newline (e.g. `cat <<EOF > apps/api/x.txt`)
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


def _ps_herestring_opener(s: str, i: int) -> tuple[str, int] | None:
    """If s[i:] starts a PowerShell here-string (@' or @\" or Unicode smart-quote equivalent,
    followed by optional horizontal spaces/tabs and a line break), return (quote_family, body_start)."""
    n = len(s)
    if i + 2 >= n or s[i] != "@":
        return None
    q = s[i + 1]
    if q in _PS_SQUOTE:
        family = "'"
    elif q in _PS_DQUOTE:
        family = '"'
    else:
        return None
    j = i + 2
    while j < n and s[j] in " \t":
        j += 1
    eol = _ps_eol(s, j)
    if eol == 0:
        return None
    return family, j + eol


def _read_ps_herestring(s: str, i: int) -> tuple[str, str, int] | None:
    """Read a PowerShell @'...'@ or @\"...\"@ here-string starting at '@' (index i).

    Permits horizontal spaces/tabs after @'/@\" before newline, supports Unicode smart quotes,
    and closes at column-0 '<quote>@'. Returns (quote_family, body, next_i) or None.
    """
    opened = _ps_herestring_opener(s, i)
    if opened is None:
        return None
    family, pos = opened
    closers = _PS_SQUOTE if family == "'" else _PS_DQUOTE
    n = len(s)
    body_start = pos
    while pos < n:
        if pos + 1 < n and s[pos] in closers and s[pos + 1] == "@":
            return family, s[body_start:pos], pos + 2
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
        if c == "@" and _ps_herestring_opener(s, i) is not None:
            res = _read_ps_herestring(s, i)
            if res is None:
                return None
            i = res[2]
            at_word_start = True
            continue
        if c == "`":
            eol2 = _ps_eol(s, i + 1)
            if eol2:
                i += 1 + eol2
                continue
            i += 2
            at_word_start = False
            continue
        if c in _PS_SQUOTE:
            i += 1
            while i < n:
                if s[i] in _PS_SQUOTE:
                    if i + 1 < n and s[i + 1] in _PS_SQUOTE:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                return None
            at_word_start = True
            continue
        if c in _PS_DQUOTE:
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
                if s[i] in _PS_DQUOTE:
                    i += 1
                    break
                i += 1
            else:
                return None
            at_word_start = True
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


def _extract_ps_dquote_subs(body: str, depth: int) -> tuple[list[str], str, bool]:
    """Extract PowerShell $(...) subexpressions from a double-quoted here-string body
    and build a sanitized double-quoted representation preserving non-subexpr text."""
    if depth > MAX_DEPTH:
        return [], "", True
    subs: list[str] = []
    safe: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "`" and i + 1 < n:
            nxt_c = body[i + 1]
            safe.append(" " if nxt_c in ('"', "\\", "\n", "\r") else nxt_c)
            i += 2
            continue
        if c == "$" and i + 1 < n and body[i + 1] == "(":
            res = _read_ps_subexpr(body, i + 2, depth + 1)
            if res is None:
                return [], "", True
            inner, nxt = res
            sub_res = _lex_powershell(inner, depth + 1)
            if sub_res.ambiguous:
                return [], "", True
            subs.append(inner)
            if sub_res.executable and sub_res.executable != inner:
                subs.append(sub_res.executable)
            subs.extend(sub_res.substitutions)
            safe.append("$(__HG_SUB__)")
            i = nxt
            continue
        if c in ('"', "'", "\\", "\n", "\r") or c in _PS_SQUOTE or c in _PS_DQUOTE:
            safe.append(" ")
        else:
            safe.append(c)
        i += 1
    rendered = "".join(safe)
    if "$" in body and "$" not in rendered:
        rendered = "$" + rendered
    return subs, '"' + rendered + '"', False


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

        # Here-strings @'...'@ / @"..."@ (including optional trailing spaces/tabs and smart quotes)
        if c == "@" and _ps_herestring_opener(text, i) is not None:
            res = _read_ps_herestring(text, i)
            if res is None:
                return LexResult("powershell", "", (), True, "unterminated PowerShell here-string")
            family, body, nxt = res
            if family == "'":
                out.append(_safe_single_literal(body))
            else:
                extracted, rendered, amb = _extract_ps_dquote_subs(body, depth + 1)
                if amb:
                    return LexResult("powershell", "", (), True, "ambiguous subexpression in PowerShell here-string")
                subs.extend(extracted)
                out.append(rendered)
            i = nxt
            at_word_start = True
            continue

        # PowerShell backtick line continuation (` + newline) or escape
        if c == "`":
            eol2 = _ps_eol(text, i + 1)
            if eol2:
                i += 1 + eol2
                continue
            if i + 1 < n:
                nxt_ch = text[i + 1]
                if nxt_ch in _PS_SQUOTE or nxt_ch in _PS_DQUOTE:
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

        # Single quotes '...' (and Unicode smart single quotes; '' is escaped quote)
        if c in _PS_SQUOTE:
            j = i + 1
            buf: list[str] = ["'"]
            closed = False
            while j < n:
                if text[j] in _PS_SQUOTE:
                    if j + 1 < n and text[j + 1] in _PS_SQUOTE:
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
            at_word_start = True
            continue

        # Double quotes "..." (and Unicode smart double quotes; ` escapes next char, \" does NOT)
        if c in _PS_DQUOTE:
            j = i + 1
            buf = ['"']
            closed = False
            standalone_literal: str | None = None
            while j < n:
                ch = text[j]
                if ch == "`" and j + 1 < n:
                    if text[j + 1] in _PS_DQUOTE:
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
                    lit = _pure_quoted_cat_heredoc(inner)
                    if lit is not None and len(buf) == 1 and nxt < n and text[nxt] in _PS_DQUOTE:
                        standalone_literal = _safe_single_literal(lit)
                        closed = True
                        j = nxt + 1
                        break
                    sub_res = _lex_powershell(inner, depth + 1)
                    if sub_res.ambiguous:
                        return LexResult("powershell", "", (), True, "ambiguous PowerShell subexpression")
                    subs.append(inner)
                    if sub_res.executable and sub_res.executable != inner:
                        subs.append(sub_res.executable)
                    subs.extend(sub_res.substitutions)
                    buf.append("$(__HG_SUB__)")
                    j = nxt
                    continue
                if ch in _PS_DQUOTE:
                    closed = True
                    j += 1
                    break
                buf.append(ch)
                j += 1
            if not closed:
                return LexResult("powershell", "", (), True, "unterminated PowerShell double quote")
            if standalone_literal is not None:
                out.append(standalone_literal)
            else:
                _neutralize_trailing_backslashes(buf)
                buf.append('"')
                out.append("".join(buf))
            i = j
            at_word_start = True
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
