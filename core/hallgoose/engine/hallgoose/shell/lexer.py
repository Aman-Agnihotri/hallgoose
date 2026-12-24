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
MAX_SUBS = 256

KNOWN_DIALECTS = ("bash", "powershell")
# Note: lone CR (\r) is NOT a word break in Bash (only \r\n is handled explicitly as EOL).
_BASH_WORD_BREAK = frozenset(" \t\n;&|()<>")
_BASH_DELIM_STOP = frozenset(" \t\n;&|()<>")
_BASH_CMD_PREFIX_KW = frozenset(("if", "then", "else", "elif", "while", "until", "do", "!", "time", "coproc", "function"))
_PS_WORD_BREAK = frozenset(" \t\r\n;&|(){}")
_PS_SQUOTE = frozenset("'\u2018\u2019\u201a\u201b")
_PS_DQUOTE = frozenset('"\u201c\u201d\u201e')
_PS_DANGEROUS_TAIL = _PS_SQUOTE | _PS_DQUOTE | frozenset("`")
_PS_BARE_WORD_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9_:/.-]*$")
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
    midword_count: int = 0
    midword_dangerous: bool = False
    midword_non_bare: bool = False
    syntax_error: bool = False
    error_pos: int = -1


def dialects_for(dialect: str | None) -> tuple[str, ...]:
    """Return the plausible shell dialects for a trusted adapter dialect tag."""
    if dialect == "bash":
        return ("bash",)
    if dialect == "powershell":
        return ("powershell",)
    return KNOWN_DIALECTS


def lex_views(text: str, dialect: str | None) -> list[LexResult]:
    """Return all conservative lexer views for a trusted adapter dialect tag.

    In PowerShell, an unquoted mid-word '#' or '<#' can either be a literal character
    (argument mode: `Write-Output a=# ; Set-Content .env x`) or start a comment
    (expression mode: `$x# it's`, `.5# it's`, `1<# it's #>`). Rather than guessing the
    mode and risking a false relaxation:
      1. Emit the literal mid-word view (strip_midword_hash=False).
      2. If any unquoted mid-word '#' / '<#' appeared, also emit the comment-stripping
         view (strip_midword_hash=True).
      3. If >= 2 unquoted mid-word '#' / '<#' appeared with quotes or separators on the
         same line (mixed expression + command mode ambiguity), also emit a fail-closed
         ambiguous view (concrete mandatory hits from views 1/2 still take priority).
    """
    views: list[LexResult] = []
    for d in dialects_for(dialect):
        lx = lex(text, d)
        views.append(lx)
        if d == "powershell" and lx.midword_count >= 1:
            lx2 = lex(text, "powershell", strip_midword_hash=True)
            views.append(lx2)
            if (
                (lx.midword_count >= 2 and lx.midword_dangerous and lx.midword_non_bare)
                or (lx2.midword_count >= 2 and lx2.midword_dangerous and lx2.midword_non_bare)
            ):
                views.append(LexResult("powershell", "", (), True, "mixed PowerShell mid-word comment ambiguity"))
    return views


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


def _read_bash_ident_cont(s: str, i: int) -> tuple[str, int]:
    """Read an identifier word (including '!') across Bash \\<LF> continuations."""
    n = len(s)
    chars: list[str] = []
    j = i
    while j < n:
        j = _peek_bash_cont(s, j)
        if j >= n:
            break
        ch = s[j]
        if ch.isalnum() or ch in "_!":
            chars.append(ch)
            j += 1
        else:
            break
    return "".join(chars), j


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
        if c == "\r" and i + 1 < n and s[i + 1] == "\n":
            break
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
    """Consume queued Bash heredoc bodies starting immediately after the opener line's newline."""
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
                if has_cr != opener_crlf and not (opener_crlf and nl == -1):
                    return None
                found = True
                break
            body_lines.append(line)
        if not found:
            return None
        bodies.append(("\n".join(body_lines), quoted))
    return bodies, i


def _append_bash_sub(subs: list[str], inner: str, depth: int) -> str:
    """Lex a Bash substitution body and append it (and its nested subs) to subs.
    Returns 'ok', 'syntax' (real syntax error inside sub), or 'limit' (bounds/heredoc)."""
    sub_res = _lex_bash(inner, depth)
    if sub_res.ambiguous:
        return "syntax" if sub_res.syntax_error else "limit"
    subs.append(inner)
    if sub_res.executable and sub_res.executable != inner:
        subs.append(sub_res.executable)
    subs.extend(sub_res.substitutions)
    return "ok" if len(subs) <= MAX_SUBS else "limit"


def _extract_bash_unquoted_body_subs(body: str, depth: int) -> tuple[list[str], bool]:
    """Extract $(...), $((...)), ${...}, and `...` from an unquoted Bash heredoc body.

    Inside an unquoted heredoc body, single and double quotes are literal characters and
    do NOT suppress command substitution or parameter-expansion closing braces.
    """
    if depth > MAX_DEPTH:
        return [], True
    subs: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            j = _peek_bash_cont(body, i)
            i = j if j != i else i + 2
            continue
        if c == "$":
            j = _peek_bash_cont(body, i + 1)
            if j < n and body[j] == "$":
                i = j + 1
                continue
            if j < n and body[j] == "{":
                res = _read_bash_param_exp(body, j + 1, depth + 1, in_heredoc=True)
                if res is None:
                    return [], True
                _, i, nested_subs = res
                subs.extend(nested_subs)
                if len(subs) > MAX_SUBS:
                    return [], True
                continue
            if j < n and body[j] == "[":
                res = _read_bash_arith(body, j + 1, depth + 1, in_heredoc=True, bracket=True)
                if res is None:
                    return [], True
                _, i, arith_subs = res
                subs.extend(arith_subs)
                if len(subs) > MAX_SUBS:
                    return [], True
                continue
            if j < n and body[j] == "(":
                k = _peek_bash_cont(body, j + 1)
                if k < n and body[k] == "(":
                    res = _read_bash_arith(body, k + 1, depth + 1, in_heredoc=True)
                    if res is None:
                        return [], True
                    _, i, arith_subs = res
                    subs.extend(arith_subs)
                    if len(subs) > MAX_SUBS:
                        return [], True
                    continue
                res = _read_bash_cmdsub(body, j + 1, depth + 1)
                if res is None:
                    return [], True
                inner, i = res
                if _append_bash_sub(subs, inner, depth + 1) != "ok":
                    return [], True
                continue
        if c == "`":
            res = _read_bash_backtick(body, i + 1, in_dquote=False)
            if res is None:
                return [], True
            inner, i = res
            if _append_bash_sub(subs, inner, depth + 1) != "ok":
                return [], True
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


def _scan_bash_dquote_embedded(s: str, i: int, depth: int, subs: list[str] | None) -> int | None:
    """Scan a Bash double-quoted string starting at i (after opening '\"'). When subs is
    not None, collects nested $(...), $((...)), ${...}, and `...` into subs."""
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    j = i
    while j < n and s[j] != '"':
        if s[j] == "\\":
            k = _peek_bash_cont(s, j)
            j = k if k != j else j + 2
            continue
        if s[j] == "$":
            k = _peek_bash_cont(s, j + 1)
            if k < n and s[k] == "$":
                j = k + 1
                continue
            if k < n and s[k] == "[":
                res = _read_bash_arith(s, k + 1, depth + 1, in_dquote=True, collect=subs is not None, bracket=True)
                if res is None:
                    return None
                _, j, arith_subs = res
                if subs is not None:
                    subs.extend(arith_subs)
                    if len(subs) > MAX_SUBS:
                        return None
                continue
            if k < n and s[k] == "(":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "(":
                    res = _read_bash_arith(s, m + 1, depth + 1, in_dquote=True, collect=subs is not None)
                    if res is None:
                        return None
                    _, j, arith_subs = res
                    if subs is not None:
                        subs.extend(arith_subs)
                        if len(subs) > MAX_SUBS:
                            return None
                    continue
                res = _read_bash_cmdsub(s, k + 1, depth + 1)
                if res is None:
                    return None
                inner, j = res
                if subs is not None and _append_bash_sub(subs, inner, depth + 1) != "ok":
                    return None
                continue
            if k < n and s[k] == "{":
                res = _read_bash_param_exp(s, k + 1, depth + 1, in_dquote=True, collect=subs is not None)
                if res is None:
                    return None
                _, j, nested_subs = res
                if subs is not None:
                    subs.extend(nested_subs)
                    if len(subs) > MAX_SUBS:
                        return None
                continue
        if s[j] == "`":
            res = _read_bash_backtick(s, j + 1, in_dquote=True)
            if res is None:
                return None
            inner, j = res
            if subs is not None and _append_bash_sub(subs, inner, depth + 1) != "ok":
                return None
            continue
        j += 1
    if j >= n:
        return None
    return j + 1


def _read_bash_param_exp(
    s: str,
    i: int,
    depth: int,
    *,
    in_dquote: bool = False,
    in_heredoc: bool = False,
    collect: bool = True,
) -> tuple[str, int, list[str]] | None:
    """Read a Bash ${...} parameter expansion starting after '${'.

    Follows POSIX/Bash quoting rules:
    - Unquoted context (in_dquote=False, in_heredoc=False): '...', $'...', and "..." quote '}'.
    - Inside double quotes (in_dquote=True): nested "..." quotes '}', while ' and $' are literal!
    - Inside unquoted heredoc (in_heredoc=True): neither ', $', nor " quote '}'.
    """
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    subs: list[str] = []
    while i < n:
        c = s[i]
        if c == "\\":
            j = _peek_bash_cont(s, i)
            i = j if j != i else i + 2
            continue
        if c == "'" and not in_dquote and not in_heredoc:
            j = s.find("'", i + 1)
            if j == -1:
                return None
            i = j + 1
            continue
        if c == '"' and not in_heredoc:
            nxt = _scan_bash_dquote_embedded(s, i + 1, depth + 1, subs if collect else None)
            if nxt is None:
                return None
            i = nxt
            continue
        if c == "$":
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "$":
                i = k + 1
                continue
            if k < n and s[k] == "'" and not in_dquote and not in_heredoc:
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
            if k < n and s[k] == "[":
                res = _read_bash_arith(
                    s, k + 1, depth + 1,
                    in_dquote=in_dquote, in_heredoc=in_heredoc, collect=collect, bracket=True,
                )
                if res is None:
                    return None
                _, i, arith_subs = res
                if collect:
                    subs.extend(arith_subs)
                    if len(subs) > MAX_SUBS:
                        return None
                continue
            if k < n and s[k] == "(":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "(":
                    res = _read_bash_arith(
                        s, m + 1, depth + 1,
                        in_dquote=in_dquote, in_heredoc=in_heredoc, collect=collect,
                    )
                    if res is None:
                        return None
                    _, i, arith_subs = res
                    if collect:
                        subs.extend(arith_subs)
                        if len(subs) > MAX_SUBS:
                            return None
                    continue
                res = _read_bash_cmdsub(s, k + 1, depth + 1)
                if res is None:
                    return None
                inner, i = res
                if collect and _append_bash_sub(subs, inner, depth + 1) != "ok":
                    return None
                continue
            if k < n and s[k] == "{":
                res = _read_bash_param_exp(
                    s, k + 1, depth + 1,
                    in_dquote=in_dquote, in_heredoc=in_heredoc, collect=collect,
                )
                if res is None:
                    return None
                _, i, nested_subs = res
                if collect:
                    subs.extend(nested_subs)
                    if len(subs) > MAX_SUBS:
                        return None
                continue
        if c == "`":
            res = _read_bash_backtick(s, i + 1, in_dquote=in_dquote)
            if res is None:
                return None
            inner, i = res
            if collect and _append_bash_sub(subs, inner, depth + 1) != "ok":
                return None
            continue
        if c == "}":
            return s[start:i], i + 1, subs
        i += 1
    return None


def _read_bash_arith(
    s: str,
    i: int,
    depth: int,
    *,
    in_dquote: bool = False,
    in_heredoc: bool = False,
    collect: bool = True,
    bracket: bool = False,
) -> tuple[str, int, list[str]] | None:
    """Read $(( ... )) / (( ... )) (bracket=False) or $[ ... ] (bracket=True), respecting
    ${...}, quotes, nested arithmetic, $(...), and backticks so delimiters inside expansions
    or quotes cannot close the arithmetic block early."""
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    parens = 0
    brackets = 0
    subs: list[str] = []
    while i < n:
        c = s[i]
        if c == "\\":
            j = _peek_bash_cont(s, i)
            i = j if j != i else i + 2
            continue
        if c == "'" and not in_dquote and not in_heredoc:
            j = s.find("'", i + 1)
            if j == -1:
                return None
            i = j + 1
            continue
        if c == '"' and not in_heredoc:
            nxt = _scan_bash_dquote_embedded(s, i + 1, depth + 1, subs if collect else None)
            if nxt is None:
                return None
            i = nxt
            continue
        if c == "$":
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "$":
                i = k + 1
                continue
            if k < n and s[k] == "'" and not in_dquote and not in_heredoc:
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
            if k < n and s[k] == "{":
                res = _read_bash_param_exp(
                    s, k + 1, depth + 1,
                    in_dquote=in_dquote, in_heredoc=in_heredoc, collect=collect,
                )
                if res is None:
                    return None
                _, i, nested_subs = res
                if collect:
                    subs.extend(nested_subs)
                    if len(subs) > MAX_SUBS:
                        return None
                continue
            if k < n and s[k] == "[":
                res = _read_bash_arith(
                    s, k + 1, depth + 1,
                    in_dquote=in_dquote, in_heredoc=in_heredoc, collect=collect, bracket=True,
                )
                if res is None:
                    return None
                _, i, nested_subs = res
                if collect:
                    subs.extend(nested_subs)
                    if len(subs) > MAX_SUBS:
                        return None
                continue
            if k < n and s[k] == "(":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "(":
                    res = _read_bash_arith(
                        s, m + 1, depth + 1,
                        in_dquote=in_dquote, in_heredoc=in_heredoc, collect=collect,
                    )
                    if res is None:
                        return None
                    _, i, nested_subs = res
                    if collect:
                        subs.extend(nested_subs)
                        if len(subs) > MAX_SUBS:
                            return None
                    continue
                res = _read_bash_cmdsub(s, k + 1, depth + 1)
                if res is None:
                    return None
                inner, i = res
                if collect and _append_bash_sub(subs, inner, depth + 1) != "ok":
                    return None
                continue
        if c == "`":
            res = _read_bash_backtick(s, i + 1, in_dquote=in_dquote)
            if res is None:
                return None
            inner, i = res
            if collect and _append_bash_sub(subs, inner, depth + 1) != "ok":
                return None
            continue
        if bracket:
            if c == "[":
                brackets += 1
                i += 1
                continue
            if c == "]":
                if brackets > 0:
                    brackets -= 1
                    i += 1
                    continue
                return s[start:i], i + 1, subs
        else:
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
                    return s[start:i], k + 1, subs
                return None
        i += 1
    return None


def _read_bash_cmdsub(s: str, i: int, depth: int) -> tuple[str, int] | None:
    """Read a Bash $(...) command substitution starting after '$('.

    Respects single/double/ANSI-C quotes, comments (to LF only), ${...}, command-position
    nested case ... esac with case_paren_stack (including optional '(pat)', subshells
    '(case ...)', 'time'/'coproc', 'f() case', and '\\<LF>'-split keywords), nested $(...),
    $((...)), backticks, and heredocs inside $(...).
    """
    if depth > MAX_DEPTH:
        return None
    n = len(s)
    start = i
    parens = 1
    # Each case frame is [paren_depth, phase, pat_paren]:
    # phase transitions: "word" -> "word_seen" -> "in" -> "pat_start" -> "pat" -> "body" -> "pat_start".
    case_frames: list[list] = []
    paren_meta: list[list] = []  # each item: [is_empty, allow_func]
    at_word_start = True
    at_cmd_pos = True
    after_for = False
    can_func_parens = False
    prefix_arg_mode = ""  # "", "time", or "one-ident"
    pending: list[tuple[str, bool, bool]] = []
    heredoc_count = 0

    def _mark_non_empty() -> None:
        if paren_meta:
            paren_meta[-1][0] = False

    def _frame_at_depth() -> list | None:
        if not case_frames:
            return None
        f = case_frames[-1]
        if parens == f[0]:
            return f
        if f[2] and f[1] == "pat" and parens == f[0] + 1:
            return f
        return None

    def _in_case_header_or_pat() -> bool:
        f = _frame_at_depth()
        return f is not None and f[1] != "body"

    def _advance_case_token() -> None:
        """Advance case frame when consuming a non-keyword token in subject/pattern position."""
        f = _frame_at_depth()
        if f is None:
            return
        if f[1] == "word":
            f[1] = "word_seen"
        elif f[1] == "pat_start":
            f[1] = "pat"

    def _finish_case_word_boundary() -> None:
        f = _frame_at_depth()
        if f is not None and f[1] == "word_seen":
            f[1] = "in"

    def _skip_word_for_redir(pos: int) -> int | None:
        """Consume one redirection target word starting at pos (skipping spaces/tabs)."""
        while pos < n and s[pos] in " \t":
            pos += 1
        if pos >= n:
            return pos
        while pos < n and s[pos] not in _BASH_WORD_BREAK:
            ch = s[pos]
            if ch == "\r" and pos + 1 < n and s[pos + 1] == "\n":
                break
            if ch == "\\":
                k2 = _peek_bash_cont(s, pos)
                pos = k2 if k2 != pos else pos + 2
                continue
            if ch == "'":
                j2 = s.find("'", pos + 1)
                if j2 == -1:
                    return None
                pos = j2 + 1
                continue
            if ch == '"':
                nxt2 = _scan_bash_dquote_embedded(s, pos + 1, depth + 1, None)
                if nxt2 is None:
                    return None
                pos = nxt2
                continue
            pos += 1
        return pos

    while i < n:
        c = s[i]
        if c == "\r" and i + 1 < n and s[i + 1] == "\n":
            i += 2
            _finish_case_word_boundary()
            at_word_start = True
            at_cmd_pos = not _in_case_header_or_pat()
            can_func_parens = False
            prefix_arg_mode = ""
            if pending:
                consumed = _consume_bash_heredocs(s, i, pending, opener_crlf=True)
                if consumed is None:
                    return None
                _, i = consumed
                pending.clear()
            continue
        if c == "\n":
            i += 1
            _finish_case_word_boundary()
            at_word_start = True
            at_cmd_pos = not _in_case_header_or_pat()
            can_func_parens = False
            prefix_arg_mode = ""
            if pending:
                consumed = _consume_bash_heredocs(s, i, pending, opener_crlf=False)
                if consumed is None:
                    return None
                _, i = consumed
                pending.clear()
            continue
        if c in " \t":
            i += 1
            _finish_case_word_boundary()
            at_word_start = True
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
            _mark_non_empty()
            _advance_case_token()
            i += 2
            at_word_start = False
            at_cmd_pos = False
            prefix_arg_mode = ""
            continue
        if c == "$":
            _mark_non_empty()
            _advance_case_token()
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "$":
                i = k + 1
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                prefix_arg_mode = ""
                continue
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
                at_cmd_pos = False
                prefix_arg_mode = ""
                continue
            if k < n and s[k] == "{":
                res = _read_bash_param_exp(s, k + 1, depth + 1, collect=False)
                if res is None:
                    return None
                i = res[1]
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                prefix_arg_mode = ""
                continue
            if k < n and s[k] == "[":
                res = _read_bash_arith(s, k + 1, depth + 1, collect=False, bracket=True)
                if res is None:
                    return None
                i = res[1]
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                prefix_arg_mode = ""
                continue
            if k < n and s[k] == "(":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "(":
                    res = _read_bash_arith(s, m + 1, depth + 1, collect=False)
                    if res is None:
                        return None
                    i = res[1]
                    at_word_start = False
                    at_cmd_pos = False
                    prefix_arg_mode = ""
                    continue
                res = _read_bash_cmdsub(s, k + 1, depth + 1)
                if res is None:
                    return None
                i = res[1]
                at_word_start = False
                at_cmd_pos = False
                prefix_arg_mode = ""
                continue
        if c == "'":
            _mark_non_empty()
            _advance_case_token()
            j = s.find("'", i + 1)
            if j == -1:
                return None
            i = j + 1
            at_word_start = False
            at_cmd_pos = False
            prefix_arg_mode = ""
            continue
        if c == '"':
            _mark_non_empty()
            _advance_case_token()
            nxt = _scan_bash_dquote_embedded(s, i + 1, depth + 1, None)
            if nxt is None:
                return None
            i = nxt
            at_word_start = False
            at_cmd_pos = False
            prefix_arg_mode = ""
            continue
        if c == "`":
            _mark_non_empty()
            _advance_case_token()
            res = _read_bash_backtick(s, i + 1, in_dquote=False)
            if res is None:
                return None
            i = res[1]
            at_word_start = False
            at_cmd_pos = False
            prefix_arg_mode = ""
            continue
        # Leading FD redirection like `0</dev/null case ...` or `2>/dev/null case ...`
        if at_word_start and at_cmd_pos and c.isdigit():
            d_end = i
            while d_end < n and s[d_end].isdigit():
                d_end += 1
            if d_end < n and s[d_end] in "<>":
                _mark_non_empty()
                i = d_end
                continue
        if c == "<":
            _mark_non_empty()
            k = _peek_bash_cont(s, i + 1)
            if k < n and s[k] == "<":
                m = _peek_bash_cont(s, k + 1)
                if m < n and s[m] == "<":
                    nxt_pos = _skip_word_for_redir(m + 1) if at_cmd_pos else (m + 1)
                    if nxt_pos is None:
                        return None
                    i = nxt_pos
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
            if at_cmd_pos:
                op_end = i + 2 if (i + 1 < n and s[i + 1] in "&>") else i + 1
                nxt_pos = _skip_word_for_redir(op_end)
                if nxt_pos is None:
                    return None
                i = nxt_pos
                at_word_start = True
                continue
            i += 1
            at_word_start = True
            continue
        if c == ">":
            _mark_non_empty()
            if at_cmd_pos:
                op_end = i + 2 if (i + 1 < n and s[i + 1] in ">&|") else i + 1
                nxt_pos = _skip_word_for_redir(op_end)
                if nxt_pos is None:
                    return None
                i = nxt_pos
                at_word_start = True
                continue
            i += 1
            at_word_start = True
            continue
        # Case arm terminators `;;`, `;&`, `;;&` enter next pattern list for the enclosing case.
        if c == ";" and i + 1 < n and s[i + 1] in ";&":
            _mark_non_empty()
            step = 3 if (s[i:i + 3] == ";;&") else 2
            i += step
            at_word_start = True
            prefix_arg_mode = ""
            if case_frames and parens == case_frames[-1][0]:
                case_frames[-1][1] = "pat_start"
                case_frames[-1][2] = False
                at_cmd_pos = False
            else:
                at_cmd_pos = True
            continue
        # Pattern alternation `|` inside a case pattern (both bare `a|b)` and `(a|b)`).
        f_cur = _frame_at_depth()
        if c == "|" and f_cur is not None and f_cur[1] in ("pat_start", "pat"):
            _mark_non_empty()
            f_cur[1] = "pat"
            i += 1
            at_word_start = True
            at_cmd_pos = False
            can_func_parens = False
            prefix_arg_mode = ""
            continue
        if c in ";&|":
            _mark_non_empty()
            i += 1
            at_word_start = True
            at_cmd_pos = True
            can_func_parens = False
            prefix_arg_mode = ""
            continue
        if c == "{":
            _mark_non_empty()
            after_b = _peek_bash_cont(s, i + 1)
            is_brace_kw = (
                at_word_start
                and at_cmd_pos
                and (
                    after_b >= n
                    or s[after_b] in _BASH_WORD_BREAK
                    or (s[after_b] == "\r" and after_b + 1 < n and s[after_b + 1] == "\n")
                )
            )
            i += 1
            can_func_parens = False
            prefix_arg_mode = ""
            if is_brace_kw:
                at_word_start = True
                at_cmd_pos = True
            else:
                _advance_case_token()
                at_word_start = False
                at_cmd_pos = False
            continue
        if c == "(":
            _mark_non_empty()
            if f_cur is not None and f_cur[1] == "pat_start" and not f_cur[2]:
                parens += 1
                paren_meta.append([True, False])
                f_cur[1] = "pat"
                f_cur[2] = True
                i += 1
                at_word_start = True
                at_cmd_pos = False
                after_for = False
                can_func_parens = False
                prefix_arg_mode = ""
                continue
            if at_cmd_pos or after_for:
                k_arith = _peek_bash_cont(s, i + 1)
                if k_arith < n and s[k_arith] == "(":
                    res = _read_bash_arith(s, k_arith + 1, depth + 1, collect=False)
                    if res is not None:
                        i = res[1]
                        at_word_start = True
                        at_cmd_pos = False
                        after_for = False
                        can_func_parens = False
                        prefix_arg_mode = ""
                        continue
            parens += 1
            paren_meta.append([True, can_func_parens])
            i += 1
            at_word_start = True
            at_cmd_pos = True
            after_for = False
            can_func_parens = False
            prefix_arg_mode = ""
            continue
        if c == ")":
            if f_cur is not None and f_cur[1] in ("pat_start", "pat"):
                if f_cur[2] and parens == f_cur[0] + 1:
                    if paren_meta:
                        paren_meta.pop()
                    parens -= 1
                    f_cur[2] = False
                f_cur[1] = "body"
                i += 1
                at_word_start = True
                at_cmd_pos = True
                can_func_parens = False
                prefix_arg_mode = ""
                continue
            was_empty, allow_func = paren_meta.pop() if paren_meta else (False, False)
            parens -= 1
            if parens == 0:
                if pending or case_frames:
                    return None
                return s[start:i], i + 1
            i += 1
            at_word_start = True
            can_func_parens = False
            prefix_arg_mode = ""
            at_cmd_pos = was_empty and allow_func
            continue
        # Flags after `time` (e.g. `time -p case ...`, `time -- case ...`) preserve command position.
        if at_word_start and at_cmd_pos and prefix_arg_mode == "time" and c == "-":
            _mark_non_empty()
            j = i
            while j < n and s[j] not in _BASH_WORD_BREAK:
                j += 1
            if s[i:j] == "--":
                prefix_arg_mode = ""
            at_word_start = False
            i = j
            continue
        # Keyword and case-phase word handling (continuation-aware for ca\<LF>se / es\<LF>ac).
        if at_word_start and (c.isalpha() or c == "!"):
            _mark_non_empty()
            word, j = _read_bash_ident_cont(s, i)
            end_k = _peek_bash_cont(s, j)
            is_word_end = (
                end_k >= n
                or s[end_k] in _BASH_WORD_BREAK
                or (s[end_k] == "\r" and end_k + 1 < n and s[end_k + 1] == "\n")
            )
            if is_word_end:
                if f_cur is not None and f_cur[1] == "word":
                    # Subject word of `case <word> in` (even if the word is literally "in" or "case").
                    f_cur[1] = "word_seen"
                    at_cmd_pos = False
                    can_func_parens = False
                    prefix_arg_mode = ""
                elif f_cur is not None and f_cur[1] == "in" and word == "in":
                    f_cur[1] = "pat_start"
                    at_cmd_pos = False
                    can_func_parens = False
                    prefix_arg_mode = ""
                elif f_cur is not None and f_cur[1] == "pat_start" and not f_cur[2]:
                    if word == "esac":
                        case_frames.pop()
                    else:
                        f_cur[1] = "pat"
                    at_cmd_pos = False
                    can_func_parens = False
                    prefix_arg_mode = ""
                elif f_cur is not None and f_cur[1] == "pat":
                    # Word inside pattern (e.g. `case` in `(a|case)` or `esac` in `a|esac)`): never a keyword.
                    at_cmd_pos = False
                    can_func_parens = False
                    prefix_arg_mode = ""
                elif at_cmd_pos:
                    if prefix_arg_mode == "one-ident" and word not in _BASH_CMD_PREFIX_KW and word not in ("case", "esac"):
                        prefix_arg_mode = ""
                        at_cmd_pos = True
                        can_func_parens = True
                    elif word == "case":
                        case_frames.append([parens, "word", False])
                        at_cmd_pos = False
                        can_func_parens = False
                        prefix_arg_mode = ""
                    elif word == "esac" and f_cur is not None and f_cur[1] == "body":
                        case_frames.pop()
                        at_cmd_pos = False
                        can_func_parens = False
                        prefix_arg_mode = ""
                    elif word == "for":
                        at_cmd_pos = False
                        after_for = True
                        can_func_parens = False
                        prefix_arg_mode = ""
                    elif word in _BASH_CMD_PREFIX_KW:
                        at_cmd_pos = True
                        after_for = False
                        can_func_parens = False
                        if word == "time":
                            prefix_arg_mode = "time"
                        elif word in ("function", "coproc"):
                            prefix_arg_mode = "one-ident"
                        else:
                            prefix_arg_mode = ""
                    else:
                        at_cmd_pos = False
                        after_for = False
                        can_func_parens = True
                        prefix_arg_mode = ""
                else:
                    after_for = False
                    can_func_parens = False
                at_word_start = False
                i = j
                continue
        _mark_non_empty()
        _advance_case_token()
        at_word_start = False
        at_cmd_pos = False
        after_for = False
        can_func_parens = False
        prefix_arg_mode = ""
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
    at_cmd_pos = True
    after_for = False
    i, n = 0, len(text)

    while i < n:
        if len(subs) > MAX_SUBS:
            return LexResult("bash", "", (), True, "too many command substitutions")
        c = text[i]

        # Line endings (with pending heredoc consumption)
        if c == "\r" and i + 1 < n and text[i + 1] == "\n":
            out.append("\n")
            i += 2
            at_word_start = True
            at_cmd_pos = True
            after_for = False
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
            at_cmd_pos = True
            after_for = False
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

        if c in " \t":
            out.append(c)
            i += 1
            at_word_start = True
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
                elif nxt == "\\" and i + 2 < n and text[i + 2] == "\n":
                    out.append("//")
                else:
                    out.append("\\")
                    out.append(nxt)
                i += 2
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                continue
            out.append("\\")
            i += 1
            at_word_start = False
            at_cmd_pos = False
            after_for = False
            continue

        # Unquoted $$, $'...', ${...}, $((...)), $(...) (including \<LF> continuations after $)
        if c == "$":
            k = _peek_bash_cont(text, i + 1)
            if k < n and text[k] == "$":
                out.append("$$")
                i = k + 1
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                continue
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
                    return LexResult("bash", "", (), True, "unterminated ANSI-C quote", syntax_error=True, error_pos=i)
                buf.append("'")
                out.append("".join(buf))
                i = j + 1
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                continue
            if k < n and text[k] == "{":
                res = _read_bash_param_exp(text, k + 1, depth + 1)
                if res is None:
                    return LexResult("bash", "", (), True, "unterminated parameter expansion", syntax_error=(depth < MAX_DEPTH and len(subs) <= MAX_SUBS), error_pos=i)
                inner, nxt, nested_subs = res
                subs.extend(nested_subs)
                if any(ch in inner for ch in ("'", '"', "`", "\n", "\r")) or "$(" in inner:
                    out.append("${__HG_PARAM__}")
                else:
                    out.append("${" + inner + "}")
                i = nxt
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                continue
            if k < n and text[k] == "[":
                res = _read_bash_arith(text, k + 1, depth + 1, bracket=True)
                if res is None:
                    return LexResult("bash", "", (), True, "unterminated bracket arithmetic expansion", error_pos=i)
                _, nxt, arith_subs = res
                subs.extend(arith_subs)
                out.append("$((0))")
                i = nxt
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                continue
            if k < n and text[k] == "(":
                m = _peek_bash_cont(text, k + 1)
                if m < n and text[m] == "(":
                    res = _read_bash_arith(text, m + 1, depth + 1)
                    if res is None:
                        return LexResult("bash", "", (), True, "unterminated arithmetic expansion", error_pos=i)
                    _, nxt, arith_subs = res
                    subs.extend(arith_subs)
                    out.append("$((0))")
                    i = nxt
                    at_word_start = False
                    at_cmd_pos = False
                    after_for = False
                    continue
                res = _read_bash_cmdsub(text, k + 1, depth + 1)
                if res is None:
                    return LexResult("bash", "", (), True, "unterminated command substitution", syntax_error=(depth < MAX_DEPTH and len(subs) <= MAX_SUBS), error_pos=i)
                inner, nxt = res
                lit = _pure_quoted_cat_heredoc(inner)
                if lit is not None:
                    out.append(_safe_single_literal(lit))
                else:
                    sub_status = _append_bash_sub(subs, inner, depth + 1)
                    if sub_status != "ok":
                        return LexResult("bash", "", (), True, "ambiguous command substitution", syntax_error=(sub_status == "syntax"), error_pos=i)
                    out.append("$(__HG_SUB__)")
                i = nxt
                at_word_start = False
                at_cmd_pos = False
                after_for = False
                continue

        # Single quotes '...' (completely literal in Bash)
        if c == "'":
            j = text.find("'", i + 1)
            if j == -1:
                return LexResult("bash", "", (), True, "unterminated single quote", syntax_error=True, error_pos=i)
            out.append(text[i:j + 1])
            i = j + 1
            at_word_start = False
            at_cmd_pos = False
            after_for = False
            continue

        # Double quotes "..."
        if c == '"':
            j = i + 1
            buf = ['"']
            standalone_literal: str | None = None
            while j < n and text[j] != '"':
                if len(subs) > MAX_SUBS:
                    return LexResult("bash", "", (), True, "too many command substitutions")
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
                    return LexResult("bash", "", (), True, "unterminated double quote", syntax_error=True, error_pos=i)
                if ch == "$":
                    k = _peek_bash_cont(text, j + 1)
                    if k < n and text[k] == "$":
                        buf.append("$$")
                        j = k + 1
                        continue
                    if k < n and text[k] == "{":
                        res = _read_bash_param_exp(text, k + 1, depth + 1, in_dquote=True)
                        if res is None:
                            return LexResult("bash", "", (), True, "unterminated parameter expansion", syntax_error=(depth < MAX_DEPTH and len(subs) <= MAX_SUBS), error_pos=i)
                        inner, nxt, nested_subs = res
                        subs.extend(nested_subs)
                        if any(x in inner for x in ("'", '"', "`", "\n", "\r", "\\")) or "$(" in inner:
                            buf.append("${__HG_PARAM__}")
                        else:
                            buf.append("${" + inner + "}")
                        j = nxt
                        continue
                    if k < n and text[k] == "[":
                        res = _read_bash_arith(text, k + 1, depth + 1, in_dquote=True, bracket=True)
                        if res is None:
                            return LexResult("bash", "", (), True, "unterminated bracket arithmetic expansion", error_pos=i)
                        _, nxt, arith_subs = res
                        subs.extend(arith_subs)
                        buf.append("$((0))")
                        j = nxt
                        continue
                    if k < n and text[k] == "(":
                        m = _peek_bash_cont(text, k + 1)
                        if m < n and text[m] == "(":
                            res = _read_bash_arith(text, m + 1, depth + 1, in_dquote=True)
                            if res is None:
                                return LexResult("bash", "", (), True, "unterminated arithmetic expansion", error_pos=i)
                            _, nxt, arith_subs = res
                            subs.extend(arith_subs)
                            buf.append("$((0))")
                            j = nxt
                            continue
                        res = _read_bash_cmdsub(text, k + 1, depth + 1)
                        if res is None:
                            return LexResult("bash", "", (), True, "unterminated command substitution", syntax_error=(depth < MAX_DEPTH and len(subs) <= MAX_SUBS), error_pos=i)
                        inner, nxt = res
                        lit = _pure_quoted_cat_heredoc(inner)
                        if lit is not None:
                            if len(buf) == 1 and nxt < n and text[nxt] == '"':
                                standalone_literal = _safe_single_literal(lit)
                                j = nxt
                                break
                            buf.append(lit.replace("\r\n", " ").replace("\n", " ").replace('"', " ").replace("'", " ").replace("\\", " "))
                        else:
                            sub_status = _append_bash_sub(subs, inner, depth + 1)
                            if sub_status != "ok":
                                return LexResult("bash", "", (), True, "ambiguous command substitution", syntax_error=(sub_status == "syntax"), error_pos=i)
                            buf.append("$(__HG_SUB__)")
                        j = nxt
                        continue
                if ch == "`":
                    res = _read_bash_backtick(text, j + 1, in_dquote=True)
                    if res is None:
                        return LexResult("bash", "", (), True, "unterminated backtick substitution", syntax_error=True, error_pos=i)
                    inner, nxt = res
                    sub_status = _append_bash_sub(subs, inner, depth + 1)
                    if sub_status != "ok":
                        return LexResult("bash", "", (), True, "ambiguous backtick substitution", error_pos=i)
                    buf.append("`__HG_BT__`")
                    j = nxt
                    continue
                buf.append(ch)
                j += 1
            if j >= n:
                return LexResult("bash", "", (), True, "unterminated double quote", syntax_error=True, error_pos=i)
            if standalone_literal is not None:
                out.append(standalone_literal)
            else:
                _neutralize_trailing_backslashes(buf)
                buf.append('"')
                out.append("".join(buf))
            i = j + 1
            at_word_start = False
            at_cmd_pos = False
            after_for = False
            continue

        # Unquoted backticks `...`
        if c == "`":
            res = _read_bash_backtick(text, i + 1, in_dquote=False)
            if res is None:
                return LexResult("bash", "", (), True, "unterminated backtick substitution", syntax_error=True, error_pos=i)
            inner, nxt = res
            sub_status = _append_bash_sub(subs, inner, depth + 1)
            if sub_status != "ok":
                return LexResult("bash", "", (), True, "ambiguous backtick substitution", error_pos=i)
            out.append("`__HG_BT__`")
            i = nxt
            at_word_start = False
            at_cmd_pos = False
            after_for = False
            continue

        # Bash arithmetic command (( ... )) and arithmetic for-loop header for (( ... ))
        if c == "(" and (at_cmd_pos or after_for):
            k_arith = _peek_bash_cont(text, i + 1)
            if k_arith < n and text[k_arith] == "(":
                res = _read_bash_arith(text, k_arith + 1, depth + 1)
                if res is not None:
                    _, nxt, arith_subs = res
                    subs.extend(arith_subs)
                    out.append("((0))")
                    i = nxt
                    at_word_start = True
                    at_cmd_pos = False
                    after_for = False
                    continue

        # Track command-position keywords (if/while/do/for/etc.) for (( ... )) arithmetic recognition
        if at_word_start and at_cmd_pos and (c.isalpha() or c == "!"):
            word, j = _read_bash_ident_cont(text, i)
            end_k = _peek_bash_cont(text, j)
            is_word_end = (
                end_k >= n
                or text[end_k] in _BASH_WORD_BREAK
                or (text[end_k] == "\r" and end_k + 1 < n and text[end_k + 1] == "\n")
            )
            if is_word_end and (word == "for" or word in _BASH_CMD_PREFIX_KW):
                out.append(word)
                i = j
                at_word_start = False
                if word == "for":
                    at_cmd_pos = False
                    after_for = True
                else:
                    at_cmd_pos = True
                    after_for = False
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
                    at_cmd_pos = False
                    after_for = False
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
                at_cmd_pos = False
                after_for = False
                continue

        out.append(c)
        if c in ";&|()":
            at_word_start = True
            at_cmd_pos = True
            after_for = False
        elif c == "{" and at_word_start and at_cmd_pos:
            after_b = _peek_bash_cont(text, i + 1)
            is_brace_kw = (
                after_b >= n
                or text[after_b] in _BASH_WORD_BREAK
                or (text[after_b] == "\r" and after_b + 1 < n and text[after_b + 1] == "\n")
            )
            at_word_start = is_brace_kw
            at_cmd_pos = is_brace_kw
            after_for = False
        else:
            at_word_start = c in _BASH_WORD_BREAK
            at_cmd_pos = False
            after_for = False
        i += 1

    if len(subs) > MAX_SUBS:
        return LexResult("bash", "", (), True, "too many command substitutions")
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
    followed by optional horizontal whitespace and a line break), return (quote_family, body_start)."""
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
    while j < n and s[j].isspace() and s[j] not in "\r\n":
        j += 1
    eol = _ps_eol(s, j)
    if eol == 0:
        return None
    return family, j + eol


def _read_ps_herestring(s: str, i: int) -> tuple[str, str, int] | None:
    """Read a PowerShell @'...'@ or @\"...\"@ here-string starting at '@' (index i)."""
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


def _record_ps_midword(s: str, i: int, state: list | None, *, is_block: bool = False, hash_pos: int = -1) -> None:
    """Record an unquoted mid-word '#' or '<#' in PowerShell in strictly O(N) total time.

    state is [count, dangerous, last_clean_eol, has_non_bare]. Mid-word '<#' always marks
    dangerous=True and has_non_bare=True because block comments span lines. Any mid-word '#'
    whose word prefix is not a plain bare word (^[A-Za-z][A-Za-z0-9_:/.-]*$) sets
    has_non_bare=True (per PS 5.1 AST proof showing non-bare shapes can mix modes).
    """
    if state is None:
        return
    state[0] += 1
    if is_block:
        state[1] = True
        state[3] = True
        return
    if hash_pos >= 0 and not state[3]:
        k = hash_pos - 1
        while k >= 0 and s[k] not in _PS_WORD_BREAK:
            k -= 1
        if not _PS_BARE_WORD_PREFIX.match(s[k + 1:hash_pos]):
            state[3] = True
    if state[1]:
        return
    if i <= state[2]:
        return
    n = len(s)
    j = i
    while j < n and s[j] not in ("\n", "\r"):
        if s[j] in _PS_DANGEROUS_TAIL or (s[j] == "<" and j + 1 < n and s[j + 1] == "#"):
            state[1] = True
            return
        j += 1
    state[2] = j


def _read_ps_braced_var(s: str, i: int) -> tuple[str, int] | None:
    """Read a PowerShell braced variable name ${...} starting after '${'.

    Inside ${...}, backtick escapes the next character (so `` `} `` does not close the
    braced variable) and all other characters including quotes, '#', '$(' and newlines
    are literal characters of the variable name until an unescaped '}'.
    """
    n = len(s)
    start = i
    while i < n:
        c = s[i]
        if c == "`" and i + 1 < n:
            i += 2
            continue
        if c == "}":
            return s[start:i], i + 1
        i += 1
    return None


def _ps_braced_var_token(inner: str) -> str:
    if any(ch in _PS_SQUOTE or ch in _PS_DQUOTE or ch in ("`", "#", "\r", "\n", "\\") for ch in inner) or "$(" in inner:
        return "${__HG_VAR__}"
    return "${" + inner + "}"


def _is_ps_stop_parsing(s: str, i: int, at_word_start: bool) -> bool:
    if not at_word_start or s[i:i + 3] != "--%":
        return False
    end = i + 3
    return end >= len(s) or s[end].isspace() or s[end] in "|\r\n"


def _read_ps_stop_parsing(s: str, i: int) -> tuple[str, int]:
    """Read a PowerShell stop-parsing '--%' tail up to EOL or unquoted '|'.

    Preserves native command arguments (e.g. protected paths or commit flags) while
    encoding closed double-quoted segments as balanced single literals and neutralizing
    unbalanced quotes, backticks and comment openers so subsequent lines cannot be hidden.
    """
    n = len(s)
    j = i + 3
    parts: list[str] = ["--%"]
    while j < n:
        ch = s[j]
        if ch in ("\r", "\n", "|"):
            break
        if ch in _PS_DQUOTE:
            k = j + 1
            while k < n and s[k] not in ("\r", "\n") and s[k] not in _PS_DQUOTE:
                k += 1
            if k < n and s[k] in _PS_DQUOTE:
                parts.append(_safe_single_literal(s[j + 1:k]))
                j = k + 1
                continue
            parts.append(" ")
            j += 1
            continue
        if ch == "<" and j + 1 < n and s[j + 1] == "#":
            parts.append("  ")
            j += 2
            continue
        if ch in _PS_SQUOTE or ch in ("`", "#"):
            parts.append(" ")
            j += 1
            continue
        if ch == "\\" and j + 1 < n and (s[j + 1] in _PS_SQUOTE or s[j + 1] in _PS_DQUOTE):
            parts.append(" ")
            j += 1
            continue
        parts.append(ch)
        j += 1
    return "".join(parts), j


def _read_ps_subexpr(
    s: str,
    i: int,
    depth: int,
    *,
    strip_midword_hash: bool = False,
    midword_state: list | None = None,
) -> tuple[str, int] | None:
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
        if c.isspace():
            i += 1
            at_word_start = True
            continue
        if _is_ps_stop_parsing(s, i, at_word_start):
            _, i = _read_ps_stop_parsing(s, i)
            at_word_start = True
            continue
        if c == "<" and i + 1 < n and s[i + 1] == "#":
            if not at_word_start:
                _record_ps_midword(s, i + 2, midword_state, is_block=True)
            if at_word_start or strip_midword_hash:
                end = s.find("#>", i + 2)
                if end == -1:
                    return None
                i = end + 2
                at_word_start = True
                continue
            i += 2
            at_word_start = False
            continue
        if c == "#":
            if not at_word_start:
                _record_ps_midword(s, i + 1, midword_state, hash_pos=i)
            if at_word_start or strip_midword_hash:
                while i < n and s[i] not in ("\n", "\r"):
                    i += 1
                continue
            i += 1
            at_word_start = False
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
                if s[i] == "$" and i + 1 < n and s[i + 1] == "{":
                    res = _read_ps_braced_var(s, i + 2)
                    if res is None:
                        return None
                    i = res[1]
                    continue
                if s[i] == "$" and i + 1 < n and s[i + 1] == "(":
                    res = _read_ps_subexpr(
                        s, i + 2, depth + 1,
                        strip_midword_hash=strip_midword_hash, midword_state=midword_state,
                    )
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
        if c == "$" and i + 1 < n and s[i + 1] == "{":
            res = _read_ps_braced_var(s, i + 2)
            if res is None:
                return None
            i = res[1]
            at_word_start = False
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            res = _read_ps_subexpr(
                s, i + 2, depth + 1,
                strip_midword_hash=strip_midword_hash, midword_state=midword_state,
            )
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


def _append_ps_sub(
    subs: list[str],
    inner: str,
    depth: int,
    *,
    strip_midword_hash: bool = False,
    midword_state: list | None = None,
) -> str:
    sub_res = _lex_powershell(inner, depth, strip_midword_hash=strip_midword_hash)
    if midword_state is not None:
        midword_state[0] += sub_res.midword_count
        if sub_res.midword_dangerous:
            midword_state[1] = True
        if sub_res.midword_non_bare:
            midword_state[3] = True
    if sub_res.ambiguous:
        return "syntax" if sub_res.syntax_error else "limit"
    subs.append(inner)
    if sub_res.executable and sub_res.executable != inner:
        subs.append(sub_res.executable)
    subs.extend(sub_res.substitutions)
    return "ok" if len(subs) <= MAX_SUBS else "limit"


def _extract_ps_dquote_subs(
    body: str,
    depth: int,
    *,
    strip_midword_hash: bool = False,
    midword_state: list | None = None,
) -> tuple[list[str], str, bool]:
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
            res = _read_ps_subexpr(
                body, i + 2, depth + 1,
                strip_midword_hash=strip_midword_hash, midword_state=midword_state,
            )
            if res is None:
                return [], "", True
            inner, nxt = res
            if _append_ps_sub(
                subs, inner, depth + 1,
                strip_midword_hash=strip_midword_hash, midword_state=midword_state,
            ) != "ok":
                return [], "", True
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


def _lex_powershell(text: str, depth: int = 0, *, strip_midword_hash: bool = False) -> LexResult:
    if len(text) > MAX_INPUT:
        return LexResult("powershell", "", (), True, "input exceeds maximum lexer size")
    if depth > MAX_DEPTH:
        return LexResult("powershell", "", (), True, "nesting depth exceeds lexer limit")

    out: list[str] = []
    subs: list[str] = []
    midword_state = [0, False, -1, False]
    at_word_start = True
    i, n = 0, len(text)

    while i < n:
        if len(subs) > MAX_SUBS:
            return LexResult("powershell", "", (), True, "too many PowerShell subexpressions", midword_state[0], midword_state[1], midword_state[3])
        c = text[i]

        eol = _ps_eol(text, i)
        if eol:
            out.append("\n")
            i += eol
            at_word_start = True
            continue

        if c.isspace():
            out.append(c)
            i += 1
            at_word_start = True
            continue

        # Stop-parsing token --% (runs to EOL or unquoted '|')
        if _is_ps_stop_parsing(text, i, at_word_start):
            sanitized, i = _read_ps_stop_parsing(text, i)
            out.append(sanitized)
            at_word_start = True
            continue

        # Block comment <# ... #> (gated on word start unless strip_midword_hash=True)
        if c == "<" and i + 1 < n and text[i + 1] == "#":
            if not at_word_start:
                _record_ps_midword(text, i + 2, midword_state, is_block=True)
            if at_word_start or strip_midword_hash:
                end = text.find("#>", i + 2)
                if end == -1:
                    return LexResult("powershell", "", (), True, "unterminated PowerShell block comment", midword_state[0], midword_state[1], midword_state[3])
                out.append("\n" if ("\n" in text[i + 2:end] or "\r" in text[i + 2:end]) else " ")
                i = end + 2
                at_word_start = True
                continue
            out.append("<#")
            i += 2
            at_word_start = False
            continue

        # Line comment # ... (at word start, or mid-word when strip_midword_hash=True).
        if c == "#":
            if not at_word_start:
                _record_ps_midword(text, i + 1, midword_state, hash_pos=i)
            if at_word_start or strip_midword_hash:
                while i < n and text[i] not in ("\n", "\r"):
                    i += 1
                continue
            out.append(c)
            i += 1
            at_word_start = False
            continue

        # Here-strings @'...'@ / @"..."@ (including optional horizontal whitespace and smart quotes)
        if c == "@" and _ps_herestring_opener(text, i) is not None:
            res = _read_ps_herestring(text, i)
            if res is None:
                return LexResult("powershell", "", (), True, "unterminated PowerShell here-string", midword_state[0], midword_state[1], midword_state[3])
            family, body, nxt = res
            if family == "'":
                out.append(_safe_single_literal(body))
            else:
                extracted, rendered, amb = _extract_ps_dquote_subs(
                    body, depth + 1,
                    strip_midword_hash=strip_midword_hash, midword_state=midword_state,
                )
                if amb:
                    return LexResult("powershell", "", (), True, "ambiguous subexpression in PowerShell here-string", midword_state[0], midword_state[1], midword_state[3])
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
                return LexResult("powershell", "", (), True, "unterminated PowerShell single quote", midword_state[0], midword_state[1], midword_state[3], syntax_error=True, error_pos=i)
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
                if len(subs) > MAX_SUBS:
                    return LexResult("powershell", "", (), True, "too many PowerShell subexpressions", midword_state[0], midword_state[1], midword_state[3])
                ch = text[j]
                if ch == "`" and j + 1 < n:
                    if text[j + 1] in _PS_DQUOTE:
                        buf.append(" ")
                    else:
                        buf.append("`")
                        buf.append(text[j + 1])
                    j += 2
                    continue
                if ch == "$" and j + 1 < n and text[j + 1] == "{":
                    res = _read_ps_braced_var(text, j + 2)
                    if res is None:
                        return LexResult("powershell", "", (), True, "unterminated PowerShell braced variable", midword_state[0], midword_state[1], midword_state[3], syntax_error=True, error_pos=i)
                    inner, nxt = res
                    buf.append(_ps_braced_var_token(inner))
                    j = nxt
                    continue
                if ch == "$" and j + 1 < n and text[j + 1] == "(":
                    res = _read_ps_subexpr(
                        text, j + 2, depth + 1,
                        strip_midword_hash=strip_midword_hash, midword_state=midword_state,
                    )
                    if res is None:
                        return LexResult("powershell", "", (), True, "unterminated PowerShell subexpression", midword_state[0], midword_state[1], midword_state[3], syntax_error=(depth < MAX_DEPTH and len(subs) <= MAX_SUBS), error_pos=i)
                    inner, nxt = res
                    lit = _pure_quoted_cat_heredoc(inner)
                    if lit is not None and len(buf) == 1 and nxt < n and text[nxt] in _PS_DQUOTE:
                        standalone_literal = _safe_single_literal(lit)
                        closed = True
                        j = nxt + 1
                        break
                    sub_status = _append_ps_sub(
                        subs, inner, depth + 1,
                        strip_midword_hash=strip_midword_hash, midword_state=midword_state,
                    )
                    if sub_status != "ok":
                        return LexResult("powershell", "", (), True, "ambiguous PowerShell subexpression", midword_state[0], midword_state[1], midword_state[3], syntax_error=(sub_status == "syntax"), error_pos=i)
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
                return LexResult("powershell", "", (), True, "unterminated PowerShell double quote", midword_state[0], midword_state[1], midword_state[3], syntax_error=True, error_pos=i)
            if standalone_literal is not None:
                out.append(standalone_literal)
            else:
                _neutralize_trailing_backslashes(buf)
                buf.append('"')
                out.append("".join(buf))
            i = j
            at_word_start = True
            continue

        # Unquoted PowerShell braced variable ${...}
        if c == "$" and i + 1 < n and text[i + 1] == "{":
            res = _read_ps_braced_var(text, i + 2)
            if res is None:
                return LexResult("powershell", "", (), True, "unterminated PowerShell braced variable", midword_state[0], midword_state[1], midword_state[3], syntax_error=True, error_pos=i)
            inner, nxt = res
            out.append(_ps_braced_var_token(inner))
            i = nxt
            at_word_start = False
            continue

        # Unquoted PowerShell subexpression $(...)
        if c == "$" and i + 1 < n and text[i + 1] == "(":
            res = _read_ps_subexpr(
                text, i + 2, depth + 1,
                strip_midword_hash=strip_midword_hash, midword_state=midword_state,
            )
            if res is None:
                return LexResult("powershell", "", (), True, "unterminated PowerShell subexpression", midword_state[0], midword_state[1], midword_state[3], syntax_error=(depth < MAX_DEPTH and len(subs) <= MAX_SUBS), error_pos=i)
            inner, nxt = res
            sub_status = _append_ps_sub(
                subs, inner, depth + 1,
                strip_midword_hash=strip_midword_hash, midword_state=midword_state,
            )
            if sub_status != "ok":
                return LexResult("powershell", "", (), True, "ambiguous PowerShell subexpression", midword_state[0], midword_state[1], midword_state[3], syntax_error=(sub_status == "syntax"), error_pos=i)
            out.append("$(__HG_SUB__)")
            i = nxt
            at_word_start = False
            continue

        # Unquoted backslash(es) immediately before a quote or line break: in PowerShell '\'
        # is a path separator, never an escape or continuation. Rewrite to '/' so path checks
        # resolve identically without tripping downstream POSIX quote escaping or line joining.
        if c == "\\":
            k = i
            while k < n and text[k] == "\\":
                k += 1
            if k < n and (text[k] in _PS_DQUOTE or text[k] in _PS_SQUOTE or _ps_eol(text, k) > 0):
                out.append("/" * (k - i))
                i = k
                at_word_start = False
                continue

        out.append(c)
        at_word_start = c in _PS_WORD_BREAK
        i += 1

    if len(subs) > MAX_SUBS:
        return LexResult("powershell", "", (), True, "too many PowerShell subexpressions", midword_state[0], midword_state[1], midword_state[3])
    return LexResult("powershell", "".join(out), tuple(subs), False, "", midword_state[0], midword_state[1], midword_state[3])


def lex(text: str, dialect: str, *, strip_midword_hash: bool = False) -> LexResult:
    """Lex text under a specific shell dialect ('bash' or 'powershell')."""
    if dialect == "bash":
        return _lex_bash(text, 0)
    if dialect == "powershell":
        return _lex_powershell(text, 0, strip_midword_hash=strip_midword_hash)
    return LexResult(dialect, "", (), True, f"unknown lexer dialect '{dialect}'")
