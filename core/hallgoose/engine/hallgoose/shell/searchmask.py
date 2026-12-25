"""Mask proven-literal search-pattern tokens so command rules don't false-hit on them.

One strict, dialect-independent grammar (no dialect parameter): every word, redirection,
option, and harmless pipe stage must parse cleanly in a single linear pass, or nothing in
that pipeline is masked.
"""

from __future__ import annotations

import re
from typing import NamedTuple

MASK = "__HG_PATTERN__"
_BAD_UNICODE = frozenset("\u2013\u2014\u2015\u2018\u2019\u201a\u201b\u201c\u201d\u201e")
_STOP_CHARS = frozenset("$`\\(){}#@<\r,")
_GLOB_START = frozenset("*?[]")
_DQ_BAD_NEXT = frozenset('"$`\\')
_WORD_DELIM = frozenset(" \t\n\r;&|>")
_REDIR_END = frozenset(" \t\n\r;&|")
_PIPE_SHORT = re.compile(r"^-[A-Za-z0-9]+$")
_NUMERIC = re.compile(r"^[+]?[0-9]+$")
_CUT_RANGE = re.compile(r"^[0-9]+(?:-[0-9]*)?$")
_CUT_OPT_RANGE = re.compile(r"^-[cbf][0-9]+(?:-[0-9]*)?$")
_CUT_DELIM = re.compile(r"^-d[:.=/_]$")
_CUT_DELIM_CHAR = frozenset(":.=/_")
_PIPE_NUM_OPTS = {
    "head": frozenset("nc"),
    "tail": frozenset("nc"),
    "uniq": frozenset("fsw"),
    "cut": frozenset("bcf"),
    "sort": frozenset("k"),
    "cat": frozenset(),
    "wc": frozenset(),
}


def _fs(s: str) -> frozenset[str]:
    return frozenset(s.split())


class _Word(NamedTuple):
    val: str
    start: int
    end: int
    had_quote: bool
    started_quoted: bool
    first_quote: int


class _ToolSpec(NamedTuple):
    pat_short: frozenset[str]
    pat_long: frozenset[str]
    patfile_short: frozenset[str]
    patfile_long: frozenset[str]
    val_short: frozenset[str]
    val_long: frozenset[str]
    opt_eq_long: frozenset[str]
    bool_short: frozenset[str]
    bool_long: frozenset[str]
    dd_requires_pat: bool = False


_GREP = _ToolSpec(
    frozenset("e"), _fs("--regexp"), frozenset("f"), _fs("--file"), frozenset("mABCDd"),
    _fs("--max-count --after-context --before-context --context --devices --directories --binary-files --label --exclude --include --exclude-from --exclude-dir"),
    _fs("--color --colour --directories --devices --binary-files"),
    frozenset("EFGPivwxcLloqshHnbTuZrRIaSz"),
    _fs("--extended-regexp --fixed-strings --basic-regexp --perl-regexp --ignore-case --no-ignore-case --invert-match --word-regexp --line-regexp --count --files-without-match --files-with-matches --only-matching --quiet --silent --no-messages --with-filename --no-filename --line-number --byte-offset --initial-tab --unix-byte-offsets --null --recursive --dereference-recursive --text --null-data --color --colour --line-buffered"),
)
_RG = _ToolSpec(
    frozenset("e"), _fs("--regexp"), frozenset("f"), _fs("--file"), frozenset("ABCmMjgtTErd"),
    _fs("--after-context --before-context --context --max-count --max-columns --threads --glob --iglob --type --type-not --type-add --type-clear --max-depth --max-filesize --encoding --engine --color --colors --context-separator --field-context-separator --field-match-separator --hyperlink-format --ignore-file --path-separator --replace --sort --sortr --dfa-size-limit --regex-size-limit"),
    frozenset(), frozenset("nNiSsFwxvclLoqHhIuabpUP0"),
    _fs("--line-number --no-line-number --ignore-case --smart-case --case-sensitive --fixed-strings --word-regexp --line-regexp --invert-match --count --count-matches --files-with-matches --files-without-match --only-matching --quiet --with-filename --no-filename --no-heading --heading --hidden --no-ignore --no-ignore-vcs --no-ignore-dot --no-ignore-parent --follow --multiline --multiline-dotall --pcre2 --text --vimgrep --json --stats --trim --null --passthrough --unrestricted --no-messages --column --byte-offset --pretty"),
)
_GIT_GREP = _ToolSpec(
    frozenset("e"), frozenset(), frozenset("f"), frozenset(), frozenset("ABCm"),
    _fs("--after-context --before-context --context --max-count --max-depth --threads --parent-basename"),
    frozenset(), frozenset("rnivwclLoqhHIaEGFPpWz"),
    _fs("--line-number --ignore-case --invert-match --word-regexp --count --files-with-matches --files-without-match --only-matching --quiet --no-index --untracked --cached --recurse-submodules --extended-regexp --basic-regexp --fixed-strings --perl-regexp --show-function --function-context --heading --break --column --color --no-color --full-name --null --all-match --and --or --not --text --exclude-standard"),
    dd_requires_pat=True,
)
_SPECS = {"grep": _GREP, "egrep": _GREP, "fgrep": _GREP, "rg": _RG}
_PS_PAT = "-pattern"
_PS_VAL = _fs("-path -literalpath -include -exclude -encoding -culture -context -inputobject")
_PS_BOOL = _fs("-casesensitive -simplematch -notmatch -allmatches -quiet -list -raw -noemphasis")


def _base(w: _Word) -> str | None:
    if w.had_quote or any(c in _GLOB_START for c in w.val):
        return None
    name = w.val.rsplit("/", 1)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _bad_word(w: _Word) -> bool:
    return (not w.started_quoted and w.val[:1] in _GLOB_START) or (w.had_quote and (w.val.startswith("-") or not w.started_quoted))


def _read_word(cmd: str, i: int) -> tuple[_Word, int] | None:
    n, start, buf = len(cmd), i, []
    had_quote = started_quoted = False
    first_quote = -1
    while i < n:
        ch = cmd[i]
        if ch in ("'", '"'):
            started_quoted = i == start
            first_quote = i
            had_quote = True
            i += 1
            while i < n and cmd[i] != ch:
                c = cmd[i]
                if c in "\n\r":
                    return None
                if ch == "'" and (c == '"' or (c == "\\" and i + 1 < n and cmd[i + 1] == "'")):
                    return None
                if ch == '"' and (c in "$`" or (c == "\\" and (i + 1 >= n or cmd[i + 1] in _DQ_BAD_NEXT))):
                    return None
                buf.append(c)
                i += 1
            if i >= n:
                return None
            i += 1
            if i < n and cmd[i] not in _WORD_DELIM:
                return None
            break
        if ch in _WORD_DELIM or ch in _STOP_CHARS:
            break
        buf.append(ch)
        i += 1
    if i == start:
        return None
    return _Word("".join(buf), start, i, had_quote, started_quoted, i if first_quote < 0 else first_quote), i


def _read_redir(cmd: str, i: int) -> int | None:
    n = len(cmd)
    if cmd[i] in "0123456789&" and i + 1 < n and cmd[i + 1] == ">":
        i += 1
    op_len = 2 if i + 1 < n and cmd[i + 1] in (">", "|") else 1
    i += op_len
    if i < n and cmd[i] == "&":
        if op_len != 1:
            return None
        i += 1
        if i < n and cmd[i] == "-":
            end = i + 1
        else:
            end = i
            while end < n and "0" <= cmd[end] <= "9":
                end += 1
            if end == i:
                return None
        return end if (end == n or cmd[end] in _REDIR_END) else None
    while i < n and cmd[i] in " \t":
        i += 1
    res = _read_word(cmd, i)
    if res is None or (res[0].had_quote and not res[0].started_quoted):
        return None
    return res[1]


def _lex_stage(cmd: str, i: int) -> tuple[list[_Word], str, int]:
    """Read one stage up to PIPE, SEP, EOF, or STOP. Returns (words, term, next_pos)."""
    n, words = len(cmd), []
    while i < n:
        ch = cmd[i]
        if ch in " \t":
            i += 1
        elif ch == "\n" or ch == ";":
            return words, "SEP", i + 1
        elif ch == "\r":
            if i + 1 < n and cmd[i + 1] == "\n":
                return words, "SEP", i + 2
            return words, "STOP", i
        elif ch == "|":
            if i + 1 < n and cmd[i + 1] == "|":
                return words, "SEP", i + 2
            return words, "PIPE", i + 1
        elif ch == "&" and not (i + 1 < n and cmd[i + 1] == ">"):
            if i + 1 < n and cmd[i + 1] == "&":
                return words, "SEP", i + 2
            return words, "SEP", i + 1
        elif ch in _STOP_CHARS:
            return words, "STOP", i
        elif ch == ">" or (ch in "0123456789&" and i + 1 < n and cmd[i + 1] == ">"):
            end = _read_redir(cmd, i)
            if end is None:
                return words, "STOP", i
            i = end
        else:
            res = _read_word(cmd, i)
            if res is None:
                return words, "STOP", i
            words.append(res[0])
            i = res[1]
    return words, "EOF", i


def _parse_ps_search(words: list[_Word]) -> list[tuple[int, int]] | None:
    edits: list[tuple[int, int]] = []
    explicit_pat = False
    first_pos: tuple[int, int] | None = None
    i = 1
    while i < len(words):
        w = words[i]
        if _bad_word(w):
            return None
        if w.val.startswith("-"):
            if w.had_quote:
                return None
            low = w.val.lower()
            if low in _PS_BOOL:
                i += 1
            elif low == _PS_PAT or low in _PS_VAL:
                if i + 1 >= len(words) or _bad_word(words[i + 1]) or (low != _PS_PAT and words[i + 1].val.startswith("-")):
                    return None
                if low == _PS_PAT:
                    edits.append((words[i + 1].start, words[i + 1].end))
                    explicit_pat = True
                i += 2
            else:
                return None
        else:
            if first_pos is None:
                first_pos = (w.start, w.end)
            i += 1
    if explicit_pat:
        return edits or None
    return [first_pos] if first_pos is not None else None


def _parse_search(words: list[_Word]) -> list[tuple[int, int]] | None:
    head = _base(words[0]) if words else None
    if head == "select-string":
        return _parse_ps_search(words)
    if head == "git":
        if len(words) < 2 or words[1].val != "grep" or words[1].had_quote:
            return None
        spec, i = _GIT_GREP, 2
    elif head in _SPECS:
        spec, i = _SPECS[head], 1
    else:
        return None
    edits: list[tuple[int, int]] = []
    explicit_pat = end_opts = False
    first_pos: tuple[int, int] | None = None
    while i < len(words):
        w = words[i]
        if not w.started_quoted and w.val[:1] in _GLOB_START:
            return None
        if end_opts or not w.val.startswith("-") or w.val == "-":
            if (w.had_quote and (w.val.startswith("-") or not w.started_quoted)) or (end_opts and w.val.startswith("-")):
                return None
            if first_pos is None:
                first_pos = (w.start, w.end)
            i += 1
            continue
        if w.started_quoted:
            return None
        if w.val == "--":
            if w.had_quote or (spec.dd_requires_pat and not explicit_pat and first_pos is None):
                return None
            end_opts = True
            i += 1
            continue
        if w.val.startswith("--"):
            opt, eq, val = w.val.partition("=")
            is_pat = opt in spec.pat_long
            is_val = is_pat or opt in spec.patfile_long or opt in spec.val_long or (opt in spec.opt_eq_long and bool(eq))
            if w.first_quote < w.start + len(opt) + (1 if eq else 0):
                return None
            if is_val:
                if eq:
                    if w.had_quote and w.first_quote != w.start + len(opt) + 1:
                        return None
                    if (w.first_quote < w.end or not is_pat) and val.startswith("-"):
                        return None
                    if is_pat:
                        edits.append((w.start + len(opt) + 1, w.end))
                elif i + 1 < len(words) and not _bad_word(words[i + 1]) and (is_pat or not words[i + 1].val.startswith("-")):
                    if is_pat:
                        edits.append((words[i + 1].start, words[i + 1].end))
                    i += 1
                else:
                    return None
                if is_pat or opt in spec.patfile_long:
                    explicit_pat = True
            elif opt not in spec.bool_long or eq or w.had_quote:
                return None
            i += 1
            continue
        k = 1
        while k < len(w.val):
            ch = w.val[k]
            if w.first_quote <= w.start + k:
                return None
            if ch in spec.bool_short:
                k += 1
                continue
            is_pat = ch in spec.pat_short
            if not (is_pat or ch in spec.patfile_short or ch in spec.val_short):
                return None
            if is_pat or ch in spec.patfile_short:
                explicit_pat = True
            if k + 1 < len(w.val) or w.first_quote < w.end:
                if w.had_quote and w.first_quote != w.start + k + 1:
                    return None
                if (w.first_quote < w.end or not is_pat) and w.val[k + 1:].startswith("-"):
                    return None
                if is_pat:
                    edits.append((w.start + k + 1, w.end))
            elif i + 1 < len(words) and not _bad_word(words[i + 1]) and (is_pat or not words[i + 1].val.startswith("-")):
                if is_pat:
                    edits.append((words[i + 1].start, words[i + 1].end))
                i += 1
            else:
                return None
            break
        else:
            if w.had_quote:
                return None
        i += 1
    if explicit_pat:
        return edits or None
    return [first_pos] if first_pos is not None else None


def _is_safe_pipe_filter(words: list[_Word]) -> bool:
    head = _base(words[0]) if words else None
    if head == "cut":
        i = 1
        while i < len(words):
            w = words[i]
            if w.had_quote:
                return False
            if _CUT_OPT_RANGE.match(w.val) or _CUT_DELIM.match(w.val):
                i += 1
            elif w.val in ("-c", "-b", "-f"):
                if i + 1 >= len(words) or words[i + 1].had_quote or not _CUT_RANGE.match(words[i + 1].val):
                    return False
                i += 2
            elif w.val == "-d":
                if i + 1 >= len(words) or words[i + 1].had_quote or words[i + 1].val not in _CUT_DELIM_CHAR:
                    return False
                i += 2
            else:
                return False
        return True
    num_opts = _PIPE_NUM_OPTS.get(head) if head is not None else None
    if num_opts is None:
        return False
    i = 1
    while i < len(words):
        w = words[i]
        if w.had_quote or not _PIPE_SHORT.match(w.val):
            return False
        flags = w.val[1:]
        if head == "sort" and ("o" in flags or "T" in flags):
            return False
        for idx, ch in enumerate(flags):
            if ch in num_opts:
                if idx + 1 == len(flags):
                    if i + 1 >= len(words) or words[i + 1].had_quote or not _NUMERIC.match(words[i + 1].val):
                        return False
                    i += 1
                break
        i += 1
    return True


def mask(cmd: str) -> str:
    """Return cmd with proven-literal search patterns replaced by MASK."""
    if not cmd or "--%" in cmd or any(ch in _BAD_UNICODE or (ch.isspace() and ch not in " \t\n\r") for ch in cmd):
        return cmd
    n, i, all_edits, pending = len(cmd), 0, [], []
    while i < n:
        words, term, i = _lex_stage(cmd, i)
        if not words:
            pending.clear()
            if term in ("STOP", "EOF"):
                break
            continue
        sub = _parse_search(words)
        if sub is not None:
            pending.extend(sub)
        elif not _is_safe_pipe_filter(words):
            pending.clear()
        if term == "STOP":
            break
        if term != "PIPE":
            if pending:
                all_edits.extend(pending)
                pending.clear()
    if not all_edits:
        return cmd
    parts, pos = [], 0
    for start, end in all_edits:
        parts.append(cmd[pos:start])
        parts.append(MASK)
        pos = end
    parts.append(cmd[pos:])
    return "".join(parts)
