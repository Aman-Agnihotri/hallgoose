"""Built-in checks for human-only Hallgoose and GitHub CLI invocations.

Enforces protections directly in the engine so customized deny-commands.txt files
cannot weaken them, retains the original regex backstops (zero deny-to-allow relief
in this patch), blocks leading options (such as '--'), dynamic/brace/glob subcommands,
dynamic/glob/brace/variable program invocations, ANSI-C/locale quoting, here-strings,
export/declare assignments, unquoted option word-splitting and shell aliases, while
avoiding false stops on ordinary flags, search patterns and dynamic args in routine
non-executing commands.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from .. import verdict as V
from . import gitnorm, pswrite, tokens

MAX_DEPTH = 3

SEP = r"(?:^|[;&|\s])"


class Tok(NamedTuple):
    val: str
    literal: bool
    split_risk: bool = False  # True when unquoted $, *, ?, [, {, `, or leading @ can word-split/expand


# Built-in regex backstops matching the shipped deny-commands.txt rules.
# These run unconditionally even if a project customises or empties deny-commands.txt.
BACKSTOP_DENY = (
    ("hallgoose-admin",
     re.compile(SEP + r"(?:\S*[/\\])?hallgoose(?:\.py)?\s+(?:set-scope|set-roles|worktree|orchestration|install|add|remove|upgrade|uninstall)(?:\s|$)"),
     "changing scopes, roles, worktrees or the hallgoose install is human-only."),
    ("gh-human-only",
     re.compile(SEP + r"gh\s+(?:pr\s+merge|release|secret|repo\s+(?:delete|edit|rename|archive))"),
     "merges, releases, secrets and repository settings are human-only."),
)

HALLGOOSE_ADMIN = frozenset({
    "set-scope", "set-roles", "worktree", "orchestration",
    "install", "add", "remove", "upgrade", "uninstall",
})
HALLGOOSE_DASHBOARD = frozenset({"ui", "dashboard"})
HALLGOOSE_PLAIN_OPTS = frozenset({"--version", "--help", "-h"})

GH_PLAIN_OPTS = frozenset({"--version", "--help", "-h"})
GH_HUMAN_TOP = frozenset({"release", "secret"})
GH_HUMAN_REPO = frozenset({"delete", "edit", "rename", "archive"})

# Launchers whose string arguments are directly executed as shell commands.
STRICT_LAUNCHERS = frozenset({
    "script", "bash", "sh", "zsh", "dash", "ksh", "fish", "ash",
    "pwsh", "powershell", "cmd", "eval", "watch", "source",
})

# Variable-definition builtins whose VAR=value arguments can hide executable payloads.
_ASSIGN_BUILTINS = frozenset({"export", "declare", "local", "readonly", "typeset"})

# Non-executing text/inspection commands whose trailing '--', glob or $VAR arguments
# after a literal 'hallgoose'/'gh' word are search patterns or display data when not
# piped into another command or process substitution.
_TEXT_INSPECT_HEADS = frozenset({
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack",
    "ls", "cat", "head", "tail", "less", "more", "wc", "stat", "file",
})
_GIT_READONLY_SUBS = frozenset({
    "grep", "log", "diff", "show", "blame", "status", "branch", "tag", "rev-parse",
})

_PREFIXES = frozenset({"!", "if", "then", "else", "elif", "while", "until", "do", "return"})
_WRAPPERS = pswrite.WRAPPERS | {"sudo", "strace", "ltrace", "setsid", "taskset", "chrt"}
_WRAPPER_VALUE_OPTS = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-a", "--argv0"}),
    "exec": frozenset({"-a"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
                       "-C", "--close-from", "-R", "--chroot", "-D", "--chdir", "-T", "--command-timeout"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "ionice": frozenset({"-c", "--class", "-n", "--classdata"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
    "strace": frozenset({"-o", "-e", "-p", "-s", "-S", "-u", "-P", "-E", "-I", "-O", "-a"}),
    "ltrace": frozenset({"-o", "-e", "-p", "-s", "-u", "-F", "-x", "-l", "-A"}),
    "taskset": frozenset({"-c", "--cpu-list"}),
    "chrt": frozenset({"-p", "--pid"}),
}

_HALLGOOSE_BASE = re.compile(r"hallgoose(?:\.(?:py|exe|cmd|bat))?", re.I)
_PYTHON_BASE = re.compile(r"(?:python(?:\d+(?:\.\d+)*)?|py)(?:\.(?:exe|cmd|bat))?", re.I)
_GH_BASE = re.compile(r"gh(?:\.(?:exe|cmd|bat))?", re.I)
_MENTIONS_TARGET = re.compile(r"hallgoose|\bgh\b|-[A-Za-z]gh\b", re.I)
_DURATION = re.compile(r"\d+(?:\.\d+)?[smhd]?")
_HEX_MASK = re.compile(r"(?:0x)?[0-9a-fA-F]+")
_ENV_ASSIGN = re.compile(r"[A-Za-z_]\w*=")
_PY_VER_FLAG = re.compile(r"-\d+(?:\.\d+)*(?:-(?:32|64|arm64))?", re.I)
_ATTACHED_FLAG = re.compile(r"^(?:--[A-Za-z0-9_-]+=|-[A-Za-z])")
_WIN_DRIVE = re.compile(r"^[A-Za-z]:\\")
_ANSIC_SPAN = re.compile(r"\$'((?:\\.|[^'\\])*)'")

_BOUNDARY_NOBRACE = ";&|()\r\n"
_HERESTR = re.compile(r"(?:[0-9]+)?<<<")
_REDIRECT = re.compile(r"(?:[0-9]+|[&*])?(?:>>|>\||<>|<<-?|(?:>|<)(?:&(?:[0-9]+-?|-)?)?)")
MAX_ENV_SPLICES = 8
_ANSIC_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
                 "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _decode_ansic(raw: str) -> str:
    out: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in _ANSIC_SIMPLE:
                out.append(_ANSIC_SIMPLE[nxt])
                i += 2
                continue
            if nxt == "x":
                m = re.match(r"[0-9A-Fa-f]{1,2}", raw[i + 2:])
                if m:
                    out.append(chr(int(m.group(0), 16)))
                    i += 2 + len(m.group(0))
                    continue
            if nxt in ("u", "U"):
                width = 4 if nxt == "u" else 8
                m = re.match(rf"[0-9A-Fa-f]{{1,{width}}}", raw[i + 2:])
                if m:
                    cp = int(m.group(0), 16)
                    if cp <= 0x10FFFF:
                        out.append(chr(cp))
                        i += 2 + len(m.group(0))
                        continue
            if nxt in "01234567":
                m = re.match(r"[0-7]{1,3}", raw[i + 1:])
                if m:
                    out.append(chr(int(m.group(0), 8) & 0xFF))
                    i += 1 + len(m.group(0))
                    continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def _decode_ansic_spans(text: str) -> str:
    if "$'" not in text:
        return text
    return _ANSIC_SPAN.sub(lambda m: _decode_ansic(m.group(1)), text)


def _posix_dequote(raw: str) -> str:
    """Normalize POSIX backslash escapes (e.g. \\., \\-, leading \\) and quotes."""
    if "\\" in raw and not _WIN_DRIVE.match(raw):
        return gitnorm.dequote(re.sub(r"\\([^\s])", r"\1", raw))
    return gitnorm.dequote(raw)


def _scan_invocations(s: str, *, allow_blocks: bool = True, hidden: list[int] | None = None):
    """Brace-preserving, here-string-preserving and ANSI-C/locale-aware invocation splitter.

    Yields (argv, herestrs) per invocation so here-strings ('<<<' and '<fd><<<') never
    shift positional arguments while their payloads stay available for embedded scanning.
    """
    argv: list[Tok] = []
    herestrs: list[Tok] = []
    redirect = False
    herestr = False
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch in _BOUNDARY_NOBRACE and not s.startswith("&>", i):
            if argv or herestrs:
                yield argv, herestrs
            argv = []
            herestrs = []
            redirect = False
            herestr = False
            i += 1
            continue
        if ch == "{" and (i + 1 == n or s[i + 1].isspace() or s[i + 1] in ";\r\n"):
            if argv or herestrs:
                yield argv, herestrs
            argv = []
            herestrs = []
            redirect = False
            herestr = False
            i += 1
            continue
        if ch == "}" and (i + 1 == n or s[i + 1].isspace() or s[i + 1] in _BOUNDARY_NOBRACE + "}"):
            if argv or herestrs:
                yield argv, herestrs
            argv = []
            herestrs = []
            redirect = False
            herestr = False
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        hs = _HERESTR.match(s, i)
        if hs:
            i = hs.end()
            redirect = False
            herestr = True
            continue
        op = _REDIRECT.match(s, i)
        if op:
            if s.startswith(("<(", ">("), i):
                if argv and i and not s[i - 1].isspace():
                    prev = argv[-1]
                    argv[-1] = Tok(prev.val, False, prev.split_risk)
                else:
                    argv.append(Tok("", False, False))
            redirect = not re.search(r"&(?:\d+-?|-)$", op[0])
            herestr = False
            i = op.end()
            continue
        block = tokens.literal_block(s, i) if allow_blocks else None
        if block:
            value, i = block
            literal = True
            split_risk = False
        else:
            buf: list[str] = []
            literal = True
            split_risk = False
            while i < n and not s[i].isspace() and s[i] not in _BOUNDARY_NOBRACE + "<>":
                c = s[i]
                if c == "$" and i + 1 < n and s[i + 1] == "'":
                    literal = False
                    j = i + 2
                    body_chars: list[str] = []
                    while j < n:
                        if s[j] == "\\" and j + 1 < n:
                            body_chars.append(s[j])
                            body_chars.append(s[j + 1])
                            j += 2
                            continue
                        if s[j] == "'":
                            break
                        body_chars.append(s[j])
                        j += 1
                    if j >= n:
                        raise ValueError(tokens.PARSE_ERROR)
                    buf.append(_decode_ansic("".join(body_chars)))
                    i = j + 1
                    continue
                if c == "$" and i + 1 < n and s[i + 1] == '"':
                    literal = False
                    j = tokens._read_quoted(s, i + 2, '"', buf)
                    if j is None:
                        raise ValueError(tokens.PARSE_ERROR)
                    if hidden is not None:
                        for sep in tokens.BOUNDARY.finditer(s, i + 2, j - 1):
                            hidden.append(sep.end())
                    i = j
                    continue
                if c == "{" or (c == "$" and i + 1 < n and s[i + 1] == "{"):
                    literal = False
                    split_risk = True
                    if c == "$":
                        buf.append("$")
                        i += 1
                    depth = 0
                    while i < n and not s[i].isspace() and s[i] not in _BOUNDARY_NOBRACE + "<>":
                        if s[i] == "{":
                            depth += 1
                        elif s[i] == "}":
                            depth -= 1
                            buf.append("}")
                            i += 1
                            if depth <= 0:
                                break
                            continue
                        buf.append(s[i])
                        i += 1
                    continue
                if c == "}" and (i + 1 == n or s[i + 1].isspace() or s[i + 1] in _BOUNDARY_NOBRACE + "}"):
                    break
                if c in "'\"":
                    j = tokens._read_quoted(s, i + 1, c, buf)
                    if j is None:
                        raise ValueError(tokens.PARSE_ERROR)
                    if hidden is not None:
                        for sep in tokens.BOUNDARY.finditer(s, i + 1, j - 1):
                            hidden.append(sep.end())
                    if c == '"' and re.search(r"[$`]", s[i:j]):
                        literal = False
                    i = j
                    continue
                if c in "$`*?[{}":
                    literal = False
                    split_risk = True
                elif not buf and c == "@" and not s.startswith(('@"', "@(", "@'\n", "@'\r\n"), i):
                    literal = False
                    split_risk = True
                elif c == "\\" or s.startswith(('@"', "@(", "@'\n", "@'\r\n"), i):
                    literal = False
                buf.append(c)
                i += 1
            value = "".join(buf)
        if herestr:
            herestrs.append(Tok(value, literal, split_risk))
        elif not redirect:
            argv.append(Tok(value, literal, split_risk))
        if i < n and s[i] in "({" and not literal:
            argv.append(Tok("$", False, True))
        redirect = False
        herestr = False
    if argv or herestrs:
        yield argv, herestrs


def _strip_ps_call(word: str) -> str:
    if len(word) > 1 and word[0] in "&." and word[1] not in "\\/.":
        return word[1:]
    return word


def _basenames(raw: str) -> tuple[str, ...]:
    cleaned = _strip_ps_call(raw)
    dq = gitnorm.dequote(cleaned)
    b1 = re.split(r"[/\\]", cleaned)[-1]
    b2 = re.split(r"[/\\]", dq)[-1]
    b3 = gitnorm.dequote(re.split(r"/", cleaned)[-1])
    if "\\" in cleaned and not _WIN_DRIVE.match(cleaned):
        b4 = _posix_dequote(cleaned).rsplit("/", 1)[-1]
        return (b1, b2, b3, b4)
    return (b1, b2, b3)


def _matches_base(raw: str, pattern: re.Pattern) -> bool:
    return any(pattern.fullmatch(b) for b in _basenames(raw))


def _is_hallgoose(raw: str) -> bool:
    return _matches_base(raw, _HALLGOOSE_BASE)


def _is_python(raw: str) -> bool:
    return _matches_base(raw, _PYTHON_BASE)


def _is_gh(raw: str) -> bool:
    return _matches_base(raw, _GH_BASE)


def _head_name(raw: str) -> str:
    return re.split(r"[/\\]", gitnorm.dequote(_strip_ps_call(raw)))[-1].lower().removesuffix(".exe")


def _is_dynamic(tok: Tok) -> bool:
    return (not tok.literal) or (not tok.val) or tok.val.startswith(("$", "@", "`")) or "$(" in tok.val


def _is_dynamic_program(tok: Tok) -> bool:
    """True for a glob, brace, variable or substitution in program position.

    Excludes plain Windows backslash paths (which only set literal=False because of '\\').
    """
    if not tok.val:
        return False
    if tok.val.startswith(("$", "@", "`")):
        return True
    return (not tok.literal) and any(ch in tok.val for ch in "*?[{}$`@")


def _splice_env_split(payload: str, tail_argv: list[Tok], extra: list[str]) -> list[Tok] | None:
    """Parse an env -S payload and prepend its words onto tail_argv when it is a single invocation."""
    try:
        invs = list(_scan_invocations(payload, allow_blocks=False))
    except ValueError:
        extra.append(payload)
        return None
    if len(invs) == 1 and not invs[0][1]:
        return invs[0][0] + tail_argv
    extra.append(payload)
    return None


def _has_expansion_meta(tok: Tok) -> bool:
    """True when a non-literal token contains shell expansion/glob/brace/splat metacharacters."""
    return (not tok.literal) and (tok.split_risk or any(ch in tok.val for ch in "$`*?[{}@"))


def _unwrap(argv: list[Tok]) -> tuple[list[Tok], int, list[str], list[str], bool, bool]:
    """Skip leading assignments, shell keywords and transparent wrappers.

    Returns (spliced argv, head_index, strict_extra, assign_rhs, saw_dot, env_overflow).
    """
    argv = list(argv)
    extra: list[str] = []
    assigns: list[str] = []
    saw_dot = False
    env_overflow = False
    i = 0
    if len(argv) > 2 and _posix_dequote(argv[0].val).startswith("$") and _posix_dequote(argv[1].val) == "=":
        i = 2
    while i < len(argv):
        raw = argv[i].val
        w = _posix_dequote(raw)
        if _ENV_ASSIGN.match(w):
            _, rhs = raw.split("=", 1)
            if rhs:
                assigns.append(rhs)
            i += 1
            continue
        if w in ("&", "."):
            if w == ".":
                saw_dot = True
            i += 1
            continue
        name = _head_name(raw)
        if name in _PREFIXES:
            i += 1
            continue
        if name in _WRAPPERS:
            i += 1
            value_opts = _WRAPPER_VALUE_OPTS.get(name, frozenset())
            short_val = {o[1] for o in value_opts if len(o) == 2 and o[0] == "-"}
            saw_cpu_list = False
            saw_positional = False
            env_splices = 0

            def _try_splice(payload: str, tail_argv: list[Tok]) -> bool:
                nonlocal argv, env_splices, env_overflow
                if env_splices >= MAX_ENV_SPLICES:
                    env_overflow = True
                    return False
                merged = _splice_env_split(payload, tail_argv, extra)
                if merged is not None:
                    argv = argv[:i] + merged
                    env_splices += 1
                    return True
                return False

            while i < len(argv):
                traw = argv[i].val
                tw = _posix_dequote(traw)
                if tw == "--":
                    i += 1
                    break
                if name == "env" and _ENV_ASSIGN.match(tw):
                    _, rhs = traw.split("=", 1)
                    if rhs:
                        assigns.append(rhs)
                    i += 1
                    continue
                if name == "env" and tw in ("-S", "--split-string"):
                    if i + 1 < len(argv):
                        if _try_splice(argv[i + 1].val, argv[i + 2:]):
                            continue
                        if env_overflow:
                            break
                        i += 2
                    else:
                        i += 1
                    continue
                if name == "env" and tw.startswith("--split-string="):
                    if _try_splice(tw.split("=", 1)[1], argv[i + 1:]):
                        continue
                    if env_overflow:
                        break
                    i += 1
                    continue
                if name == "env" and tw.startswith("-") and not tw.startswith("--"):
                    # Walk short-option cluster accurately so -uS means --unset=S, not -S.
                    consumed_env = False
                    respliced = False
                    for idx_c, ch in enumerate(tw[1:], 1):
                        if ch in "uCa":
                            i += 1 if idx_c < len(tw) - 1 else (2 if i + 1 < len(argv) else 1)
                            consumed_env = True
                            break
                        if ch == "S":
                            tail = tw[idx_c + 1:]
                            if tail:
                                if _try_splice(tail, argv[i + 1:]):
                                    respliced = True
                                elif not env_overflow:
                                    i += 1
                            elif i + 1 < len(argv):
                                if _try_splice(argv[i + 1].val, argv[i + 2:]):
                                    respliced = True
                                elif not env_overflow:
                                    i += 2
                            else:
                                i += 1
                            consumed_env = True
                            break
                    if env_overflow:
                        break
                    if respliced:
                        continue
                    if not consumed_env:
                        i += 1
                    continue
                if tw in value_opts:
                    if name == "taskset" and tw in ("-c", "--cpu-list"):
                        saw_cpu_list = True
                    i += 2 if i + 1 < len(argv) else 1
                    continue
                if tw.startswith("-") and not tw.startswith("--") and short_val:
                    # Generalized short-option cluster handling (e.g. exec -ca echo, strace -fo echo, taskset -ac 0,1).
                    matched_val = False
                    for idx_c, ch in enumerate(tw[1:], 1):
                        if ch in short_val:
                            if name == "taskset" and ch == "c":
                                saw_cpu_list = True
                            i += 1 if idx_c < len(tw) - 1 else (2 if i + 1 < len(argv) else 1)
                            matched_val = True
                            break
                    if not matched_val:
                        i += 1
                    continue
                if tw.startswith("-"):
                    if name == "taskset" and tw.startswith(("-c", "--cpu-list=")):
                        saw_cpu_list = True
                    i += 1
                    continue
                if name == "timeout" and _DURATION.fullmatch(tw):
                    i += 1
                    continue
                if name == "taskset" and not saw_cpu_list and not saw_positional and _HEX_MASK.fullmatch(tw):
                    saw_positional = True
                    i += 1
                    continue
                if name == "chrt" and not saw_positional and tw.isdigit():
                    saw_positional = True
                    i += 1
                    continue
                break
            if env_overflow:
                break
            continue
        break
    return argv, i, extra, assigns, saw_dot, env_overflow


def _is_hallgoose_module(mod_raw: str) -> bool:
    mod = _posix_dequote(mod_raw).lower()
    return mod == "hallgoose" or mod.startswith("hallgoose.")


def _extract_python_target(argv: list[Tok], start: int) -> tuple[str, list[Tok]] | None:
    """Return ('hallgoose'|'dynamic', rest) when python/py runs hallgoose or a dynamic script/module."""
    i = start
    while i < len(argv):
        tok = argv[i]
        w = _posix_dequote(tok.val)
        if w == "--":
            i += 1
            break
        if not w.startswith("-") or w == "-":
            break
        if w in ("-X", "-W", "--check-hash-based-pycs"):
            i += 2
            continue
        if w.startswith(("--check-hash-based-pycs=", "-X", "-W")):
            i += 1
            continue
        if w == "-m":
            if i + 1 >= len(argv):
                return None
            mt = argv[i + 1]
            if _is_hallgoose_module(mt.val):
                return "hallgoose", argv[i + 2:]
            if _is_dynamic_program(mt):
                return "dynamic", argv[i + 2:]
            return None
        if w.startswith("-m"):
            tail = Tok(w[2:], tok.literal, tok.split_risk)
            if _is_hallgoose_module(tail.val):
                return "hallgoose", argv[i + 1:]
            if _is_dynamic_program(tail):
                return "dynamic", argv[i + 1:]
            return None
        if w == "-c" or w.startswith("-c"):
            return None
        if _PY_VER_FLAG.fullmatch(w):
            i += 1
            continue
        if not w.startswith("--"):
            consumed = False
            for idx, ch in enumerate(w[1:], 1):
                if ch == "c":
                    return None
                if ch == "m":
                    tail = w[idx + 1:]
                    if tail:
                        if _is_hallgoose_module(tail):
                            return "hallgoose", argv[i + 1:]
                        if _is_dynamic_program(Tok(tail, tok.literal, tok.split_risk)):
                            return "dynamic", argv[i + 1:]
                        return None
                    if i + 1 >= len(argv):
                        return None
                    mt = argv[i + 1]
                    if _is_hallgoose_module(mt.val):
                        return "hallgoose", argv[i + 2:]
                    if _is_dynamic_program(mt):
                        return "dynamic", argv[i + 2:]
                    return None
                if ch in "XW":
                    i += 1 if idx < len(w) - 1 else 2
                    consumed = True
                    break
            if not consumed:
                i += 1
            continue
        i += 1
    if i < len(argv):
        st = argv[i]
        if _is_hallgoose(st.val):
            return "hallgoose", argv[i + 1:]
        if _is_dynamic_program(st):
            return "dynamic", argv[i + 1:]
    return None


def _check_doctor_args(rest: list[Tok], *, data_tail: bool = False) -> V.Verdict | None:
    j = 1
    while j < len(rest):
        tok = rest[j]
        aw = _posix_dequote(tok.val)
        al = aw.lower()
        if al in ("--root", "--cockpit"):
            if j + 1 < len(rest) and not _posix_dequote(rest[j + 1].val).startswith("-"):
                if not data_tail and rest[j + 1].split_risk:
                    return V.deny(
                        "hallgoose-launch",
                        f"unquoted expansion after '{aw}' can word-split into sandbox options.",
                        V.EVASION,
                    )
                j += 2
            else:
                j += 1
            continue
        if al.startswith(("--root=", "--cockpit=")):
            if not data_tail and tok.split_risk:
                return V.deny(
                    "hallgoose-launch",
                    "unquoted expansion in doctor option can word-split into sandbox options.",
                    V.EVASION,
                )
            j += 1
            continue
        if not data_tail and _is_dynamic(tok):
            return V.deny(
                "hallgoose-launch",
                "doctor flags must be literal so sandbox verification cannot be hidden.",
                V.EVASION,
            )
        if al.startswith("--v"):
            return V.deny(
                "hallgoose-launch",
                "starting a role or verifying its sandbox belongs to the person at the keyboard.",
                V.HUMAN_ONLY,
            )
        j += 1
    return None


def _check_policy_args(rest: list[Tok], *, strict_options: bool = True, data_tail: bool = False) -> V.Verdict | None:
    """Inspect 'hallgoose policy ...', including options (--all/--project and abbreviations) before the action."""
    if len(rest) <= 1:
        return None
    if len(rest) == 2 and rest[1].literal and gitnorm.dequote(rest[1].val) in ("--help", "-h"):
        return None
    j = 1
    while j < len(rest):
        atok = rest[j]
        aw = _posix_dequote(atok.val)
        al = aw.lower()
        if aw == "--":
            if data_tail:
                return None
            return V.deny(
                "hallgoose-global-option",
                "option '--' before the hallgoose policy action is not allowed; run a plain 'hallgoose policy <action>'.",
                V.EVASION,
            )
        if aw.startswith("-"):
            if strict_options and not data_tail:
                return V.deny(
                    "hallgoose-global-option",
                    f"option '{aw}' before the hallgoose policy action is not allowed; run a plain 'hallgoose policy <action>'.",
                    V.EVASION,
                )
            if not data_tail and _has_expansion_meta(atok):
                return V.deny(
                    "hallgoose-dynamic-subcommand",
                    "the hallgoose policy option must be literal.",
                    V.EVASION,
                )
            if al.startswith("--p") and "=" not in al:
                if j + 1 < len(rest) and not _posix_dequote(rest[j + 1].val).startswith("-"):
                    if not data_tail and rest[j + 1].split_risk:
                        return V.deny(
                            "hallgoose-dynamic-subcommand",
                            "unquoted expansion after '--project' can word-split into a policy action.",
                            V.EVASION,
                        )
                    j += 2
                else:
                    j += 1
                continue
            if al.startswith("--p") and "=" in al:
                if not data_tail and atok.split_risk:
                    return V.deny(
                        "hallgoose-dynamic-subcommand",
                        "unquoted expansion in '--project=' can word-split into a policy action.",
                        V.EVASION,
                    )
                j += 1
                continue
            j += 1
            continue
        break
    if j >= len(rest):
        return None
    atok = rest[j]
    if _is_dynamic(atok):
        if data_tail:
            return None
        return V.deny(
            "hallgoose-dynamic-subcommand",
            "the hallgoose policy action must be a literal word, not a variable, brace, glob, splat or expression.",
            V.EVASION,
        )
    if _posix_dequote(atok.val).lower() == "acknowledge":
        return V.deny(
            "hallgoose-admin",
            "acknowledging policy changes is human-only.",
            V.HUMAN_ONLY,
        )
    return None


def _check_hallgoose_args(rest: list[Tok], *, strict_options: bool = True, data_tail: bool = False) -> V.Verdict | None:
    if not rest:
        return None
    tok = rest[0]
    word = gitnorm.dequote(tok.val)
    if _is_dynamic(tok):
        if data_tail:
            return None
        return V.deny(
            "hallgoose-dynamic-subcommand",
            "the hallgoose subcommand must be a literal word, not a variable, brace, glob, splat or expression.",
            V.EVASION,
        )
    if word.startswith("-"):
        if word == "--":
            if data_tail:
                return None
            return V.deny(
                "hallgoose-global-option",
                "option '--' before the hallgoose subcommand is not allowed; run a plain 'hallgoose <subcommand>'.",
                V.EVASION,
            )
        if not strict_options or data_tail:
            return None
        if len(rest) == 1 and tok.literal and word in HALLGOOSE_PLAIN_OPTS:
            return None
        return V.deny(
            "hallgoose-global-option",
            f"option '{word}' before the hallgoose subcommand is not allowed; run a plain 'hallgoose <subcommand>'.",
            V.EVASION,
        )
    sub = _posix_dequote(tok.val).lower()
    if sub in HALLGOOSE_ADMIN:
        return V.deny(
            "hallgoose-admin",
            "changing scopes, roles, worktrees or the hallgoose install is human-only.",
            V.HUMAN_ONLY,
        )
    if sub == "launch":
        return V.deny(
            "hallgoose-launch",
            "starting a role or verifying its sandbox belongs to the person at the keyboard.",
            V.HUMAN_ONLY,
        )
    if sub in HALLGOOSE_DASHBOARD:
        return V.deny(
            "hallgoose-dashboard",
            "the interactive settings dashboard belongs to a person. Use hallgoose status --all to inspect worktrees.",
            V.HUMAN_ONLY,
        )
    if sub == "policy":
        return _check_policy_args(rest, strict_options=strict_options, data_tail=data_tail)
    if sub == "doctor":
        return _check_doctor_args(rest, data_tail=data_tail)
    return None


def _skip_gh_repo(rest: list[Tok], start: int, *, allow_dash_dash: bool = False,
                  strict_options: bool = True, data_tail: bool = False,
                  context: str = "gh subcommand") -> tuple[int, V.Verdict | None]:
    """Skip leading -R/--repo options (and optional '--' in dynamic-program mode).

    Denies unquoted dynamic expansions (which can word-split into a forbidden subcommand)
    and trailing dynamic -R values with no following subcommand.
    """
    i = start
    while i < len(rest):
        tok = rest[i]
        word = _posix_dequote(tok.val)
        if allow_dash_dash and word == "--":
            i += 1
            continue
        if word in ("-R", "--repo"):
            if i + 1 >= len(rest):
                if strict_options and not data_tail:
                    return i, V.deny(
                        "gh-global-option",
                        f"option '{word}' before the {context} needs a repository value.",
                        V.EVASION,
                    )
                return len(rest), None
            val_tok = rest[i + 1]
            if not data_tail and (val_tok.split_risk or (_is_dynamic(val_tok) and i + 2 >= len(rest))):
                return i, V.deny(
                    "gh-dynamic-subcommand",
                    f"unquoted or trailing dynamic repository value after '{word}' can hide a gh subcommand.",
                    V.EVASION,
                )
            i += 2
            continue
        if word.startswith("--repo=") or (word.startswith("-R") and len(word) > 2):
            if not data_tail and (tok.split_risk or (_is_dynamic(tok) and i + 1 >= len(rest))):
                return i, V.deny(
                    "gh-dynamic-subcommand",
                    "unquoted or trailing dynamic --repo/-R value can hide a gh subcommand.",
                    V.EVASION,
                )
            i += 1
            continue
        break
    return i, None


def _check_gh_args(rest: list[Tok], *, strict_options: bool = True, data_tail: bool = False) -> V.Verdict | None:
    if not rest:
        return None
    if len(rest) == 1 and rest[0].literal and gitnorm.dequote(rest[0].val) in GH_PLAIN_OPTS:
        return None
    i, err = _skip_gh_repo(rest, 0, strict_options=strict_options, data_tail=data_tail, context="gh subcommand")
    if err is not None:
        return err
    if i >= len(rest):
        return None
    tok = rest[i]
    word = _posix_dequote(tok.val)
    if word == "--":
        if data_tail:
            return None
        return V.deny(
            "gh-global-option",
            "option '--' before the gh subcommand is not allowed; run a plain 'gh <subcommand>'.",
            V.EVASION,
        )
    if _is_dynamic(tok):
        if data_tail:
            return None
        return V.deny(
            "gh-dynamic-subcommand",
            "the gh subcommand must be a literal word, not a variable, brace, glob, splat or expression.",
            V.EVASION,
        )
    if word.startswith("-"):
        if strict_options and not data_tail:
            return V.deny(
                "gh-global-option",
                f"option '{word}' before the gh subcommand is not allowed; run a plain 'gh <subcommand>'.",
                V.EVASION,
            )
        return None
    sub = word.lower()
    if sub in GH_HUMAN_TOP:
        return V.deny(
            "gh-human-only",
            "merges, releases, secrets and repository settings are human-only.",
            V.HUMAN_ONLY,
        )
    if sub in ("pr", "repo"):
        j, err = _skip_gh_repo(rest, i + 1, strict_options=strict_options, data_tail=data_tail, context=f"gh {sub} action")
        if err is not None:
            return err
        if j >= len(rest):
            return None
        if j == len(rest) - 1 and rest[j].literal and gitnorm.dequote(rest[j].val) in ("--help", "-h"):
            return None
        atok = rest[j]
        aw = _posix_dequote(atok.val)
        if aw == "--":
            if data_tail:
                return None
            return V.deny(
                "gh-global-option",
                f"option '--' before the gh {sub} action is not allowed; run a plain 'gh {sub} <action>'.",
                V.EVASION,
            )
        if _is_dynamic(atok):
            if data_tail:
                return None
            return V.deny(
                "gh-dynamic-subcommand",
                f"the gh {sub} action must be a literal word, not a variable, brace, glob, splat or expression.",
                V.EVASION,
            )
        if aw.startswith("-"):
            if strict_options and not data_tail:
                return V.deny(
                    "gh-global-option",
                    f"option '{aw}' before the gh {sub} action is not allowed; run a plain 'gh {sub} <action>'.",
                    V.EVASION,
                )
            return None
        action = _posix_dequote(atok.val).lower()
        if (sub == "pr" and action == "merge") or (sub == "repo" and action in GH_HUMAN_REPO):
            return V.deny(
                "gh-human-only",
                "merges, releases, secrets and repository settings are human-only.",
                V.HUMAN_ONLY,
            )
    return None


def _check_dynamic_program_args(rest: list[Tok]) -> V.Verdict | None:
    """Deny a glob, brace or variable program when a human-only Hallgoose or gh action follows."""
    if not rest:
        return None
    i, err = _skip_gh_repo(rest, 0, allow_dash_dash=True, strict_options=False, data_tail=False, context="gh subcommand")
    if err is not None:
        return V.deny("gh-dynamic-program", err.reason, V.EVASION)
    if i >= len(rest):
        return None
    sub = _posix_dequote(rest[i].val).lower()
    if sub in HALLGOOSE_ADMIN or sub == "launch" or sub in HALLGOOSE_DASHBOARD:
        return V.deny(
            "hallgoose-dynamic-program",
            f"invoking a glob, brace or variable program with '{sub}' is not allowed; run plain commands.",
            V.EVASION,
        )
    if sub == "doctor" and _check_doctor_args(rest[i:]) is not None:
        return V.deny(
            "hallgoose-dynamic-program",
            "invoking a glob, brace or variable program with doctor sandbox options is not allowed.",
            V.EVASION,
        )
    if sub == "policy":
        pv = _check_policy_args(rest[i:], strict_options=False, data_tail=False)
        if pv is not None:
            return V.deny(
                "hallgoose-dynamic-program",
                "invoking a glob, brace or variable program with 'policy acknowledge' is not allowed.",
                V.EVASION,
            )
    if sub in GH_HUMAN_TOP:
        return V.deny(
            "gh-dynamic-program",
            f"invoking a glob, brace or variable program with '{sub}' is not allowed.",
            V.EVASION,
        )
    if sub in ("pr", "repo"):
        j, err = _skip_gh_repo(rest, i + 1, allow_dash_dash=True, strict_options=False, data_tail=False, context=f"gh {sub} action")
        if err is not None:
            return V.deny("gh-dynamic-program", err.reason, V.EVASION)
        if j < len(rest):
            atok = rest[j]
            act = _posix_dequote(atok.val).lower()
            if (sub == "pr" and act == "merge") or (sub == "repo" and act in GH_HUMAN_REPO) or _is_dynamic(atok):
                return V.deny(
                    "gh-dynamic-program",
                    f"invoking a glob, brace or variable program with '{sub} {act}' is not allowed.",
                    V.EVASION,
                )
    return None


def _skip_ansic(text: str, i: int) -> int:
    """Advance past an ANSI-C $'...' string starting at index i."""
    n = len(text)
    j = i + 2
    while j < n:
        if text[j] == "\\" and j + 1 < n:
            j += 2
            continue
        if text[j] == "'":
            return j + 1
        j += 1
    return j


def _extract_unquoted_substitutions(text: str, *, allow_blocks: bool = True) -> list[str]:
    """Extract $(...) and backtick command substitution bodies outside single quotes and literal blocks."""
    out: list[str] = []
    i, n = 0, len(text)
    in_double = False
    while i < n:
        ch = text[i]
        if not in_double and allow_blocks:
            block = tokens.literal_block(text, i)
            if block:
                _, i = block
                continue
        if not in_double and ch == "$" and i + 1 < n and text[i + 1] == "'":
            i = _skip_ansic(text, i)
            continue
        if ch == "'" and not in_double:
            j = text.find("'", i + 1)
            if j == -1:
                break
            i = j + 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            depth = 1
            j = i + 2
            quote = ""
            while j < n and depth > 0:
                c = text[j]
                if quote:
                    if quote == '"' and c == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if c == quote:
                        quote = ""
                elif c == "$" and j + 1 < n and text[j + 1] == "'":
                    j = _skip_ansic(text, j)
                    continue
                elif c == "\\" and j + 1 < n:
                    j += 2
                    continue
                elif c in ("'", '"'):
                    quote = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                j += 1
            body = text[i + 2:j - 1] if depth == 0 else text[i + 2:]
            if body:
                out.append(body)
            i = j
            continue
        if ch == "`":
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "`":
                    break
                j += 1
            if j < n:
                body = text[i + 1:j]
                if body:
                    out.append(body)
                i = j + 1
                continue
        i += 1
    return out


def _check_direct(argv: list[Tok], start: int, *, strict_options: bool, depth: int,
                  allow_dynamic_program: bool = True, data_tail: bool = False) -> V.Verdict | None:
    head = argv[start]
    if _is_hallgoose(head.val):
        return _check_hallgoose_args(argv[start + 1:], strict_options=strict_options, data_tail=data_tail)
    if _is_python(head.val):
        target = _extract_python_target(argv, start + 1)
        if target is not None:
            kind, rest = target
            if kind == "hallgoose":
                return _check_hallgoose_args(rest, strict_options=strict_options, data_tail=data_tail)
            if allow_dynamic_program:
                return _check_dynamic_program_args(rest)
        return None
    if _is_gh(head.val):
        return _check_gh_args(argv[start + 1:], strict_options=strict_options, data_tail=data_tail)
    if allow_dynamic_program and _is_dynamic_program(head):
        return _check_dynamic_program_args(argv[start + 1:])
    if allow_dynamic_program and _head_name(head.val) == "alias":
        for tok in argv[start + 1:]:
            if "=" in tok.val:
                _, rhs = tok.val.split("=", 1)
                v = _check_embedded(rhs, depth + 1, strict_options=True)
                if v is not None:
                    return v
                alias_risky = _mentions_target(rhs)
                if not alias_risky and rhs.strip():
                    try:
                        for sub_argv, _ in _scan_invocations(rhs, allow_blocks=False):
                            if not sub_argv:
                                continue
                            sa, ss, _, _, _, s_ov = _unwrap(sub_argv)
                            if s_ov:
                                alias_risky = True
                                break
                            if ss < len(sa):
                                st = sa[ss]
                                if _is_hallgoose(st.val) or _is_gh(st.val) or _is_dynamic_program(st):
                                    alias_risky = True
                                    break
                                if _is_python(st.val) and _extract_python_target(sa, ss + 1) is not None:
                                    alias_risky = True
                                    break
                    except ValueError:
                        alias_risky = True
                if alias_risky:
                    return V.deny(
                        "hallgoose-alias",
                        "defining a shell alias for hallgoose, gh or a dynamic program is not allowed for any agent.",
                        V.EVASION,
                    )
    return None


def _mentions_target(text: str) -> bool:
    if _MENTIONS_TARGET.search(text) or _MENTIONS_TARGET.search(gitnorm.dequote(text)):
        return True
    if "$'" in text:
        decoded = _decode_ansic_spans(text)
        return bool(_MENTIONS_TARGET.search(decoded) or _MENTIONS_TARGET.search(gitnorm.dequote(decoded)))
    return False


def _has_shell_sink(command: str) -> bool:
    """True when an unquoted pipe/process-substitution or live substitution appears in command."""
    i, n = 0, len(command)
    in_double = False
    while i < n:
        ch = command[i]
        if not in_double and ch == "$" and i + 1 < n and command[i + 1] == "'":
            i = _skip_ansic(command, i)
            continue
        if ch == "'" and not in_double:
            j = command.find("'", i + 1)
            if j == -1:
                return True
            i = j + 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "`" or (ch == "$" and i + 1 < n and command[i + 1] == "("):
            return True
        if not in_double and (ch == "|" or command.startswith(("<(", ">("), i)):
            return True
        i += 1
    return False


def _is_text_inspect(argv: list[Tok], start: int) -> bool:
    head = _head_name(argv[start].val)
    if head in _TEXT_INSPECT_HEADS:
        return True
    if head == "git" and start + 1 < len(argv):
        sub = gitnorm.dequote(argv[start + 1].val).lower()
        if sub in _GIT_READONLY_SUBS:
            # git grep -O / --open-files-in-pager executes a command, so never treat as plain data.
            if sub == "grep":
                for tok in argv[start + 2:]:
                    w = _posix_dequote(tok.val)
                    if w == "-O" or w.startswith("-O") or w == "--open-files-in-pager" or w.startswith("--open-files-in-pager="):
                        return False
            return True
    return False


def _check_embedded(text: str, depth: int, *, fail_on_parse: bool = True,
                    strict_options: bool = True, data_tail: bool = False) -> V.Verdict | None:
    if depth >= MAX_DEPTH or not text.strip():
        return None
    gn = gitnorm.normalize(text)
    if fail_on_parse and gn.deny and gn.deny_rule == "parse-error":
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
    if not data_tail:
        for rid, rx, msg in BACKSTOP_DENY:
            if any(rx.search(line) for line in gn.lines):
                return V.deny(rid, msg, V.HUMAN_ONLY)
    return _scan(
        gn.command, original=text, depth=depth,
        fail_on_parse=fail_on_parse, strict_options=strict_options, data_tail=data_tail,
    )


def _hidden_parts(command: str, hidden: list[int]):
    for start in hidden:
        end = tokens.BOUNDARY.search(command, start)
        yield command[start:end.start() if end else None]


def _continued_parts(original: str):
    for logical in re.split(r"(?<![\\`])\n", original.replace("\r\n", "\n")):
        _, newline, rest = logical.partition("\n")
        if newline:
            yield rest


def _scan(command: str, *, original: str, depth: int, fail_on_parse: bool = True,
          strict_options: bool = True, data_tail: bool = False) -> V.Verdict | None:
    allow_blocks = gitnorm.join_continuations(original) == original
    # Check $(...) and backtick command substitutions outside single quotes and literal blocks first.
    if not data_tail and ("$(" in command or "`" in command) and depth < MAX_DEPTH:
        for body in _extract_unquoted_substitutions(command, allow_blocks=allow_blocks):
            v = _check_embedded(body, depth + 1, fail_on_parse=False, strict_options=True)
            if v is not None:
                return v

    has_markup = any(x in original for x in ("#", "<<", "@'", '@"'))
    hidden: list[int] | None = [] if (not allow_blocks or has_markup) and "\n" in original else None
    shell_sink = _has_shell_sink(command)
    try:
        unwrapped = [
            (*_unwrap(raw_argv), herestrs)
            for raw_argv, herestrs in _scan_invocations(command, allow_blocks=allow_blocks, hidden=hidden)
            if raw_argv or herestrs
        ]
        has_strict_pipe = shell_sink and any(
            sd or (s < len(a) and _head_name(a[s].val) in STRICT_LAUNCHERS) for a, s, _, _, sd, _, _ in unwrapped
        )
        for argv, start, extra, assigns, saw_dot, env_overflow, herestrs in unwrapped:
            if env_overflow:
                return V.deny("parse-error", "too many nested 'env -S' options; blocking (fail closed).", V.EVASION)
            for payload in extra:
                v = _check_embedded(payload, depth + 1, strict_options=True)
                if v is not None:
                    return v
            for rhs in assigns:
                if _mentions_target(rhs):
                    v = _check_embedded(rhs, depth + 1, fail_on_parse=False, strict_options=False)
                    if v is not None:
                        return v

            head_name = _head_name(argv[start].val) if start < len(argv) else ""
            child_strict = saw_dot or (head_name in STRICT_LAUNCHERS)
            is_assign_builtin = head_name in _ASSIGN_BUILTINS
            tail_is_data = data_tail or (start < len(argv) and _is_text_inspect(argv, start) and not shell_sink)

            if start < len(argv):
                v = _check_direct(
                    argv, start, strict_options=strict_options, depth=depth,
                    allow_dynamic_program=not data_tail, data_tail=data_tail,
                )
                if v is not None:
                    return v

                # A quoted string that landed at argv[start] (e.g. after splitting awk system("...") on '(').
                head_text = argv[start].val
                if any(ch.isspace() for ch in head_text) and head_text.strip() != command.strip() and _mentions_target(head_text):
                    v = _check_embedded(head_text, depth + 1, fail_on_parse=False, strict_options=strict_options, data_tail=data_tail)
                    if v is not None:
                        return v

                # Trailing target tokens in unknown launchers: never trigger dynamic-program checks on
                # arbitrary arguments; keep admin/launch/gh/--/dynamic checks unless the command is a
                # non-executing text/inspection command with no shell sink.
                for idx in range(start + 1, len(argv)):
                    tok = argv[idx]
                    if _is_hallgoose(tok.val) or _is_python(tok.val) or _is_gh(tok.val):
                        tv = _check_direct(
                            argv, idx, strict_options=child_strict, depth=depth,
                            allow_dynamic_program=False, data_tail=tail_is_data,
                        )
                        if tv is not None:
                            return tv

            # String arguments and out-of-band here-string payloads (export/declare VAR=...,
            # strict launchers, pipelines feeding a strict shell launcher, embedded targets,
            # and attached flags when not plain search data).
            scan_toks = (argv[start + 1:] if start < len(argv) else []) + herestrs
            for tok in scan_toks:
                val = tok.val
                if is_assign_builtin and _ENV_ASSIGN.match(gitnorm.dequote(val)):
                    _, rhs = val.split("=", 1)
                    if rhs and _mentions_target(rhs):
                        v = _check_embedded(rhs, depth + 1, fail_on_parse=False, strict_options=False)
                        if v is not None:
                            return v
                if child_strict and any(ch.isspace() for ch in val):
                    v = _check_embedded(val, depth + 1, fail_on_parse=True, strict_options=True)
                    if v is not None:
                        return v
                    continue
                if has_strict_pipe and any(ch.isspace() for ch in val):
                    v = _check_embedded(val, depth + 1, fail_on_parse=False, strict_options=False)
                    if v is not None:
                        return v
                if _mentions_target(val):
                    v = _check_embedded(
                        val, depth + 1, fail_on_parse=child_strict,
                        strict_options=child_strict, data_tail=tail_is_data,
                    )
                    if v is not None:
                        return v
                    if not tail_is_data:
                        stripped = _ATTACHED_FLAG.sub("", val, count=1)
                        if stripped != val and _mentions_target(stripped):
                            v = _check_embedded(
                                stripped, depth + 1, fail_on_parse=False,
                                strict_options=child_strict, data_tail=False,
                            )
                            if v is not None:
                                return v
    except ValueError:
        if depth > 0 and fail_on_parse:
            return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
        return None

    if hidden:
        for part in _hidden_parts(command, hidden):
            v = _check_embedded(part, depth + 1, fail_on_parse=False, strict_options=True)
            if v is not None:
                return v
    if not allow_blocks and has_markup:
        for part in _continued_parts(original):
            v = _check_embedded(part, depth + 1, fail_on_parse=False, strict_options=True)
            if v is not None:
                return v
    return None


def check(command: str, *, original: str) -> V.Verdict | None:
    return _scan(command, original=original, depth=0, fail_on_parse=True, strict_options=True, data_tail=False)
