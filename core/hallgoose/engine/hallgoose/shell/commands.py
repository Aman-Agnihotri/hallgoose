"""Built-in checks for human-only Hallgoose and GitHub CLI invocations.

Enforces protections directly in the engine so customized deny-commands.txt files
cannot weaken them, blocks leading options (such as '--') and dynamic subcommands,
and avoids matching plain-text mentions inside provably non-executing commands.
"""

from __future__ import annotations

import re

from .. import verdict as V
from . import gitnorm, pswrite, tokens

MAX_DEPTH = 3

HALLGOOSE_ADMIN = frozenset({
    "set-scope", "set-roles", "worktree", "orchestration",
    "install", "add", "remove", "upgrade", "uninstall",
})
HALLGOOSE_PLAIN_OPTS = frozenset({"--version", "--help"})
SAFE_HALLGOOSE_SUBCOMMANDS = frozenset({
    "explain", "selftest", "roles", "evidence", "check",
    "doctor", "guard", "hook", "exchange", "policy",
})

GH_PLAIN_OPTS = frozenset({"--version", "--help"})
GH_HUMAN_TOP = frozenset({"release", "secret"})
GH_HUMAN_REPO = frozenset({"delete", "edit", "rename", "archive"})
SAFE_GH_SUBCOMMANDS = frozenset({
    "agent-task", "alias", "api", "attestation", "auth", "browse", "cache",
    "co", "codespace", "completion", "config", "copilot", "discussion",
    "event", "extension", "gist", "gpg-key", "help", "issue", "label",
    "licenses", "org", "pr", "preview", "project", "repo", "ruleset", "run",
    "search", "skill", "ssh-key", "status", "variable", "version", "workflow",
})

# Commands whose literal arguments are data rather than commands to execute.
# Nested shells, script, strace, watch, xargs, find, sed, awk and unknown launchers
# are intentionally excluded so their string arguments continue to be scanned.
NON_EXECUTING_HEADS = frozenset({
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ripgrep",
    "write-output", "write-host", "select-string", "sls", "findstr",
})
SAFE_GIT_SUBCOMMANDS = frozenset({
    "commit", "grep", "log", "show", "diff", "status", "add", "mv", "rm",
    "rev-parse", "ls-files", "ls-tree", "cat-file", "check-ignore",
    "branch", "tag", "notes", "describe",
})

_PREFIXES = frozenset({"!", "if", "then", "else", "elif", "while", "until", "do", "return"})
_WRAPPERS = pswrite.WRAPPERS | {"sudo"}
_WRAPPER_VALUE_OPTS = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-a", "--argv0"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
                       "-C", "--close-from", "-R", "--chroot", "-D", "--chdir", "-T", "--command-timeout"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "ionice": frozenset({"-c", "--class", "-n", "--classdata"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
}

_HALLGOOSE_BASE = re.compile(r"hallgoose(?:\.(?:py|exe|cmd|bat))?", re.I)
_PYTHON_BASE = re.compile(r"(?:python(?:\d+(?:\.\d+)*)?|py)(?:\.(?:exe|cmd|bat))?", re.I)
_GH_BASE = re.compile(r"gh(?:\.(?:exe|cmd|bat))?", re.I)
_MENTIONS_TARGET = re.compile(r"hallgoose|\bgh\b", re.I)
_DURATION = re.compile(r"\d+(?:\.\d+)?[smhd]?")
_ENV_ASSIGN = re.compile(r"[A-Za-z_]\w*=")
_PY_VER_FLAG = re.compile(r"-\d+(?:\.\d+)*")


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


def _is_dynamic(val: str, literal: bool) -> bool:
    return (not literal) or (not val) or val.startswith(("$", "@", "`")) or "$(" in val


def _unwrap(argv: list[tuple[str, bool]]) -> tuple[int, list[str]]:
    """Skip leading assignments, shell keywords and transparent wrappers.

    Returns (head_index, extra_command_strings) where extra_command_strings holds
    payloads such as 'env -S "..."' that must still be scanned as commands.
    """
    extra: list[str] = []
    i = 0
    if len(argv) > 2 and gitnorm.dequote(argv[0][0]).startswith("$") and gitnorm.dequote(argv[1][0]) == "=":
        i = 2
    while i < len(argv):
        raw = argv[i][0]
        w = gitnorm.dequote(raw)
        if _ENV_ASSIGN.match(w):
            i += 1
            continue
        if w in ("&", "."):
            i += 1
            continue
        name = _head_name(raw)
        if name in _PREFIXES:
            i += 1
            continue
        if name in _WRAPPERS:
            i += 1
            value_opts = _WRAPPER_VALUE_OPTS.get(name, frozenset())
            while i < len(argv):
                tw = gitnorm.dequote(argv[i][0])
                if name == "env" and _ENV_ASSIGN.match(tw):
                    i += 1
                    continue
                if name == "env" and tw in ("-S", "--split-string"):
                    if i + 1 < len(argv):
                        extra.append(argv[i + 1][0])
                        i += 2
                    else:
                        i += 1
                    continue
                if name == "env" and tw.startswith("--split-string="):
                    extra.append(tw.split("=", 1)[1])
                    i += 1
                    continue
                if name == "env" and tw.startswith("-S") and len(tw) > 2:
                    extra.append(tw[2:])
                    i += 1
                    continue
                if tw in value_opts:
                    i += 2 if i + 1 < len(argv) else 1
                    continue
                if tw.startswith("-") or (name == "timeout" and _DURATION.fullmatch(tw)):
                    i += 1
                    continue
                break
            continue
        break
    return i, extra


def _is_hallgoose_module(mod_raw: str) -> bool:
    mod = gitnorm.dequote(mod_raw).lower()
    return mod == "hallgoose" or mod.startswith("hallgoose.")


def _extract_python_hallgoose(argv: list[tuple[str, bool]], start: int) -> list[tuple[str, bool]] | None:
    """Return the argv slice passed to hallgoose when python/py launches it, else None."""
    i = start
    while i < len(argv):
        val, _ = argv[i]
        w = gitnorm.dequote(val)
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
            return argv[i + 2:] if _is_hallgoose_module(argv[i + 1][0]) else None
        if w.startswith("-m"):
            return argv[i + 1:] if _is_hallgoose_module(w[2:]) else None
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
                        return argv[i + 1:] if _is_hallgoose_module(tail) else None
                    if i + 1 >= len(argv):
                        return None
                    return argv[i + 2:] if _is_hallgoose_module(argv[i + 1][0]) else None
                if ch in "XW":
                    i += 1 if idx < len(w) - 1 else 2
                    consumed = True
                    break
            if not consumed:
                i += 1
            continue
        i += 1
    if i < len(argv) and _is_hallgoose(argv[i][0]):
        return argv[i + 1:]
    return None


def _check_hallgoose_args(rest: list[tuple[str, bool]]) -> tuple[V.Verdict | None, str]:
    """Return (verdict, subcommand_name) for a hallgoose invocation."""
    if not rest:
        return None, ""
    val, lit = rest[0]
    word = gitnorm.dequote(val)
    if _is_dynamic(val, lit):
        return V.deny(
            "hallgoose-dynamic-subcommand",
            "the hallgoose subcommand must be a literal word, not a variable, splat or expression.",
            V.EVASION,
        ), ""
    if word.startswith("-"):
        if len(rest) == 1 and lit and word in HALLGOOSE_PLAIN_OPTS:
            return None, word
        return V.deny(
            "hallgoose-global-option",
            f"option '{word}' before the hallgoose subcommand is not allowed; run a plain 'hallgoose <subcommand>'.",
            V.EVASION,
        ), ""
    sub = word.lower()
    if sub in HALLGOOSE_ADMIN:
        return V.deny(
            "hallgoose-admin",
            "changing scopes, roles, worktrees or the hallgoose install is human-only.",
            V.HUMAN_ONLY,
        ), sub
    if sub == "launch":
        return V.deny(
            "hallgoose-launch",
            "starting a role or verifying its sandbox belongs to the person at the keyboard.",
            V.HUMAN_ONLY,
        ), sub
    if sub == "policy" and len(rest) > 1:
        aval, alit = rest[1]
        aw = gitnorm.dequote(aval)
        if _is_dynamic(aval, alit):
            return V.deny(
                "hallgoose-dynamic-subcommand",
                "the hallgoose policy action must be a literal word, not a variable, splat or expression.",
                V.EVASION,
            ), sub
        if aw.startswith("-"):
            if len(rest) == 2 and alit and aw in ("--help", "-h"):
                return None, sub
            return V.deny(
                "hallgoose-global-option",
                f"option '{aw}' before the hallgoose policy action is not allowed; run a plain 'hallgoose policy <action>'.",
                V.EVASION,
            ), sub
        if aw.lower() == "acknowledge":
            return V.deny(
                "hallgoose-admin",
                "acknowledging policy changes is human-only.",
                V.HUMAN_ONLY,
            ), sub
    if sub == "doctor":
        j = 1
        while j < len(rest):
            aval, alit = rest[j]
            aw = gitnorm.dequote(aval)
            al = aw.lower()
            if al in ("--root", "--cockpit"):
                if j + 1 < len(rest) and not gitnorm.dequote(rest[j + 1][0]).startswith("-"):
                    j += 2
                else:
                    j += 1
                continue
            if al.startswith(("--root=", "--cockpit=")):
                j += 1
                continue
            if _is_dynamic(aval, alit):
                return V.deny(
                    "hallgoose-launch",
                    "doctor flags must be literal so sandbox verification cannot be hidden.",
                    V.EVASION,
                ), sub
            if al.startswith("--v"):
                return V.deny(
                    "hallgoose-launch",
                    "starting a role or verifying its sandbox belongs to the person at the keyboard.",
                    V.HUMAN_ONLY,
                ), sub
            j += 1
    return None, sub


def _check_gh_args(rest: list[tuple[str, bool]]) -> tuple[V.Verdict | None, str]:
    """Return (verdict, subcommand_name) for a gh invocation."""
    if not rest:
        return None, ""
    if len(rest) == 1 and rest[0][1] and gitnorm.dequote(rest[0][0]) in GH_PLAIN_OPTS:
        return None, gitnorm.dequote(rest[0][0])
    i = 0
    while i < len(rest):
        val, lit = rest[i]
        word = gitnorm.dequote(val)
        if word in ("-R", "--repo"):
            if i + 1 >= len(rest):
                return V.deny(
                    "gh-global-option",
                    f"option '{word}' before the gh subcommand needs a repository value.",
                    V.EVASION,
                ), ""
            i += 2
            continue
        if word.startswith("--repo=") or (word.startswith("-R") and len(word) > 2):
            i += 1
            continue
        if word.startswith("-"):
            return V.deny(
                "gh-global-option",
                f"option '{word}' before the gh subcommand is not allowed; run a plain 'gh <subcommand>'.",
                V.EVASION,
            ), ""
        break
    if i >= len(rest):
        return None, ""
    val, lit = rest[i]
    word = gitnorm.dequote(val)
    if _is_dynamic(val, lit):
        return V.deny(
            "gh-dynamic-subcommand",
            "the gh subcommand must be a literal word, not a variable, splat or expression.",
            V.EVASION,
        ), ""
    sub = word.lower()
    if sub in GH_HUMAN_TOP:
        return V.deny(
            "gh-human-only",
            "merges, releases, secrets and repository settings are human-only.",
            V.HUMAN_ONLY,
        ), sub
    if sub in ("pr", "repo"):
        j = i + 1
        while j < len(rest):
            aval, alit = rest[j]
            aw = gitnorm.dequote(aval)
            if aw in ("-R", "--repo"):
                if j + 1 >= len(rest):
                    return V.deny(
                        "gh-global-option",
                        f"option '{aw}' before the gh {sub} action needs a repository value.",
                        V.EVASION,
                    ), sub
                j += 2
                continue
            if aw.startswith("--repo=") or (aw.startswith("-R") and len(aw) > 2):
                j += 1
                continue
            break
        if j >= len(rest):
            return None, sub
        if j == len(rest) - 1 and rest[j][1] and gitnorm.dequote(rest[j][0]) in ("--help", "-h"):
            return None, sub
        aval, alit = rest[j]
        aw = gitnorm.dequote(aval)
        if aw.startswith("-"):
            return V.deny(
                "gh-global-option",
                f"option '{aw}' before the gh {sub} action is not allowed; run a plain 'gh {sub} <action>'.",
                V.EVASION,
            ), sub
        if _is_dynamic(aval, alit):
            return V.deny(
                "gh-dynamic-subcommand",
                f"the gh {sub} action must be a literal word, not a variable, splat or expression.",
                V.EVASION,
            ), sub
        action = aw.lower()
        if (sub == "pr" and action == "merge") or (sub == "repo" and action in GH_HUMAN_REPO):
            return V.deny(
                "gh-human-only",
                "merges, releases, secrets and repository settings are human-only.",
                V.HUMAN_ONLY,
            ), sub
    return None, sub


def _extract_substitutions(text: str) -> list[str]:
    """Extract embedded $(...) and backtick command substitution bodies."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if text[i] == "$" and i + 1 < n and text[i + 1] == "(":
            depth = 1
            j = i + 2
            quote = ""
            while j < n and depth > 0:
                ch = text[j]
                if quote:
                    if quote == '"' and ch == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if ch == quote:
                        quote = ""
                elif ch in ("'", '"'):
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            body = text[i + 2:j - 1] if depth == 0 else text[i + 2:]
            if body:
                out.append(body)
            i = j
            continue
        if text[i] == "`":
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "`":
                    break
                j += 1
            body = text[i + 1:j]
            if body:
                out.append(body)
            i = j + 1
            continue
        i += 1
    return out


def _safe_git_call(argv: list[tuple[str, bool]], start: int) -> bool:
    for val, lit in argv[start + 1:]:
        w = gitnorm.dequote(val)
        if w.startswith("-"):
            continue
        return lit and w.lower() in SAFE_GIT_SUBCOMMANDS
    return True


def _check_direct(argv: list[tuple[str, bool]], start: int) -> tuple[V.Verdict | None, bool]:
    """Check one unwrapped argv starting at head index.

    Returns (verdict, is_non_executing).
    """
    head_raw = argv[start][0]
    if _is_hallgoose(head_raw):
        v, sub = _check_hallgoose_args(argv[start + 1:])
        return v, (v is None and (sub in SAFE_HALLGOOSE_SUBCOMMANDS or sub in HALLGOOSE_PLAIN_OPTS))
    if _is_python(head_raw):
        rest = _extract_python_hallgoose(argv, start + 1)
        if rest is not None:
            v, sub = _check_hallgoose_args(rest)
            return v, (v is None and (sub in SAFE_HALLGOOSE_SUBCOMMANDS or sub in HALLGOOSE_PLAIN_OPTS))
        return None, False
    if _is_gh(head_raw):
        v, sub = _check_gh_args(argv[start + 1:])
        return v, (v is None and (sub in SAFE_GH_SUBCOMMANDS or sub in GH_PLAIN_OPTS))
    name = _head_name(head_raw)
    if name in NON_EXECUTING_HEADS:
        return None, True
    if name == "git" and _safe_git_call(argv, start):
        return None, True
    return None, False


def _mentions_target(text: str) -> bool:
    return bool(_MENTIONS_TARGET.search(text) or _MENTIONS_TARGET.search(gitnorm.dequote(text)))


def _check_embedded(text: str, depth: int, *, fail_on_parse: bool = True) -> V.Verdict | None:
    if depth >= MAX_DEPTH or not text.strip():
        return None
    gn = gitnorm.normalize(text)
    if fail_on_parse and gn.deny and gn.deny_rule == "parse-error":
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
    return _scan(gn.command, original=text, depth=depth, fail_on_parse=fail_on_parse)


def _hidden_parts(command: str, hidden: list[int]):
    for start in hidden:
        end = tokens.BOUNDARY.search(command, start)
        yield command[start:end.start() if end else None]


def _continued_parts(original: str):
    for logical in re.split(r"(?<![\\`])\n", original.replace("\r\n", "\n")):
        _, newline, rest = logical.partition("\n")
        if newline:
            yield rest


def _scan(command: str, *, original: str, depth: int, fail_on_parse: bool = True) -> V.Verdict | None:
    allow_blocks = gitnorm.join_continuations(original) == original
    has_markup = any(x in original for x in ("#", "<<", "@'", '@"'))
    hidden: list[int] | None = [] if (not allow_blocks or has_markup) and "\n" in original else None
    try:
        for argv in tokens.invocations(command, allow_blocks=allow_blocks, hidden=hidden):
            if not argv:
                continue
            start, extra = _unwrap(argv)
            for payload in extra:
                v = _check_embedded(payload, depth + 1)
                if v is not None:
                    return v
            if start >= len(argv):
                continue

            v, non_executing = _check_direct(argv, start)
            if v is not None:
                return v

            # Even inside provably non-executing commands, inspect embedded $(...) / `...`.
            for val, lit in argv[start:]:
                if not lit and ("$(" in val or "`" in val):
                    for body in _extract_substitutions(val):
                        v = _check_embedded(body, depth + 1)
                        if v is not None:
                            return v

            if non_executing:
                continue

            # Unfamiliar launcher or wrapper: inspect trailing target tokens and string args.
            for idx in range(start + 1, len(argv)):
                tok = argv[idx][0]
                if _is_hallgoose(tok) or _is_python(tok) or _is_gh(tok):
                    tv, _ = _check_direct(argv, idx)
                    if tv is not None:
                        return tv
            for val, _ in argv[start + 1:]:
                if _mentions_target(val):
                    v = _check_embedded(val, depth + 1)
                    if v is not None:
                        return v
    except ValueError:
        if depth > 0 and fail_on_parse:
            return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
        return None

    if hidden:
        for part in _hidden_parts(command, hidden):
            if _mentions_target(part):
                v = _check_embedded(part, depth + 1, fail_on_parse=False)
                if v is not None:
                    return v
    if not allow_blocks and has_markup:
        for part in _continued_parts(original):
            if _mentions_target(part):
                v = _check_embedded(part, depth + 1, fail_on_parse=False)
                if v is not None:
                    return v
    return None


def check(command: str, *, original: str) -> V.Verdict | None:
    return _scan(command, original=original, depth=0)
