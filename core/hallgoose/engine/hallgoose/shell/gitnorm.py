"""Git normalisation, ported from rev 6.1.

Rewrites every git invocation in a command line so the human-only rules see
plain "git <subcommand>":
  - git.exe, /usr/bin/git, "C:\\...\\git.exe" and quoted forms become " git"
  - harmless global options (--no-pager, -p, --paginate, ...) are dropped
  - -C <dir> is dropped and the dir is reported (the caller allows only the root)
  - -c, --config-env, --exec-path, --git-dir, --work-tree, --namespace, --bare
    and unknown global options are denied
  - git config writes are denied (agents may only read config)
It also builds the analysis lines the deny list is matched against: the
normalised command and a de-quoted copy (continuations joined; quotes,
backtick and backslash escapes removed), both with ( ) { } as word breaks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

HEAD = re.compile(
    r"""(?P<pre>^|[\s;&|(){}])(?P<head>'(?:[^']*[/\\])?git(?:\.exe|\.cmd|\.bat)?'|"(?:[^"]*[/\\])?git(?:\.exe|\.cmd|\.bat)?"|(?:[^\s'";&|(){}<>]*[/\\])?git(?:\.exe|\.cmd|\.bat)?)(?=[\s;&|(){}]|$)""",
    re.I)
STOP = set(" \t;&|(){}\r\n<>")
UNBAL = "\0UNBAL"
STRIP = {"--no-pager", "-p", "--paginate", "-P", "--no-optional-locks", "--literal-pathspecs",
         "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--no-replace-objects",
         "--no-advice", "--no-lazy-fetch"}
INFO = {"--version", "-v", "--help", "-h", "--html-path", "--man-path", "--info-path"}
DENY_PREFIX = ("--config-env", "--exec-path", "--git-dir", "--work-tree", "--namespace",
               "--super-prefix", "--attr-source", "--list-cmds")
CONFIG_WRITE_FLAGS = {"--add", "--unset", "--unset-all", "--replace-all", "--rename-section",
                      "--remove-section", "-e", "--edit"}
CONFIG_READ_FLAGS = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l",
                     "--get-color", "--get-colorbool"}
CONFIG_VALUE_FLAGS = {"-f", "--file", "--blob", "--type", "--default", "--comment", "-t"}
CONFIG_WRITE_SUBS = {"set", "unset", "rename-section", "remove-section", "edit"}
CONFIG_READ_SUBS = {"get", "list"}

PARSE_MSG = "the command could not be safely parsed (unbalanced quoting); rephrase it plainly."


@dataclass
class GitNorm:
    command: str                       # the normalised command
    lines: list[str]                   # analysis lines for the deny list
    cdirs: list[str] = field(default_factory=list)
    deny_rule: str = ""
    deny_category: str = ""
    deny: str = ""


def join_continuations(t: str) -> str:
    return re.sub(r"[`\\]\r?\n", " ", t)


def dequote(t: str) -> str:
    t = re.sub(r"`(?=[A-Za-z0-9_.-])", "", t)
    t = re.sub(r"(?<=[A-Za-z0-9_])\\(?=[A-Za-z0-9_])", "", t)
    return t.replace("'", "").replace('"', "")


def quoted_positions(t: str) -> list[bool]:
    inside = [False] * (len(t) + 1)
    i, n = 0, len(t)
    while i < n:
        c = t[i]
        if c in "'\"":
            q = c
            j = i + 1
            while j < n and t[j] != q:
                if q == '"' and t[j] in "`\\" and j + 1 < n:
                    j += 1
                j += 1
            for k in range(i + 1, min(j, n)):
                inside[k] = True
            i = j + 1
            continue
        i += 1
    return inside


def _normalize(s: str):
    inside = quoted_positions(s)

    def read_tok(i):
        n = len(s)
        j = i
        while j < n and s[j] in " \t":
            j += 1
        if j >= n or s[j] in ";&|(){}\r\n<>":
            return None, j, j
        k = j
        buf = []
        while k < n and s[k] not in STOP:
            ch = s[k]
            if ch in "'\"":
                q = ch
                k += 1
                while k < n and s[k] != q:
                    buf.append(s[k])
                    k += 1
                if k >= n:
                    return UNBAL, j, k
                k += 1
            elif ch == "`" and k + 1 < n:
                buf.append(s[k + 1])
                k += 2
            else:
                buf.append(ch)
                k += 1
        return "".join(buf), j, k

    edits = []
    cdirs = []
    deny = ("", "", "")  # rule, category, message
    done_until = 0
    for m in HEAD.finditer(s):
        if deny[0]:
            break
        hs, he = m.start("head"), m.end("head")
        if hs < done_until or inside[hs]:
            continue
        edits.append((hs, he, " git"))
        pos = he
        while True:
            tok, ts, te = read_tok(pos)
            if tok is None:
                break
            if tok == UNBAL:
                deny = ("parse-error", "evasion", PARSE_MSG)
                break
            if tok in STRIP:
                edits.append((ts, te, ""))
                pos = te
                continue
            if tok == "-C":
                d, _ds, de = read_tok(te)
                if d is None or d == UNBAL:
                    deny = ("git-dash-c", "evasion", "'git -C' needs a directory; run git from the repository root.")
                    break
                cdirs.append(d)
                edits.append((ts, de, ""))
                pos = de
                continue
            if tok.startswith("-c") or tok.startswith(DENY_PREFIX) or tok == "--bare":
                deny = ("git-global-option", "human-only",
                        "git global option '" + tok.split("=")[0] + "' is not allowed for any agent "
                        "(it can change config, hooks, identity or which repository git acts on); run plain git commands.")
                break
            if tok in INFO:
                break
            if tok.startswith("-"):
                deny = ("git-global-option", "evasion",
                        "unrecognised git global option '" + tok + "' before the subcommand; run plain 'git <subcommand>'.")
                break
            if tok[:1] in ("$", "@") or "$(" in tok:
                deny = ("git-dynamic-subcommand", "evasion",
                        "the git subcommand must be a literal word, not a variable, splat or expression ('" + tok + "').")
                break
            if tok == "config":
                args = []
                p = te
                while True:
                    a, _as, ae = read_tok(p)
                    if a is None:
                        break
                    if a == UNBAL:
                        deny = ("parse-error", "evasion", PARSE_MSG)
                        break
                    args.append(a)
                    p = ae
                if not deny[0]:
                    pos_args = []
                    is_read = is_write = False
                    i = 0
                    while i < len(args):
                        a = args[i]
                        if a in CONFIG_VALUE_FLAGS:
                            i += 2
                            continue
                        if a in CONFIG_WRITE_FLAGS or (len(a) >= 4 and a.startswith("--")
                                                       and any(w.startswith(a) for w in CONFIG_WRITE_FLAGS)):
                            is_write = True
                        elif a in CONFIG_READ_FLAGS:
                            is_read = True
                        elif not a.startswith("-"):
                            pos_args.append(a)
                        i += 1
                    if pos_args and pos_args[0] in CONFIG_WRITE_SUBS:
                        is_write = True
                    elif pos_args and pos_args[0] in CONFIG_READ_SUBS:
                        is_read = True
                    elif not is_read and len(pos_args) >= 2:
                        is_write = True
                    if is_write:
                        deny = ("git-config-write", "human-only",
                                "changing git config is human-only; agents may only read it "
                                "(git config --get <key>, git config --list).")
            break
        done_until = pos

    out = s
    for a, b, r in sorted(edits, key=lambda e: e[0], reverse=True):
        out = out[:a] + r + out[b:]
    return out, cdirs, deny


_CF_PREFIX = re.compile(r"^(?:(?:if|then|else|elif|while|until|do|!|coproc)\s+)+")
_PS_VAR = r"(?:\[[^\]]+\]\s*)*(?:\$\{[^}\s;|\r\n()'\"]+\}|\$[A-Za-z0-9_:]+)(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[^\]\r\n;]+\])*"
PS_ASSIGN_PREFIX = re.compile(
    r"^(?:"
    + _PS_VAR + r"(?:\s*,\s*" + _PS_VAR + r")*\s*[+\-*/%]?=(?!=)"
    + r"|return(?=[\s;(]|$))"
)


def _blank(t: str) -> str:
    return re.sub(r"[(){}]", " ", t)


def _control_flow_segments(s: str) -> tuple[list[str], bool, list[str], tuple[str, str, str]]:
    """Extract individual unquoted command segments with leading shell control-flow
    prefixes, PowerShell assignment/return prefixes, and case-arm ')' prefixes stripped,
    so line-anchored deny rules catch commands inside if/for/while/until/case/function/
    subshell/assignment wrappers and before ';'."""
    inside = quoted_positions(s)
    n = len(s)
    raw_segs: list[str] = []
    start = 0
    i = 0
    while i < n:
        if inside[i]:
            i += 1
            continue
        c = s[i]
        if c in ";\r\n{}":
            seg = s[start:i].strip()
            if seg:
                raw_segs.append(seg)
            i += 1
            start = i
            continue
        if s[i:i + 2] in ("&&", "||"):
            seg = s[start:i].strip()
            if seg:
                raw_segs.append(seg)
            i += 2
            start = i
            continue
        if c == "&":
            prev_ch = s[i - 1] if i > 0 else ""
            nxt_ch = s[i + 1] if i + 1 < n else ""
            if prev_ch not in "<>" and nxt_ch != ">":
                seg = s[start:i].strip()
                if seg and not seg.endswith(("=", "(")):
                    raw_segs.append(seg)
                    i += 1
                    start = i
                    continue
        if c == "|":
            seg = s[start:i].strip()
            if seg:
                raw_segs.append(seg)
            i += 1
            start = i
            continue
        i += 1
    tail = s[start:].strip()
    if tail:
        raw_segs.append(tail)

    out: list[str] = []
    seen_out: set[str] = set()
    extra_cdirs: list[str] = []
    extra_deny: tuple[str, str, str] = ("", "", "")
    overflow = False
    _MAX_SEG_CANDS = 64
    for seg in raw_segs:
        seg_in = quoted_positions(seg)
        # Unwrap outer subshell parens `(cmd)`, embedded subshells `coproc name (cmd)`,
        # and extract case-arm / function-header tails after unquoted `)`.
        cands = [seg]

        def add_cand(val: str) -> bool:
            nonlocal overflow
            if not val:
                return True
            if len(cands) >= _MAX_SEG_CANDS:
                overflow = True
                return False
            cands.append(val)
            return True

        # Case arm `case x in pat) cmd`, `(pat) cmd`, `pat) cmd`, or `f() cmd`, plus ` (cmd)`
        depth = 0
        lparen_stack: list[int] = []
        for idx, ch in enumerate(seg):
            if seg_in[idx]:
                continue
            if ch == "(":
                if idx == 0 or seg[idx - 1].isspace() or seg[idx - 1] == "(":
                    lparen_stack.append(idx)
                else:
                    lparen_stack.append(-1)
                depth += 1
            elif ch == ")":
                if depth == 0:
                    after = seg[idx + 1:].strip()
                    if not add_cand(after):
                        break
                    break
                depth -= 1
                open_idx = lparen_stack.pop() if lparen_stack else -1
                if open_idx >= 0 and idx > open_idx + 1:
                    inner = seg[open_idx + 1:idx].strip()
                    if not add_cand(inner):
                        break
                if depth == 0 and (seg.startswith("case ") or seg.startswith("case\t") or re.match(r"^(?:function\s+)?[A-Za-z_]\w*\s*\(\s*\)", seg) or (seg.startswith("(") and idx + 1 < len(seg) and seg[idx + 1:].lstrip()[:1] not in ("", "+", "-", "."))):
                    after = seg[idx + 1:].strip()
                    if not add_cand(after):
                        break

        # Strip PowerShell assignment/return prefix on candidates when RHS is not a plain quoted string.
        for cand in list(cands):
            rest = _CF_PREFIX.sub("", cand).lstrip()
            stripped_any = False
            while True:
                m_ps = PS_ASSIGN_PREFIX.match(rest)
                if not m_ps:
                    break
                stripped_any = True
                rest = rest[m_ps.end():].lstrip()
            if stripped_any and rest and rest[0] not in ("'", '"'):
                if rest[0] in ("&", ".") and len(rest) > 1 and rest[1].isspace():
                    rest = rest[1:].lstrip()
                if rest:
                    add_cand(rest)
                    if "git" in rest.lower():
                        norm_rhs, rhs_cd, rhs_dn = _normalize(rest)
                        if norm_rhs != rest:
                            add_cand(norm_rhs)
                        if rhs_dn[0] and not extra_deny[0]:
                            extra_deny = rhs_dn
                        for d in rhs_cd:
                            if d not in extra_cdirs:
                                extra_cdirs.append(d)

        for cand in cands:
            stripped = _CF_PREFIX.sub("", _blank(cand).lstrip()).lstrip()
            if stripped and stripped not in seen_out:
                seen_out.add(stripped)
                out.append(stripped)
            dq = _CF_PREFIX.sub("", _blank(dequote(cand)).lstrip()).lstrip()
            if dq and dq not in seen_out:
                seen_out.add(dq)
                out.append(dq)
    return out, overflow, extra_cdirs, extra_deny


def normalize(command: str) -> GitNorm:
    joined = join_continuations(command)
    out1, cd1, dn1 = _normalize(joined)
    out2, cd2, dn2 = _normalize(dequote(joined))
    deny = dn1 if dn1[0] else dn2
    # The de-quoted copy drops backslashes inside words, which mangles Windows paths, so its
    # -C dirs count only where they are not just a de-quoted spelling of one already found.
    seen = set(cd1) | {dequote(d) for d in cd1}
    cdirs = cd1 + [d for d in cd2 if d not in seen]
    # Leading whitespace (spaces, tabs, any indentation) is dropped from every analysis line,
    # so a rule anchored at the start of a command sees '  vercel' as 'vercel'.
    base_lines = [l.lstrip() for l in (_blank(out1) + "\n" + _blank(out2)).split("\n")]
    seen_lines = set(base_lines)
    cf_segs, overflow, extra_cdirs, extra_deny = _control_flow_segments(out1)
    for d in extra_cdirs:
        if d not in seen and dequote(d) not in seen:
            seen.add(d)
            cdirs.append(d)
    if not deny[0]:
        if extra_deny[0]:
            deny = extra_deny
        elif overflow:
            deny = ("command-complexity", "evasion",
                    "command has too many nested or grouped sub-expressions to inspect safely; split it into separate commands.")
    for seg in cf_segs:
        if seg not in seen_lines:
            seen_lines.add(seg)
            base_lines.append(seg)
    return GitNorm(out1, base_lines, cdirs, deny[0], deny[1], deny[2])
