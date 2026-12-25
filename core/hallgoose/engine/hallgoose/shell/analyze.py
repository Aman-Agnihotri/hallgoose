"""Shell command analysis: the rev 6.1 bash guard, as one function.

Layers, in order:
  0. git normalisation (every worktree)
  1. the project's human-only list (.hallgoose/deny-commands.txt), then the
     engine's built-in rules for commands that bypass the path checks
  2. PowerShell, .NET, archive, link and launcher analysis (every worktree)
  3. scoped worktree: shell writes into the repo must go through the file
     tools; file-mutating commands are checked against the scope
     locked worktree: read-only, so mutating commands are denied
Parsing a command is early warning, not the boundary: pre-commit and CI judge
what actually changed.
"""

from __future__ import annotations

import re

from .. import verdict as V
from . import commands, gitnorm, lexer, messages, pswrite, searchmask, tokens
from .messages import ATTRIBUTION as ATTRIBUTION

SEP = r"(?:^|[;&|(){}\s])"

# Built-in rules: commands that slip past the path checks. (rule, regex, message)
BUILTIN = [
    ("hallgoose-dashboard", re.compile(SEP + r"(?:\S*[/\\])?hallgoose(?:\.py)?\s+(?:ui|dashboard)(?:\s|$)", re.I),
     "the interactive settings dashboard belongs to a person. Use hallgoose status --all to inspect worktrees."),
    ("hallgoose-launch", re.compile(SEP + r"(?:\S*[/\\])?hallgoose(?:\.py)?\s+(?:launch|doctor\s+[^;&|]*--verify-sandbox)(?:\s|$)"),
     "starting a role or verifying its sandbox belongs to the person at the keyboard."),
    ("git-plumbing", re.compile(SEP + r"git\s+(?:update-index|checkout-index|read-tree|am|replace|filter-repo|update-ref|symbolic-ref)(?:\s|$)"),
     "git plumbing that rewrites the index, refs or working tree is not allowed for any agent."),
    ("dd-write", re.compile(SEP + r"dd\s[^|;&]*of="),
     "'dd of=' writes files outside the path checks; it is not allowed."),
    ("file-placement", re.compile(r"(?:^|[;&|])\s*(?:sudo\s+)?(?:install|rsync)(?:\s|$)"),
     "install/rsync place files outside the path checks; use the file tools."),
    ("patch-apply", re.compile(SEP + r"git\s+apply(?:\s|$)|" + SEP + r"patch(?:\s|$)"),
     "'git apply' and 'patch' bypass the path-checked file tools; make the edits directly."),
    ("inline-interpreter", re.compile(SEP + r"(?:node|nodejs|deno|bun|ts-node|perl|ruby|php)(?:\.exe)?\s(?:[^|;&]*\s)?(?:-[A-Za-z]*[ep]|--eval|--print)(?:[\s='\"]|$)"),
     "inline interpreter code (-e/--eval/-p) is not allowed for any agent; file changes go through the file tools."),
]

GIT_COMMIT = re.compile(SEP + r"git\s+commit", re.I)

SED_I = re.compile(SEP + r"(?:\S*[/\\])?sed(?:\.exe)?\s[^|;&]*-i")
GIT_RM_MV = re.compile(SEP + r"git\s+(?:rm|mv)(?:\s|$)")

LOCKED = [
    ("locked-git-mutation", re.compile(SEP + r"git\s+(?:add|commit|rm|mv|restore|reset|clean|stash|checkout|switch|merge|cherry-pick|tag|branch\s+-[dDm])"),
     "this worktree is locked (no active scope); git changes belong to the implementer's worktree."),
    ("locked-file-mutation", re.compile(SEP + r"(?:chmod|chown|ln|truncate)(?:\s|$)"),
     "this worktree is locked (no active scope); file changes belong to the implementer's worktree."),
    ("locked-install", re.compile(SEP + r"(?:npm|pnpm|yarn)\s+(?:install|ci|i|add|update|uninstall|remove)(?:\s|$)|" + SEP + r"terraform\s+init"),
     "this worktree is locked (no active scope); dependency installs write files and belong to the implementer's worktree."),
]


def _first(regex, lines):
    return any(regex.search(l) for l in lines)


_PS_SQ = frozenset("'\u2018\u2019\u201a\u201b")
_PS_DQ = frozenset('"\u201c\u201d\u201e')


def _has_unquoted_ps_heredoc(s: str) -> bool:
    if "--%" in s or "<<" not in s:
        return False
    i, n, q = 0, len(s), None
    while i < n:
        c = s[i]
        if q is not None:
            if (q is _PS_DQ and c == "`") or (c in q and i + 1 < n and s[i + 1] in q):
                i += 2
                continue
            if c in q:
                q = None
        elif c == "`":
            i += 2
            continue
        elif c in _PS_SQ or c in _PS_DQ:
            q = _PS_SQ if c in _PS_SQ else _PS_DQ
        elif s[i:i + 2] == "<<" and (i == 0 or s[i - 1] in " \t\r\n;|&({"):
            return True
        i += 1
    return False


def _pick_verdict(orig: V.Verdict, lex_verdicts: list[V.Verdict]) -> V.Verdict:
    """Combine the original-text backstop verdict and dialect-lexed verdicts without
    ever relaxing a denial from orig. Concrete mandatory protection hits win over a
    cross-dialect parse-error; parse-error remains non-relaxable in every mode."""
    for v in lex_verdicts:
        if v.denied and v.category not in V.RELAXABLE and v.rule != "parse-error":
            return v
    for v in lex_verdicts:
        if v.denied and v.category not in V.RELAXABLE:
            return v
    if orig.denied:
        return orig
    for v in lex_verdicts:
        if v.denied:
            return v
    return V.allow()


def analyze(command: str, ctx) -> V.Verdict:
    """ctx provides: policy, state, check_target(label, raw) -> Verdict|None, resolve(raw)."""
    if not command.strip():
        return V.allow()
    if len(command) > lexer.MAX_INPUT:
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)

    # Backstop: always run original-text checks first (retained for all of 0.2.7).
    orig = _analyze_single(command, ctx, lexed=False)
    if orig.denied and orig.category not in V.RELAXABLE:
        return orig

    dialect = ctx.request.get("dialect") if isinstance(getattr(ctx, "request", None), dict) else None
    parse_message = gitnorm.PARSE_MSG
    if "<<" in command and _first(GIT_COMMIT, gitnorm.normalize(command).lines):
        parse_message += " Use repeated inline -m arguments for commit messages."

    views = lexer.lex_views(command, dialect)
    by_dialect: dict[str, list[lexer.LexResult]] = {}
    for lx in views:
        by_dialect.setdefault(lx.dialect, []).append(lx)

    seen_texts = {command}
    seen_piped: set[str] = set()
    dialect_verdicts: dict[str, list[V.Verdict]] = {d: [] for d in by_dialect}
    dialect_amb: dict[str, list[lexer.LexResult]] = {d: [] for d in by_dialect}

    def _check_piped_text(text: str, out: list[V.Verdict]) -> None:
        if not text.strip() or text in seen_piped:
            return
        seen_piped.add(text)
        t_norm = gitnorm.normalize(text).command
        for kind, rule, msg in pswrite.check(t_norm, check_piped=True):
            if kind == "DENY" and rule == "stdin-script":
                out.append(V.deny(rule, msg, V.EVASION))
                return

    for d, d_views in by_dialect.items():
        for lx in d_views:
            if lx.ambiguous:
                dialect_amb[d].append(lx)
                continue
            if lx.executable.strip() and lx.executable not in seen_texts:
                seen_texts.add(lx.executable)
                v = _analyze_single(lx.executable, ctx, lexed=True)
                if v.denied:
                    dialect_verdicts[d].append(v)
            for sub in lx.substitutions:
                if sub.strip() and sub not in seen_texts:
                    seen_texts.add(sub)
                    v = _analyze_single(sub, ctx, lexed=True)
                    if v.denied:
                        dialect_verdicts[d].append(v)
            for t in (lx.executable, *lx.substitutions):
                if d == "powershell" and _has_unquoted_ps_heredoc(t):
                    bx = lexer.lex(t, "bash")
                    if not bx.ambiguous and "__HG_HD__" in bx.executable:
                        for bt in (bx.executable, *bx.substitutions):
                            _check_piped_text(bt, dialect_verdicts[d])
                        continue
                _check_piped_text(t, dialect_verdicts[d])

    suppressed_dialects: set[str] = set()
    prefix_verdicts: list[V.Verdict] = []
    if len(by_dialect) == 2:
        d_names = list(by_dialect)
        for d_err, d_ok in ((d_names[0], d_names[1]), (d_names[1], d_names[0])):
            ambs = dialect_amb[d_err]
            if (
                ambs
                and not dialect_verdicts[d_err]
                and all(lx.syntax_error and lx.error_pos >= 0 for lx in ambs)
                and not dialect_amb[d_ok]
                and not dialect_verdicts[d_ok]
            ):
                err_pos = min(lx.error_pos for lx in ambs)
                if d_err == "powershell":
                    line_start = max(command.rfind("\n", 0, err_pos), command.rfind("\r", 0, err_pos)) + 1
                else:
                    line_start = command.rfind("\n", 0, err_pos) + 1
                prefix = command[:line_start]
                prefix_ok = True
                if prefix.strip():
                    p_orig = _analyze_single(prefix, ctx, lexed=False)
                    if p_orig.denied:
                        prefix_verdicts.append(p_orig)
                        prefix_ok = False
                    p_views = lexer.lex_views(prefix, d_err)
                    if any(pv.ambiguous for pv in p_views):
                        prefix_ok = False
                    else:
                        p_seen = {prefix}
                        for pv in p_views:
                            if pv.executable.strip() and pv.executable not in p_seen:
                                p_seen.add(pv.executable)
                                v = _analyze_single(pv.executable, ctx, lexed=True)
                                if v.denied:
                                    prefix_verdicts.append(v)
                                    prefix_ok = False
                            for sub in pv.substitutions:
                                if sub.strip() and sub not in p_seen:
                                    p_seen.add(sub)
                                    v = _analyze_single(sub, ctx, lexed=True)
                                    if v.denied:
                                        prefix_verdicts.append(v)
                                        prefix_ok = False
                if prefix_ok:
                    suppressed_dialects.add(d_err)

    lex_verdicts: list[V.Verdict] = list(prefix_verdicts)
    for d in by_dialect:
        lex_verdicts.extend(dialect_verdicts[d])
        if dialect_amb[d] and d not in suppressed_dialects:
            lex_verdicts.append(V.deny("parse-error", parse_message, V.EVASION))

    return _pick_verdict(orig, lex_verdicts)


def _analyze_single(command: str, ctx, *, lexed: bool = False) -> V.Verdict:
    if not command.strip():
        return V.allow()
    pol = ctx.policy

    # ---- Layer 0: git normalisation ----
    gn = gitnorm.normalize(command)
    if gn.deny:
        return V.deny(gn.deny_rule, gn.deny, gn.deny_category)
    for d in gn.cdirs:
        r = ctx.resolve(d)
        if not (r.kind == "repo" and r.rel == "."):
            return V.deny("git-dash-c", f"'git -C {d}' is not allowed for any agent; run git from the repository root (-C may only name the root).", V.EVASION)
    cmd = gn.command
    masked = searchmask.mask(cmd) if "`" not in command and gitnorm.join_continuations(command) == command else cmd
    if masked != cmd:
        lines = gitnorm.normalize(masked).lines
        rule_cmd_lines = masked.split("\n")
    else:
        lines = gn.lines
        rule_cmd_lines = cmd.split("\n")
    cmd_lines = cmd.split("\n")

    # ---- Layer 1: human-only list (data) ----
    for rule in pol.deny_rules:
        if _first(rule.regex, lines):
            return V.deny(rule.id, rule.reason, V.HUMAN_ONLY, policy=".hallgoose/deny-commands.txt")

    # Built-in backstops for hallgoose-admin and gh-human-only run whatever deny-commands.txt says.
    for rid, rx, msg in commands.BACKSTOP_DENY:
        if _first(rx, lines):
            return V.deny(rid, msg, V.HUMAN_ONLY)

    if pol.commit_mode == "human" and _first(GIT_COMMIT, lines):
        return V.deny("commit-human-only", "commits are human-only in this project (commits.mode = \"human\").",
                      V.HUMAN_ONLY, policy=".hallgoose/config.toml")

    denied = commands.check(masked, original=command)
    if denied:
        return denied

    dialect = ctx.request.get("dialect") if isinstance(getattr(ctx, "request", None), dict) else None
    denied = messages.check(cmd, pol.forbid_attribution, original=command, dialect=dialect, use_lexer=not lexed)
    if denied:
        return denied

    for rid, rx, msg in BUILTIN:
        if _first(rx, lines):
            return V.deny(rid, msg, V.EVASION)

    # ---- Layers 2 and 3 ----
    # Every write target is checked. A mandatory deny (protected file, secret, outside the
    # repository, evasion) returns at once; scope denies are collected, so audit mode can only
    # relax a command after every mandatory protection was checked.
    found: list[V.Verdict] = []

    def take(v):
        """Returns v when it must be reported now; collects relaxable denies."""
        if v is None or not v.denied:
            return None
        if v.category not in V.RELAXABLE:
            return v
        found.append(v)
        return None

    def scratch_only(label, raw, rule, message):
        """A shell write that may only go to scratch. Protected targets keep their own rule."""
        r = ctx.resolve(raw)
        if r.kind == "tmp":
            return None
        prot = ctx.check_target(label, raw)
        if prot is not None and prot.category not in V.RELAXABLE:
            return prot
        return V.deny(rule, message.format(target=raw, where=r.describe(ctx.root)), V.SCOPE,
                      paths=[r.rel or r.abs or raw])

    parse_message = gitnorm.PARSE_MSG
    if "<<" in command and _first(GIT_COMMIT, lines):
        parse_message += " Use repeated inline -m arguments for commit messages."

    for kind, a, b in pswrite.check(cmd):
        if kind == "DENY":
            return V.deny(a, parse_message if a == "parse-error" else b, V.EVASION)
        if kind == "CHECK_TMP":
            m = take(scratch_only(f"'{a}'", b, "shell-content-write",
                                  f"'{a}' writing to '{{target}}' is not allowed ({{where}}); use the file tools, or write only to /tmp or $null."))
        else:
            v = ctx.check_target(f"'{a}'", b)
            if v is not None and v.rule == "locked-worktree" and re.split(r"[\\/]", a.lower())[-1] in ("chmod", "chmod.exe"):
                v = V.deny("locked-file-mutation", v.reason, v.category, v.policy, v.paths)
            m = take(v)
        if m:
            return m

    targets = tokens.redirect_targets(cmd)
    if targets is None:
        return V.deny("parse-error", parse_message, V.EVASION)
    words = tokens.shell_words(cmd)
    if words is None:
        return V.deny("parse-error", parse_message, V.EVASION)

    for t in targets:
        m = take(scratch_only("shell redirection", t, "shell-redirect",
                              "shell redirection into '{target}' is not allowed ({where}); use the file tools, or redirect to /tmp or $null. "
                              "Quoted '>' characters and command substitutions are not treated as redirects."))
        if m:
            return m

    for sed_files in _sed_in_place_checks(cmd, cmd_lines, words):
        for f in sed_files:
            m = take(scratch_only("sed -i", f, "sed-in-place", "in-place sed on '{target}' is not allowed; edit the file with the file tools (they are path-checked)."))
            if m:
                return m
        if not sed_files:
            found.append(V.deny("sed-in-place", "in-place sed is not allowed; edit the file with the file tools (they are path-checked).", V.SCOPE))

    for f in _args_after(words, "tee"):
        m = take(scratch_only("tee", f, "tee-into-repo", "tee into '{target}' is not allowed; use the file tools, or tee to /tmp."))
        if m:
            return m

    if ctx.state.locked:
        for rid, rx, msg in LOCKED:
            if _first(rx, rule_cmd_lines):
                found.append(V.deny(rid, msg + " Stop and hand this step to the implementer.", V.GUARD if ctx.state.role else V.SCOPE,
                                    policy=".hallgoose/scope-active.txt (missing)"))
    elif _first(GIT_RM_MV, rule_cmd_lines):
        for w in words:
            if w.startswith("-") or w in ("rm", "mv", "cp", "git", "sudo", "xargs", "find") or w in OPERATORS or REDIR_WORD.match(w):
                continue
            m = take(ctx.check_target("git rm/mv", w))
            if m:
                return m

    # Branch restrictions are mandatory in every mode: an agent commits only on the
    # work/<scope> branch of the active scope, and never in a locked worktree.
    if _first(GIT_COMMIT, lines):
        if ctx.state.scope:
            v = ctx.check_commit_branch()
            if v is not None:
                return v
        elif ctx.state.locked:
            return V.deny("commit-locked", "this worktree is locked (no active scope), so agents cannot commit here, in any mode. "
                          "Commits belong on the implementer's work/<scope> branch.", V.BRANCH, ".hallgoose/scope-active.txt (missing)")

    return found[0] if found else V.allow()


OPERATORS = {"&&", "||", ";", "|", "(", ")", "{", "}", "&", "$(", "@(", "\n"}
_SED_END_OPS = {"&&", "||", ";", "|", "&", ")", "\n"}
REDIR_WORD = re.compile(r"^[0-9*&]?>")
_SED_SHORT_NO_VAL = frozenset("nErsuzb")
_SED_SHORT_VAL = frozenset("efl")


def _args_after(words: list[str], command: str) -> list[str]:
    """File arguments of every 'command' in the word list (flags and redirections skipped)."""
    out = []
    i = 0
    while i < len(words):
        if re.split(r"[\\/]", words[i].lower())[-1] in (command, command + ".exe"):
            j = i + 1
            while j < len(words) and words[j] not in OPERATORS:
                w = words[j]
                if REDIR_WORD.match(w):
                    j += 2 if w in (">", ">>", "1>", "2>", "&>", "*>") else 1
                    continue
                if not w.startswith("-"):
                    out.append(w)
                j += 1
            i = j
        i += 1
    return out


def _is_sed_cmd(word: str) -> bool:
    low = word.lower()
    if re.split(r"[\\/]", low)[-1] in ("sed", "sed.exe"):
        return True
    if "`" in word or "\\" in word:
        unesc = re.sub(r"[`\\]", "", low)
        if unesc in ("sed", "sed.exe"):
            return True
    return False


def _is_sed_long_prefix(opt: str, full: str, min_len: int) -> bool:
    return len(opt) >= min_len and full.startswith(opt)


def _is_op(tok: tuple[str, bool], ops: set[str]) -> bool:
    return not tok[1] and tok[0] in ops


def _sed_invocations(tokens_marked: list[tuple[str, bool]]) -> list[tuple[str, list[str]]]:
    """Parse every sed invocation in a marked (word, had_quotes) token sequence.

    Returns (status, file_args) tuples where status is 'in_place', 'read_only', or 'unclear'.
    A quoted token is never an operator. 'read_only' is returned only when the parse
    reaches a real command end (end of input or _SED_END_OPS) without encountering
    unquoted substitutions/braces/backticks or a quoted expansion that can produce -i.
    """
    out: list[tuple[str, list[str]]] = []
    i, n = 0, len(tokens_marked)
    while i < n:
        if _is_sed_cmd(tokens_marked[i][0]):
            j = i + 1
            in_place = False
            unclear = False
            script_given = False
            end_opts = False
            args: list[str] = []
            while j < n and not _is_op(tokens_marked[j], OPERATORS):
                w, quoted = tokens_marked[j]
                if not quoted and REDIR_WORD.match(w):
                    if w in (">", ">>", "1>", "2>", "&>", "*>") and j + 1 < n and not _is_op(tokens_marked[j + 1], OPERATORS):
                        j += 2
                    else:
                        j += 1
                    continue
                if not quoted and w in ("<", "<<", "<<<", "0<"):
                    j += 2 if (j + 1 < n and not _is_op(tokens_marked[j + 1], OPERATORS)) else 1
                    continue
                if not quoted and w.startswith("<"):
                    j += 1
                    continue
                if not quoted and ("`" in w or w.startswith("\\") or (w.startswith("-") and "\\" in w)):
                    unclear = True
                if (
                    quoted
                    and not end_opts
                    and w.startswith(("$", "`"))
                    and ("$(" in w or "${" in w or "`" in w)
                    and ("-i" in w or "--i" in w)
                ):
                    unclear = True
                if end_opts or not w.startswith("-") or w == "-":
                    args.append(w)
                    j += 1
                    continue
                if w == "--":
                    end_opts = True
                    j += 1
                    continue
                if w.startswith("--"):
                    opt, eq, _ = w.partition("=")
                    if _is_sed_long_prefix(opt, "--in-place", 3):
                        in_place = True
                    elif _is_sed_long_prefix(opt, "--expression", 3) or _is_sed_long_prefix(opt, "--file", 4):
                        script_given = True
                        if not eq and j + 1 < n:
                            if not _is_op(tokens_marked[j + 1], OPERATORS):
                                j += 1
                            elif not _is_op(tokens_marked[j + 1], _SED_END_OPS):
                                unclear = True
                    elif _is_sed_long_prefix(opt, "--line-length", 3):
                        if not eq and j + 1 < n:
                            if not _is_op(tokens_marked[j + 1], OPERATORS):
                                j += 1
                            elif not _is_op(tokens_marked[j + 1], _SED_END_OPS):
                                unclear = True
                    j += 1
                    continue
                k = 1
                while k < len(w):
                    ch = w[k]
                    if ch in _SED_SHORT_NO_VAL:
                        k += 1
                        continue
                    if ch in _SED_SHORT_VAL:
                        if ch in ("e", "f"):
                            script_given = True
                        if k + 1 == len(w) and j + 1 < n:
                            if not _is_op(tokens_marked[j + 1], OPERATORS):
                                j += 1
                            elif not _is_op(tokens_marked[j + 1], _SED_END_OPS):
                                unclear = True
                        break
                    in_place = True
                    break
                j += 1
            prev_escaped = j < n and j > i + 1 and tokens_marked[j - 1][0].endswith("\\")
            stopped_at_real_end = (j >= n) or (_is_op(tokens_marked[j], _SED_END_OPS) and not prev_escaped)
            if in_place:
                status = "in_place"
            elif unclear or not stopped_at_real_end:
                status = "unclear"
            else:
                status = "read_only"
            out.append((status, args if script_given else args[1:]))
            i = max(j, i + 1)
            continue
        i += 1
    return out


def _sed_fallback_files(tokens_marked: list[tuple[str, bool]] | None, full_words: list[str]) -> list[str]:
    """Conservative target extraction when an unclear or unparseable line triggers SED_I."""
    if tokens_marked is None:
        return _sed_files(full_words)
    out: list[str] = []
    i, n = 0, len(tokens_marked)
    while i < n:
        if _is_sed_cmd(tokens_marked[i][0]):
            j = i + 1
            pdepth = 0
            bdepth = 0
            while j < n:
                w, quoted = tokens_marked[j]
                if not quoted:
                    if w in ("(", "$(", "@("):
                        pdepth += 1
                        j += 1
                        continue
                    if w == ")":
                        if pdepth == 0:
                            break
                        pdepth -= 1
                        j += 1
                        continue
                    if w == "{":
                        bdepth += 1
                        j += 1
                        continue
                    if w == "}":
                        if bdepth > 0:
                            bdepth -= 1
                        j += 1
                        continue
                    if pdepth == 0 and w in _SED_END_OPS:
                        break
                    if pdepth == 0 and bdepth == 0:
                        if REDIR_WORD.match(w):
                            j += 2 if w in (">", ">>", "1>", "2>", "&>", "*>") else 1
                            continue
                        if w in ("<", "<<", "<<<", "0<"):
                            j += 2
                            continue
                        if w.startswith("<"):
                            j += 1
                            continue
                if pdepth == 0 and bdepth == 0:
                    if w in ("-e", "-f", "-l", "--expression", "--file", "--line-length"):
                        j += 2
                        continue
                    if w and not w.startswith(("-", "${", "$(", "`")) and w not in ("/", "$"):
                        out.append(w)
                j += 1
            i = max(j, i + 1)
            continue
        i += 1
    return out


def _sed_in_place_checks(cmd: str, cmd_lines: list[str], full_words: list[str]) -> list[list[str]]:
    """Return the target file list for each in-place sed invocation across cmd_lines.

    H50 can only turn a legacy SED_I deny into an allow when the whole sed invocation
    was parsed cleanly to a real command end. Unclear invocations (unquoted $(, (, {, },
    backticks, $'...', etc.) and unparseable lines fall back to SED_I on that line.
    """
    hits: list[list[str]] = []
    per_line = [(ln, None if "$'" in ln else tokens.shell_words(ln, mark_quoted=True)) for ln in cmd_lines]
    if all(lw is not None for _, lw in per_line):
        for ln, lw in per_line:
            line_unclear = False
            for status, files in _sed_invocations(lw):
                if status == "in_place":
                    hits.append(files)
                elif status == "unclear":
                    line_unclear = True
            if line_unclear and SED_I.search(ln):
                hits.append(_sed_fallback_files(lw, full_words))
        return hits

    # At least one line had $' or could not split on its own (e.g. multi-line quoted script).
    ml_words = tokens.shell_words(cmd, keep_newlines=True, mark_quoted=True)
    if ml_words is not None:
        any_unclear = False
        for status, files in _sed_invocations(ml_words):
            if status == "in_place":
                hits.append(files)
            elif status == "unclear":
                any_unclear = True
        for ln, lw in per_line:
            if ("$'" in ln or any_unclear) and SED_I.search(ln):
                hits.append(_sed_fallback_files(lw or tokens.shell_words(ln, mark_quoted=True), full_words))
        return hits

    for ln, lw in per_line:
        if lw is not None:
            line_unclear = False
            for status, files in _sed_invocations(lw):
                if status == "in_place":
                    hits.append(files)
                elif status == "unclear":
                    line_unclear = True
            if line_unclear and SED_I.search(ln):
                hits.append(_sed_fallback_files(lw, full_words))
        elif SED_I.search(ln):
            hits.append(_sed_fallback_files(None, full_words))
    return hits


def _sed_files(words: list[str]) -> list[str]:
    """The files of every in-place sed: its arguments minus the script."""
    marked = [(w, False) for w in words]
    out = []
    for _status, files in _sed_invocations(marked):
        out.extend(files)
    return out
