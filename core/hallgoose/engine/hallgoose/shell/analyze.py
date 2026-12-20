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
from . import gitnorm, pswrite, tokens

SEP = r"(?:^|[;&|\s])"
ATTRIBUTION = re.compile(r"co-authored-by\s*:|generated\s+with\s.{0,8}(?:claude|antigravity|gemini|copilot|codex)", re.I)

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
    ("inline-interpreter", re.compile(SEP + r"(?:node|nodejs|deno|bun|ts-node|perl|ruby|php)\s(?:[^|;&]*\s)?(?:-[A-Za-z]*[ep]|--eval|--print)(?:[\s=]|$)"),
     "inline interpreter code (-e/--eval/-p) is not allowed for any agent; file changes go through the file tools."),
]

GIT_COMMIT = re.compile(SEP + r"git\s+commit", re.I)
COMMIT_MSG_SOURCE = re.compile(r"(?:^|\s)(?:-F|--file(?:=|\s)|-t|--template(?:=|\s)|-C|--reuse-message|-c\s)")
GH_PR = re.compile(SEP + r"gh\s+pr\s+(?:create|edit|comment|merge)", re.I)
GH_BODY_FILE = re.compile(r"(?:^|\s)(?:--body-file|-F)(?:\s|=)")

SED_I = re.compile(SEP + r"sed\s[^|;&]*-i")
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


def analyze(command: str, ctx) -> V.Verdict:
    """ctx provides: policy, state, check_target(label, raw) -> Verdict|None, resolve(raw)."""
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
    lines = gn.lines
    cmd_lines = cmd.split("\n")

    # ---- Layer 1: human-only list (data) ----
    for rule in pol.deny_rules:
        if _first(rule.regex, lines):
            return V.deny(rule.id, rule.reason, V.HUMAN_ONLY, policy=".hallgoose/deny-commands.txt")

    if pol.commit_mode == "human" and _first(GIT_COMMIT, lines):
        return V.deny("commit-human-only", "commits are human-only in this project (commits.mode = \"human\").",
                      V.HUMAN_ONLY, policy=".hallgoose/config.toml")

    if pol.forbid_attribution:
        for l in lines:
            if GIT_COMMIT.search(l):
                if ATTRIBUTION.search(l):
                    return V.deny("attribution", "commit messages must not contain attribution trailers (Co-Authored-By, Generated with ...). Commit again with a plain message.",
                                  V.HUMAN_ONLY, policy=".hallgoose/config.toml")
                if COMMIT_MSG_SOURCE.search(l):
                    return V.deny("commit-message-source", "git commit must use an inline -m message (message files, templates and reused messages cannot be checked for attribution).",
                                  V.HUMAN_ONLY, policy=".hallgoose/config.toml")
            if GH_PR.search(l):
                if ATTRIBUTION.search(l):
                    return V.deny("attribution", "pull request text must not contain attribution text.", V.HUMAN_ONLY, policy=".hallgoose/config.toml")
                if GH_BODY_FILE.search(l):
                    return V.deny("commit-message-source", "gh pr must use an inline --body (body files cannot be checked for attribution).", V.HUMAN_ONLY, policy=".hallgoose/config.toml")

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

    for kind, a, b in pswrite.check(cmd):
        if kind == "DENY":
            return V.deny(a, b, V.EVASION)
        if kind == "CHECK_TMP":
            m = take(scratch_only(f"'{a}'", b, "shell-content-write",
                                  f"'{a}' writing to '{{target}}' is not allowed ({{where}}); use the file tools, or write only to /tmp or $null."))
        else:
            m = take(ctx.check_target(f"'{a}'", b))
        if m:
            return m

    targets = tokens.redirect_targets(cmd)
    if targets is None:
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
    words = tokens.shell_words(cmd)
    if words is None:
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)

    for t in targets:
        m = take(scratch_only("shell redirection", t, "shell-redirect",
                              "shell redirection into '{target}' is not allowed ({where}); use the file tools, or redirect to /tmp or $null. "
                              "Quoted '>' characters and command substitutions are not treated as redirects."))
        if m:
            return m

    if _first(SED_I, cmd_lines):
        sed_files = _sed_files(words)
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
            if _first(rx, cmd_lines):
                found.append(V.deny(rid, msg + " Stop and hand this step to the implementer.", V.GUARD if ctx.state.role else V.SCOPE,
                                    policy=".hallgoose/scope-active.txt (missing)"))
    elif _first(GIT_RM_MV, cmd_lines):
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


OPERATORS = {"&&", "||", ";", "|", "(", ")", "{", "}", "&", "$(", "@("}
REDIR_WORD = re.compile(r"^[0-9*&]?>")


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


def _sed_files(words: list[str]) -> list[str]:
    """The files of every in-place sed: its arguments minus the script."""
    out = []
    i = 0
    while i < len(words):
        if re.split(r"[\\/]", words[i].lower())[-1] in ("sed", "sed.exe"):
            j = i + 1
            script_given = False
            args = []
            while j < len(words) and words[j] not in OPERATORS:
                w = words[j]
                if REDIR_WORD.match(w):
                    j += 2 if w in (">", ">>", "1>", "2>", "&>", "*>") else 1
                    continue
                if w in ("-e", "-f", "--expression", "--file"):
                    script_given = True
                    j += 2
                    continue
                if w.startswith("--expression=") or w.startswith("--file="):
                    script_given = True
                elif not w.startswith("-"):
                    args.append(w)
                j += 1
            out.extend(args if script_given else args[1:])
            i = j
        i += 1
    return out
