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
TEE = re.compile(SEP + r"tee(?:\s|$)")
TEE_SCRATCH = re.compile(r"tee\s+(?:-a\s+)?(?:/tmp/|/dev/)")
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

    # ---- Layer 2: PowerShell, .NET, archives, links, launchers ----
    for kind, a, b in pswrite.check(cmd):
        if kind == "DENY":
            return V.deny(a, b, V.EVASION)
        if kind == "CHECK_TMP":
            r = ctx.resolve(b)
            if r.kind != "tmp":
                return V.deny("shell-content-write", f"'{a}' writing to '{b}' is not allowed ({r.describe(ctx.root)}); use the file tools, or write only to /tmp or $null.",
                              V.SCOPE, paths=[r.rel or r.abs or b])
        else:
            v = ctx.check_target(f"'{a}'", b)
            if v is not None:
                return v

    # ---- Layer 3: scoped or locked worktree ----
    targets = tokens.redirect_targets(cmd)
    if targets is None:
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)

    if ctx.state.locked:
        for rid, rx, msg in LOCKED:
            if _first(rx, cmd_lines):
                return V.deny(rid, msg + " Stop and hand this step to the implementer.", V.SCOPE, policy=".hallgoose/scope-active.txt (missing)")
    if _first(SED_I, cmd_lines):
        return V.deny("sed-in-place", "in-place sed is not allowed; edit the file with the file tools (they are path-checked).", V.SCOPE)
    if _first(TEE, cmd_lines) and not _first(TEE_SCRATCH, cmd_lines):
        return V.deny("tee-into-repo", "tee into the repository is not allowed; use the file tools, or tee to /tmp.", V.SCOPE)
    for t in targets:
        r = ctx.resolve(t)
        if r.kind != "tmp":
            return V.deny("shell-redirect", f"shell redirection into '{t}' is not allowed ({r.describe(ctx.root)}); use the file tools, or redirect to /tmp or $null. Quoted '>' characters and command substitutions are not treated as redirects.",
                          V.SCOPE, paths=[r.rel or r.abs or t])
    if not ctx.state.locked and _first(GIT_RM_MV, cmd_lines):
        words = tokens.shell_words(cmd)
        if words is None:
            return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
        for w in words:
            if w.startswith("-") or w in ("rm", "mv", "cp", "git", "sudo", "xargs", "find", "&&", "||", ";", "|", "(", ")", "{", "}"):
                continue
            v = ctx.check_target("git rm/mv", w)
            if v is not None:
                return v
    return V.allow()
