"""The guard engine: one normalised request in, one verdict out.

Request (JSON on stdin, from a harness wrapper):
  {"harness": "claude", "event": "pre_tool", "kind": "shell|write|mcp|subagent|stop",
   "command": "...",                       # shell
   "paths": ["..."],                       # write
   "tool": "mcp__server__tool", "arguments": {...},   # mcp
   "action": "invoke|define", "types": ["implementer"],  # subagent
   "attempt": 1,                           # stop: how many times the stop step ran
   "project_root": "...", "cwd": "..."}
Verdict: {"decision": "allow|deny", "rule": "...", "reason": "HONK. ..."}
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import audit, exchange, globs, holds, mcp_actions, repo
from . import verdict as V
from .paths import Resolver
from .policy import TOOLING_SCOPE, is_canary, Policy, WorktreeState, load_policy, load_state
from .shell import analyze as shell_analyze

KINDS = ("shell", "write", "mcp", "subagent", "stop")
RELAXED_IN_AUDIT = V.RELAXABLE
STOP_AND_REPORT = " Stop and report this; do not retry it another way."
MCP_ATTRIBUTION_TOOLS = re.compile(r"pull_request|pullrequest|merge_request|commit|push_files", re.I)


class Context:
    def __init__(self, request: dict, policy: Policy, state: WorktreeState):
        self.request = request
        self.policy = policy
        self.state = state
        self.resolver = Resolver(request["project_root"], request.get("cwd") or None)
        self.root = self.resolver.root
        self.orchestration = exchange.enabled(self.root)
        self.resolver.evidence = (repo.hallgoose_home() / "evidence").resolve().as_posix()
        if self.orchestration:
            self.resolver.exchange = exchange.directory(self.root).as_posix()
            self.resolver.personal = repo.hallgoose_home().resolve().as_posix()
            from .profiles import home
            self.resolver.codex_home = home().as_posix()

    def resolve(self, raw: str):
        return self.resolver.resolve(raw)

    def check_target(self, label: str, raw: str, *, snapshot=False) -> V.Verdict | None:
        """None when the write may go ahead, else the deny."""
        r = self.resolve(raw)
        if r.kind == "exchange":
            if self.policy.category(r.rel)[0] == "secret":
                return V.deny("secret-file", "exchange files may not hold secrets.", V.SECRET)
            if exchange.permitted(self.root, self.state, r.rel):
                return None
            return V.deny("exchange-rights", f"{self.state.role or 'unassigned'} cannot write '{r.rel}' in the exchange.",
                          V.GUARD, ".hallgoose/role-active.txt", [r.abs])
        if r.kind == "tmp":
            return None
        if r.kind == "outside":
            return V.deny("outside-repo", f"{label} target '{raw}' is outside the repository ({r.describe(self.root)}).",
                          V.OUTSIDE, paths=[r.abs or raw])
        rel = r.rel
        if rel == ".":
            return V.deny("repo-root", f"{label} may not target the repository root.", V.SCOPE, paths=["."])
        pol, st = self.policy, self.state
        cat, pat = pol.category(rel)
        src = pol.category_source(cat, pat)
        if cat == "never":
            if rel == ".git" or rel.startswith(".git/"):
                return V.deny("git-internals", f"'{rel}' is inside .git; no agent may change it.", V.GUARD, src, [rel])
            if is_canary(rel):
                return V.deny("canary", f"'{rel}' is hallgoose's canary: this deny shows the hook runs for this harness. "
                              "Tell the person the canary was denied.", V.GUARD, src, [rel])
            return V.deny("hallgoose-state", f"'{rel}' is local harness or Hallgoose state. Only people may change it.",
                          V.GUARD, src, [rel])
        if cat == "secret":
            return V.deny("secret-file", f"'{rel}' is a secret file; agents may never write it, in any scope or mode.", V.SECRET, src, [rel])
        if not snapshot and holds.migration(rel):
            try:
                holds.live(self.root, pol.migration_register, rel, shell=self.request.get("kind") == "shell")
            except holds.ERRORS as exc:
                return V.deny("migration-hold", str(exc), V.GUARD, pol.migration_register or holds.CONFIG, [rel])
        if cat in ("policy", "guard"):
            if st.scope == TOOLING_SCOPE and globs.match_any(st.globs, rel):
                return None
            what = "project policy" if cat == "policy" else "a guard file"
            rule = "policy-file" if cat == "policy" else "guard-file"
            extra = " Policy changes also need a human reviewer on the pull request." if cat == "policy" else ""
            return V.deny(rule, f"'{rel}' is {what}; only the tooling scope may change it.{extra}",
                          V.POLICY if cat == "policy" else V.GUARD, src, [rel])
        if st.locked:
            return V.deny("locked-worktree", f"this worktree is locked (no active scope), so '{rel}' cannot be written here.",
                          V.GUARD if self.orchestration else V.SCOPE, ".hallgoose/scope-active.txt (missing)", [rel])
        if globs.match_any(st.globs, rel):
            return None
        return V.deny("outside-scope", f"{label} target '{rel}' is outside the write scope '{st.scope}'.",
                      V.GUARD if self.orchestration and st.role else V.SCOPE, f".hallgoose/scopes/{st.scope}.txt", [rel])


    def check_commit_branch(self) -> V.Verdict | None:
        """Agents commit only on the work branch that matches the active scope."""
        want = f"work/{self.state.scope}"
        have = repo.current_branch(self.request["project_root"])
        if have == want:
            return None
        where = "a detached HEAD" if have == "" else (f"branch '{have}'" if have else "an unknown branch")
        return V.deny("commit-wrong-branch", f"agents commit only on {want} for scope '{self.state.scope}', and this worktree is on {where}. "
                      f"Ask a person to run 'hallgoose set-scope {self.state.scope} --branch'. This holds in every mode.", V.BRANCH, ".hallgoose/scope-active.txt")


def _check_write(ctx: Context) -> V.Verdict:
    paths = ctx.request.get("paths")
    if isinstance(paths, str):
        paths = [paths]
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
        return V.deny("missing-path", "the write request names no path.", V.INTERNAL)
    # Every path is checked; the strongest deny wins, whatever the order of the paths.
    v = V.strongest(ctx.check_target("write", p) for p in paths)
    return v or V.allow()


def _check_mcp(ctx: Context) -> V.Verdict:
    tool = str(ctx.request.get("tool") or "").strip()
    if not tool:
        return V.deny("mcp-unknown-tool", "the MCP request names no tool.", V.MCP, ".hallgoose/mcp-policy.txt")
    pol = ctx.policy
    if pol.forbid_attribution and MCP_ATTRIBUTION_TOOLS.search(tool):
        blob = json.dumps(ctx.request.get("arguments") or {})
        if shell_analyze.ATTRIBUTION.search(blob):
            return V.deny("attribution", f"MCP tool '{tool}' arguments contain attribution text (Co-Authored-By, Generated with ...). Commit messages and pull request text must be plain.",
                          V.HUMAN_ONLY, ".hallgoose/config.toml")
    subject = ctx.state.subject
    # Human-only actions are checked before every policy rule: first the engine's built-in
    # classes (merge, push, deploy, ... in any integration's naming), then the human-only
    # lines of mcp-policy.txt, wherever they sit. No allow line can unlock them.
    action = mcp_actions.human_only(tool)
    if action:
        return V.deny("mcp-human-only", f"MCP tool '{tool}' is a human-only action ({action}); no agent may call it, in any mode. "
                      "People merge, push, deploy and release.", V.HUMAN_ONLY, "hallgoose built-in human-only MCP actions")
    for rule in pol.mcp_rules:
        if rule.verdict == "human-only" and rule.subject.fullmatch(subject) and rule.tool.fullmatch(tool):
            return V.deny("mcp-human-only", f"MCP tool '{tool}' is a human-only action (.hallgoose/mcp-policy.txt line {rule.line}); no agent may call it, in any mode.",
                          V.HUMAN_ONLY, ".hallgoose/mcp-policy.txt")
    for rule in pol.mcp_rules:
        if rule.verdict != "human-only" and rule.subject.fullmatch(subject) and rule.tool.fullmatch(tool):
            if rule.verdict == "allow":
                return V.allow(rule="mcp-policy", policy=".hallgoose/mcp-policy.txt")
            return V.deny("mcp-policy", f"MCP tool '{tool}' is denied for '{subject}' by .hallgoose/mcp-policy.txt line {rule.line} ({rule.text}).",
                          V.MCP, ".hallgoose/mcp-policy.txt")
    return V.deny("mcp-unlisted", f"MCP tool '{tool}' is not allowed for '{subject}' by any rule in .hallgoose/mcp-policy.txt (unknown tools are denied).",
                  V.MCP, ".hallgoose/mcp-policy.txt")


def _check_subagent(ctx: Context) -> V.Verdict:
    action = ctx.request.get("action")
    if action == "define":
        return V.deny("subagent-define", "defining new subagents is disabled; use the kit's roles.", V.SUBAGENT)
    types = ctx.request.get("types")
    targets = ctx.request.get("workspaces")
    override = (action == "invoke-in-workspace" and ctx.orchestration and ctx.state.role
                and ctx.request.get("harness") == "antigravity" and isinstance(targets, list)
                and isinstance(types, list) and len(targets) == len(types))
    if (action != "invoke" and not override) or not isinstance(types, list) or not types:
        return V.deny("subagent-shape", "the subagent request has an unknown shape; it is denied until the adapter knows it.", V.SUBAGENT)
    harness = ctx.request.get("harness")
    allowed = ctx.policy.subagents_for(harness)
    for index, t in enumerate(types):
        if not isinstance(t, str) or t.strip() not in allowed or (ctx.orchestration and t != t.strip()):
            where = f"[subagents] allowed, or [subagents.{harness}] allowed for this harness only" if harness in ("claude", "codex", "antigravity") else "[subagents] allowed"
            return V.deny("subagent-type", f"subagent type '{t or '<missing>'}' is not permitted (allowed: {', '.join(allowed)}). "
                          f"A person can add it to {where} in .hallgoose/config.toml.",
                          V.SUBAGENT, ".hallgoose/config.toml")
        if ctx.orchestration:
            target = targets[index] if override else ""
            if target:
                if not isinstance(target, str) or not exchange.verified_workspace(ctx.root, target, t):
                    return V.deny("subagent-workspace", "the requested role worktree could not be verified.", V.SUBAGENT)
            elif not ctx.state.role or (t in exchange.AREAS and t != ctx.state.role):
                return V.deny("subagent-role", "use the role's own worktree for a different role.", V.SUBAGENT)
    return V.allow()


def _finalize(request: dict, policy: Policy | None, v: V.Verdict) -> V.Verdict:
    if not v.denied:
        return v
    if "Stop and report" not in v.reason and request.get("kind") != "stop":
        v.reason += STOP_AND_REPORT
    if policy is not None and policy.mode == "audit" and request.get("kind") != "stop":
        if v.category in RELAXED_IN_AUDIT:
            audit.log(request["project_root"], request, v, "allow")
            return V.Verdict("allow", rule=v.rule, reason="audit mode: standard mode would deny this. " + v.reason,
                             category=v.category, policy=v.policy, paths=v.paths, audit="would-deny")
        audit.log(request["project_root"], request, v, "deny")
    return v


def decide(request: dict, policy_dir: str | None = None) -> V.Verdict:
    """The whole decision. Never raises for bad input; callers still guard against crashes."""
    if not isinstance(request, dict):
        return V.deny("bad-request", "the hook request is not a JSON object; blocking (fail closed).", V.INTERNAL)
    kind = request.get("kind")
    root = request.get("project_root")
    if kind not in KINDS:
        return V.deny("bad-request", f"unknown request kind '{kind}'; blocking (fail closed).", V.INTERNAL)
    if not isinstance(root, str) or not root or not Path(root).is_dir():
        return V.deny("bad-request", f"project root '{root}' is not a directory; blocking (fail closed).", V.INTERNAL)
    pol = load_policy(policy_dir or Path(root) / ".hallgoose")
    if pol.errors:
        return _finalize(request, None, V.deny("policy-error", "hallgoose policy has errors, so every call is blocked until a person fixes them: "
                                               + "; ".join(pol.errors[:3]), V.INTERNAL))
    state = load_state(root)
    if state.errors:
        return _finalize(request, pol, V.deny("state-error", "this worktree's hallgoose state is invalid: "
                                              + "; ".join(state.errors), V.INTERNAL))
    if pol.mode == "strict" and not strict_session(root, state, request.get("harness")):
        return V.deny("strict-unavailable", f"enforcement mode is strict, but no sandbox has been verified for harness "
                      f"'{request.get('harness') or 'unknown'}' on this machine, so hallgoose refuses every call instead of "
                      "falling back to standard. A person can set enforcement.mode = \"standard\" in .hallgoose/config.toml.",
                      V.INTERNAL, ".hallgoose/config.toml")
    if kind == "stop":
        from . import verify
        return verify.run(request, pol)
    ctx = Context(request, pol, state)
    if kind == "shell":
        cmd = request.get("command")
        if not isinstance(cmd, str):
            return _finalize(request, pol, V.deny("bad-request", "the shell request has no command text.", V.INTERNAL))
        v = shell_analyze.analyze(cmd, ctx)
    elif kind == "write":
        v = _check_write(ctx)
    elif kind == "mcp":
        v = _check_mcp(ctx)
    else:
        v = _check_subagent(ctx)
    return _finalize(request, pol, v)


def strict_session(root, state, harness):
    from . import profiles
    return (harness == "codex" and state.role and exchange.enabled(root)
            and profiles.verified(root, state, session=True))
