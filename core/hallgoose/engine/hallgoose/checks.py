"""Repository protection: the pre-commit and CI checks.

  check pre-commit                 staged paths vs the active scope, secret scan, project rules
  check commit-msg <file>          attribution trailers in the commit message
  check ci --base B --head H --branch REF [--policy-dir DIR]
                                   the pull request's changes, judged by the policy in DIR
                                   (CI passes the base branch's copy, so a pull request can
                                   neither widen its own scope nor weaken its own checks)
  check config                     validates every policy file
Exit codes: 0 pass, 1 blocked, 2 usage or internal error.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from . import gitutil as G
from . import holds, project, secrets
from .engine import Context
from .policy import (PolicyError, WorktreeState, load_policy, load_roles, load_state)
from .shell.analyze import ATTRIBUTION

WORK_BRANCH = re.compile(r"^work/([A-Za-z0-9][A-Za-z0-9._-]*)$")


class Reporter:
    def __init__(self):
        self.gha = bool(os.environ.get("GITHUB_ACTIONS"))
        self.blocked = 0
        self.warned = 0

    def block(self, msg: str, title: str = "hallgoose"):
        self.blocked += 1
        print(f"BLOCKED: {msg}")
        if self.gha:
            print(f"::error title={title}::{msg}")

    def warn(self, msg: str, title: str = "hallgoose"):
        self.warned += 1
        print(f"WARNING: {msg}")
        if self.gha:
            print(f"::warning title={title}::{msg}")

    def note(self, msg: str):
        print(msg)


def _toplevel(start: str | None) -> str:
    return G.git(start or os.getcwd(), "rev-parse", "--show-toplevel").strip()


def _scope_paths(rep: Reporter, root: str, policy, state: WorktreeState, paths: list[str], audit: bool, where: str):
    ctx = Context({"project_root": root, "kind": "write"}, policy, state)
    for p in paths:
        v = ctx.check_target("change", p, snapshot=True)
        if v is None:
            cat = policy.category(p)[0]
            if cat == "policy":
                rep.warn(f"'{p}' is project policy; the pull request needs a human reviewer (CODEOWNERS).", "policy change")
            continue
        msg = f"{where}: {v.reason.removeprefix('HONK. ').split(' Stop and report')[0]} [rule {v.rule}]"
        if audit and v.category == "scope":
            rep.warn("audit mode, not blocking: " + msg, "scope (audit)")
        else:
            rep.block(msg, "scope")


def _secret_scan(rep: Reporter, policy, added: list[str], files: list[str], root: str):
    text = "\n".join(added)
    found = secrets.find_high_confidence(text)
    if found:
        rep.block("secret-looking material in the changes (a private key block or a real credential). Remove it; use REPLACE_ME_<PURPOSE> placeholders.", "secret scan")
    hits = secrets.find_assignments(added)
    for h in hits[:10]:
        rep.block(f"possible plaintext credential assignment: {secrets.redact(h)}", "secret scan")
    for f in files:
        if policy.category(f)[0] == "secret":
            rep.block(f"'{f}' is a secret file and must never be committed.", "secret scan")


def _project_rules(rep: Reporter, checks_dir: Path, args: list[str], root: str):
    script = checks_dir / "project-rules.sh"
    if not script.is_file():
        return "absent", None
    bash = project.bash_executable()
    if not bash:
        rep.block("scripts/checks/project-rules.sh requires bash (Git Bash on Windows).", "project rules")
        return "launch-error", None
    try:
        status = project.run(root, bash, script, args, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        rep.block(f"Project checks could not finish ({type(exc).__name__}).", "project rules")
        return ("timeout" if isinstance(exc, subprocess.TimeoutExpired) else "launch-error"), None
    if status != 0:
        rep.block("project rules failed (scripts/checks/project-rules.sh).", "project rules")
    return "exited", status


def _executables(*manifests: str) -> set[str]:
    """The scripts hallgoose's manifest marks executable (git hooks, wrappers, bin/hallgoose)."""
    out = set()
    for text in manifests:
        try:
            files = json.loads(text).get("files", {})
        except (ValueError, AttributeError):
            continue
        if isinstance(files, dict):
            out |= {rel for rel, rec in files.items() if isinstance(rec, dict) and rec.get("executable")}
    return out


def _modes(rep: Reporter, listing: str, execs: set[str], where: str):
    """Blocks a hallgoose script recorded as 100644: a Linux or macOS clone would skip the hook."""
    bad = []
    for item in G.z_list(listing):
        if "\t" not in item:
            continue
        meta, path = item.split("\t", 1)
        parts = meta.split()
        if path in execs and parts[0] != "100755":
            blob = next((t for t in parts[1:] if len(t) >= 40), None)
            bad.append((path, blob))
    if bad:
        # The fix changes only the mode, with the blob already recorded: 'git add --chmod' or
        # 'update-index --chmod' would also stage any edit not staged yet.
        fixes = "; ".join(f"'git update-index --cacheinfo 100755,{b},{p}'" if b else f"'git add --chmod=+x -- {p}'"
                          for p, b in sorted(bad))
        rep.block(f"{where}: {', '.join(p for p, _ in sorted(bad))} would be committed without the executable bit (mode 100644), "
                  f"so a Linux or macOS clone skips the hook; run {fixes}", "file mode")


def _holds(rep, root, policy, paths, branch, base="HEAD", head=None):
    try:
        register = policy.migration_register
        trusted = os.environ.get("HALLGOOSE_CI_BASE_SHA") if head else None
        if trusted and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", trusted):
            raise ValueError("invalid trusted base SHA")
        if not register and (holds.CONFIG in paths or any(
                holds.migration(p) or p.casefold().endswith(".md") for p in paths)):
            tip = trusted or base
            if G.ok(root, "cat-file", "-e", f"{tip}:{holds.CONFIG}"):
                register = holds.configured(root, tip)
            if not register and holds.CONFIG in paths and holds.entry(root, head, holds.CONFIG):
                register = holds.configured(root, head)
        if register:
            holds.check_changes(root, register, paths, branch, base, head, trusted)
    except holds.ERRORS as exc:
        rep.block(f"migration-hold: {exc}", "migration hold")


def pre_commit(repo: str | None = None) -> int:
    rep = Reporter()
    root = _toplevel(repo)
    policy = load_policy(Path(root) / ".hallgoose")
    if policy.errors:
        for e in policy.errors:
            print(f"hallgoose policy error: {e}")
        return 2
    audit = policy.mode == "audit"
    state = load_state(root)
    if state.errors:
        rep.block("; ".join(state.errors))
    branch = G.current_branch(root)
    m = WORK_BRANCH.match(branch)
    if state.locked:
        msg = ("no active write scope (.hallgoose/scope-active.txt is missing), so this worktree is locked and nothing is "
               "committed here, in any mode, audit included. A person activates a scope with 'hallgoose set-scope <scope> --branch'.")
        rep.block(msg, "branch")
    elif branch != f"work/{state.scope}" and not state.errors:
        fix = f"'hallgoose set-scope {m.group(1)}'" if m else f"'hallgoose set-scope {state.scope} --branch'"
        msg = (f"the active scope '{state.scope}' commits only on work/{state.scope}, and this worktree is on "
               f"{branch or 'a detached HEAD'}; run {fix}. This holds in every mode, audit included.")
        rep.block(msg, "branch")
    paths = G.z_list(G.git(root, "diff", "--cached", "--name-only", "-z", "--no-renames"))
    _holds(rep, root, policy, paths, branch)
    if not state.locked:
        _scope_paths(rep, root, policy, state, paths, audit, "staged")
    present = G.z_list(G.git(root, "diff", "--cached", "--name-only", "-z", "--no-renames", "--diff-filter=ACMRT"))
    added = G.added_lines(G.git(root, "diff", "--cached", "--no-color", "-U0", "--no-renames"))
    _secret_scan(rep, policy, added, present, root)
    mf = Path(root) / ".hallgoose" / "manifest.json"
    execs = _executables(mf.read_text(encoding="utf-8", errors="replace") if mf.is_file() else "")
    staged_execs = [p for p in present if p in execs]
    if staged_execs:
        _modes(rep, G.git(root, "ls-files", "-s", "-z", "--", *staged_execs), execs, "staged")
    _project_rules(rep, Path(root) / "scripts" / "checks", ["--staged"], root)
    if rep.blocked:
        print("Commit blocked. Fix the findings above. People may bypass with 'git commit --no-verify'; agents never may.")
        return 1
    print(f"hallgoose pre-commit passed ({len(paths)} path(s), scope '{state.scope or 'none'}').")
    return 0


def commit_msg(path: str, repo: str | None = None) -> int:
    root = _toplevel(repo)
    policy = load_policy(Path(root) / ".hallgoose")
    if policy.errors:
        for e in policy.errors:
            print(f"hallgoose policy error: {e}")
        return 2
    if not policy.forbid_attribution:
        return 0
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    body = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
    m = ATTRIBUTION.search(body)
    if m:
        print(f"BLOCKED: the commit message contains attribution text ('{m.group(0)}'). This project keeps commit messages plain (commits.forbid_attribution).")
        return 1
    return 0


def ci(base: str, head: str, branch: str, policy_dir: str | None = None, repo: str | None = None,
       *, observation: dict | None = None) -> int:
    rep = Reporter()
    # Evidence already verified the exact root. Rediscovery can trim a real path suffix.
    root = repo if observation is not None and repo is not None else _toplevel(repo)
    pd = Path(policy_dir) if policy_dir else Path(root) / ".hallgoose"
    policy = load_policy(pd)
    if policy.errors:
        for e in policy.errors:
            print(f"hallgoose policy error ({pd}): {e}")
        return 2
    audit = policy.mode == "audit"
    try:
        b = G.git(root, "rev-parse", "--verify", "-q", f"{base}^{{commit}}").strip()
        h = G.git(root, "rev-parse", "--verify", "-q", f"{head}^{{commit}}").strip()
    except G.GitError as e:
        print(f"hallgoose ci: {e}")
        return 2
    if observation is not None and (b, h) != (base, head):
        raise ValueError("recorded revisions changed during resolution")
    paths = G.z_list(G.git(root, "diff", "--name-only", "-z", "--no-renames", b, h))
    _holds(rep, root, policy, paths, branch, b, h)
    m = WORK_BRANCH.match(branch)
    if m:
        scope = m.group(1)
        try:
            pats = policy.load_scope(scope)
        except PolicyError as e:
            rep.block(f"{e} in the base branch's policy. Merge the scope file to the base branch first.", "scope")
            pats = None
        if pats is not None:
            state = WorktreeState(scope, pats, None)
            _scope_paths(rep, root, policy, state, paths, audit, "changed")
    else:
        rep.note(f"scope check skipped ('{branch}' is not a work/<scope> branch)")
        for p in paths:
            cat = policy.category(p)[0]
            if cat in ("policy", "guard"):
                rep.warn(f"'{p}' is {'project policy' if cat == 'policy' else 'a guard file'}; review it with care (CODEOWNERS requires a human reviewer for policy).", "protected path")
    present = G.z_list(G.git(root, "diff", "--name-only", "-z", "--no-renames", "--diff-filter=ACMRT", b, h))
    added = G.added_lines(G.git(root, "diff", "--no-color", "-U0", "--no-renames", b, h))
    _secret_scan(rep, policy, added, present, root)
    base_mf = pd / "manifest.json"
    try:
        head_mf = G.git(root, "show", f"{h}:.hallgoose/manifest.json")
    except G.GitError:
        head_mf = ""
    execs = _executables(base_mf.read_text(encoding="utf-8", errors="replace") if base_mf.is_file() else "", head_mf)
    changed_execs = [p for p in present if p in execs]
    if changed_execs:
        _modes(rep, G.git(root, "ls-tree", "-z", h, "--", *changed_execs), execs, "changed")
    if policy.forbid_attribution:
        msgs = G.git(root, "log", "--format=%h %B", f"{b}..{h}")
        am = ATTRIBUTION.search(msgs)
        if am:
            rep.block(f"a commit message in this pull request contains attribution text ('{am.group(0)}').", "attribution")
    state, status = _project_rules(rep, pd.parent / "scripts" / "checks" if policy_dir else Path(root) / "scripts" / "checks",
                                   ["--range", b, h], root)
    if observation is not None:
        observation.update(project=state, project_exit=status)
    if rep.blocked:
        print(f"hallgoose ci: blocked ({rep.blocked} finding(s)).")
        return 1
    print(f"hallgoose ci passed ({len(paths)} path(s){', audit mode' if audit else ''}).")
    return 0


def config(repo: str | None = None, policy_dir: str | None = None) -> int:
    root = repo or os.getcwd()
    pd = Path(policy_dir) if policy_dir else Path(root) / ".hallgoose"
    policy = load_policy(pd)
    errors = list(policy.errors)
    if policy.migration_register:
        try:
            holds.working(root, policy.migration_register)
        except holds.ERRORS as exc:
            errors.append(f"migration-hold: {exc}")
    _, _, role_errors = load_roles(pd, root)
    errors += role_errors
    scopes = sorted((pd / "scopes").glob("*.txt")) if (pd / "scopes").is_dir() else []
    for f in scopes:
        try:
            policy.load_scope(f.stem)
        except PolicyError as e:
            errors.append(str(e))
    state = load_state(root)
    errors += state.errors
    for e in errors:
        print(f"ERROR: {e}")
    if errors:
        return 1
    print(f"hallgoose policy OK: mode {policy.mode}, {len(policy.deny_rules)} human-only rule(s), "
          f"{len(policy.mcp_rules)} MCP rule(s), {len(scopes)} scope(s), active scope '{state.scope or 'none (locked)'}'.")
    return 0
