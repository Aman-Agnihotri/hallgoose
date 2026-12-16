"""Human-operated orchestration commands. Native delegation never creates a worktree."""

from __future__ import annotations

import os
import subprocess

from . import exchange, gitutil as G, install as I, profiles, repo, roles
from .policy import ROLES, load_policy, load_state
from .scope_cmd import set_scope


def arguments(sub):
    p = sub.add_parser("orchestration", help="manage the optional role files and handoff template")
    p.add_argument("action", choices=["enable", "disable"])
    p.add_argument("--dry-run", action="store_true")
    sub.add_parser("roles", help="show model choices and worktree start commands")
    p = sub.add_parser("set-roles", help="set personal or project model choices")
    p.add_argument("assignments", nargs="+", metavar="ROLE=HARNESS:MODEL")
    p.add_argument("--project", action="store_true")
    sub.add_parser("exchange", help="show the shared exchange directory")
    sub.add_parser("launch", help="start this worktree's interactive session")
    wt = sub.add_parser("worktree", help="provision or inspect role worktrees").add_subparsers(dest="action", required=True)
    wt.add_parser("list")
    for action in ("new", "adopt"):
        p = wt.add_parser(action)
        p.add_argument("role", choices=ROLES, nargs=None if action == "new" else "?")
        p.add_argument("--scope")
        p.add_argument("--packet")


def require(root):
    manifest = I.read_manifest(root)
    if not manifest or roles.PACKAGE not in manifest["packages"]:
        raise I.InstallError("orchestration is not enabled here. Enable it and commit the install before creating worktrees")
    return manifest


def toggle(root, args):
    manifest = I.read_manifest(root)
    if not manifest:
        raise I.InstallError("install Hallgoose first")
    plan = I.Plan(root)
    packages = manifest["packages"]
    if args.action == "enable":
        if roles.PACKAGE not in packages:
            packages.append(roles.PACKAGE)
            state = load_state(root)
            if state.scope:
                if repo.current_branch(str(root)) != "work/" + state.scope or state.errors:
                    raise I.InstallError("clear the scope or switch to its matching work branch before enabling")
                plan.put(".hallgoose/role-active.txt", b"implementer\n", "assign")
        exchange.directory(root)
        if not args.dry_run:
            exchange.prepare(root)
    elif roles.PACKAGE in packages:
        for rel in list(manifest["files"]):
            I._drop(plan, manifest, rel, roles.PACKAGE, False)
        packages.remove(roles.PACKAGE)
        if plan.current(".hallgoose/role-active.txt") is not None:
            plan.put(".hallgoose/role-active.txt", None, "lock")
            if plan.current(".hallgoose/scope-active.txt") is not None:
                plan.put(".hallgoose/scope-active.txt", None, "lock")
    return I._finish(plan, manifest, args.dry_run, print)


def setup_private(root):
    """A fresh worktree has the committed wrappers but no ignored hook settings."""
    manifest = require(root)
    plan = I.Plan(root)
    for rel, rec in list(manifest["files"].items()):
        if rec.get("private"):
            entry = I.Entry(rel, rec["owner"], "merged", fragment=rec["merged"])
            I._place(plan, manifest, entry, False, True)
    if plan.private or plan.problems:
        if I._finish(plan, manifest, False, print):
            raise I.InstallError("private hook setup failed")


def describe(root, role, defaults, local):
    value = local.get(role, defaults.get(role, ""))
    source = "local" if role in local else "project"
    return f"{role}  {value or 'off'} ({source})  {root}  hallgoose launch"


def show(root, listing):
    defaults, local = roles.models(root)
    seen = set()
    for directory in exchange.worktrees(root):
        st = load_state(directory)
        branch = repo.current_branch(str(directory))
        if listing:
            print(f"{directory}  {st.role or 'unassigned'}  {st.scope or 'locked'}  "
                  f"{branch or 'detached'}  {st.packet or '-'}", *st.errors)
        elif st.role:
            seen.add(st.role)
            print(describe(directory, st.role, *roles.models(directory)))
    if not listing:
        for role in ROLES:
            if role not in seen:
                value = local.get(role, defaults.get(role, ""))
                suffix = " --scope <scope>" if role == "implementer" else ""
                print(f"{role}  {value or 'off'} ({'local' if role in local else 'project'})"
                      + (f"  hallgoose worktree new {role}{suffix}" if value else ""))
    return 0


def provision(root, role, scope, packet):
    manifest = require(root)
    hg = root / ".hallgoose"
    pol = load_policy(hg)
    if pol.errors:
        raise I.InstallError(", ".join(pol.errors))
    if role == "implementer":
        if not scope or repo.current_branch(str(root)) != "work/" + scope:
            raise I.InstallError(f"switch to work/{scope or '<scope>'} and run hallgoose worktree adopt")
        packet = packet or scope
    elif scope or packet:
        raise I.InstallError("only implementers can have a scope or packet")
    rels = [".hallgoose/role-active.txt", ".hallgoose/scope-active.txt"]
    if I.symlinked(root, rels) or set(I.ignore_rules(root, rels)) != set(rels):
        raise I.InstallError("worktree state files must be ignored and free of links")
    active, scoped = [root / r for r in rels]
    marker = exchange.marker(root)
    saved = {f: f.read_bytes() if f.is_file() else None for f in (active, scoped, marker)}
    try:
        scoped.unlink(missing_ok=True)
        I._replace(active, (role + (" " + packet if packet else "") + "\n").encode(), 0o600)
        if scope and set_scope(scope, str(root), provision=True):
            raise I.InstallError("scope activation failed")
        state = load_state(root)
        if state.errors:
            raise I.InstallError(", ".join(state.errors))
        exchange.prepare(root, state)
        I._replace(marker, exchange.binding(root, state).encode(), 0o600)
        if "codex" in manifest["packages"]:
            profiles.generate(root, state, pol.mode == "strict")
    except BaseException:
        for path, previous in saved.items():
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                I._replace(path, previous, 0o600)
        raise
    if packet and not exchange.assigned(root, state):
        print(f"Report area locked until packets/{packet}.md assigns work/{scope}. Re-adopt after assignment for Codex.")


def worktree(root, args):
    if args.action == "list":
        return show(root, True)
    role, scope, packet = args.role, args.scope, args.packet
    if args.action == "adopt":
        branch = repo.current_branch(str(root)) or ""
        role = role or ("implementer" if branch.startswith("work/") else None)
        if not role:
            raise I.InstallError("specify a locked role or switch to work/<scope> and run worktree adopt")
        if role == "implementer" and not scope and branch.startswith("work/"):
            scope = branch[5:]
    if any(x is not None and not exchange.NAME.fullmatch(x) for x in (scope, packet)):
        raise I.InstallError("invalid scope or packet id")
    defaults, local = roles.models(root)
    if not local.get(role, defaults.get(role)):
        raise I.InstallError(f"{role} is off. Assign a model with set-roles first")
    target = root
    if args.action == "new":
        if (role == "implementer") != bool(scope) or (packet and role != "implementer"):
            raise I.InstallError("only implementers take --scope (required) and --packet (optional)")
        target = root.parent / (root.name + "-" + role + ("-" + scope if scope else ""))
        if os.path.lexists(target):
            raise I.InstallError(f"worktree path already exists: {target}")
        branch = f"work/{scope}"
        create = scope and not G.ok(str(root), "show-ref", "--verify", "--quiet", "refs/heads/" + branch)
        args_add = ["-b", branch, str(target), "HEAD"] if create else [str(target), branch] if scope else ["--detach", str(target), "HEAD"]
        G.git(str(root), "worktree", "add", *args_add)
        try:
            setup_private(target)
            if local:
                roles.set_roles(target, I.read_manifest(target), [f"{k}={v}" for k, v in local.items()], False)
            provision(target, role, scope, packet)
        except BaseException:
            # Only remove a clean worktree created by this invocation. Never force or prune.
            G.git(str(root), "worktree", "remove", str(target), check=False)
            if create:
                G.git(str(root), "branch", "-d", branch, check=False)
            raise
    else:
        provision(root, role, scope, packet)
    print(describe(target, role, *roles.models(target)))
    return 0


def launch(root, manifest):
    state = load_state(root)
    if state.errors:
        raise I.InstallError("; ".join(state.errors))
    if not state.role or (state.role == "implementer" and state.locked):
        raise I.InstallError("run worktree adopt with a valid role and scope before launching")
    defaults, local = roles.models(root)
    choice = local.get(state.role, defaults.get(state.role, ""))
    harness, _, model = choice.partition(":")
    if not choice or harness not in manifest["packages"]:
        raise I.InstallError(f"no installed harness for {choice or state.role}")
    pol = load_policy(root / ".hallgoose")
    if pol.errors:
        raise I.InstallError(", ".join(pol.errors))
    problems = I.integrity(root, manifest)
    if problems:
        raise I.InstallError("run doctor before launching. " + problems[0])
    env = os.environ.copy()
    env.pop("HALLGOOSE_CODEX_PROFILE", None)
    if pol.mode == "strict":
        if harness != "codex" or not profiles.verified(root, state):
            raise I.InstallError("strict mode requires doctor --verify-sandbox for this Codex profile")
        env["HALLGOOSE_CODEX_PROFILE"] = profiles.fingerprint(root, state)
    if harness == "codex":
        data, _, wider = profiles.compile_profile(root, state, pol.mode == "strict")
        if profiles.path(root).read_bytes() != data:
            raise I.InstallError("profile changed. Run worktree adopt again")
        if wider:
            print("Standard mode approximates these globs in Codex. The hooks check exact paths:", ", ".join(wider))
        cmd = ["codex", *profiles.options(root, pol.mode == "strict"), "--model", model,
               f"Read .hallgoose/roles/{state.role}.md and follow it. Exchange: {exchange.directory(root)}"]
    else:
        cmd = ["agy" if harness == "antigravity" else "claude", "--model", model, "--agent", state.role,
               "--add-dir", str(exchange.directory(root))]
    return subprocess.run(cmd, cwd=root, env=env, check=False).returncode


def run(args):
    try:
        root = I.project_root(None)
        if args.cmd == "orchestration":
            return toggle(root, args)
        manifest = require(root)
        if args.cmd == "exchange":
            print(exchange.prepare(root, load_state(root)))
            return 0
        if args.cmd == "roles":
            return show(root, False)
        if args.cmd == "set-roles":
            return roles.set_roles(root, manifest, args.assignments, args.project)
        if args.cmd == "launch":
            return launch(root, manifest)
        return worktree(root, args)
    except (I.InstallError, G.GitError, OSError, ValueError, RuntimeError) as e:
        print(f"ERROR: {e}")
        return 1
