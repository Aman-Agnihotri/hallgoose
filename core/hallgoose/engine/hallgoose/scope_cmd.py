"""hallgoose set-scope: activate a scope in this worktree (a person runs this).

Activation is transactional. The branch switch (with --branch) happens first, and the
scope, the enforcement mode and the protected paths are all read from the destination
branch after it. The new scope file is written atomically and must pass the path
self-test. If any step fails, the worktree goes back to its previous branch and scope, or
is locked when that is not possible.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from . import globs
from . import gitutil as G
from .engine import decide
from .policy import SCOPE_HEADER, PolicyError, load_policy


def _self_test(name: str, pats: list[str], root: str, pol) -> list[str]:
    """Each glob's literal part is writable; guard and policy files are not."""
    failures = []
    for p in pats:
        lit = globs.literal_prefix(p)
        if not lit or not globs.match(p, lit) or pol.category(lit)[0] != "project":
            continue
        v = decide({"kind": "write", "paths": [lit], "project_root": root, "cwd": root})
        if v.denied:
            failures.append(f"'{lit}' should be writable in scope '{name}' but was denied ({v.rule})")
    if name != "tooling":
        v = decide({"kind": "write", "paths": [".hallgoose/config.toml"], "project_root": root, "cwd": root})
        if not v.denied:
            failures.append("'.hallgoose/config.toml' should be protected but was allowed")
    return failures


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _load(hg: Path, name: str):
    """Policy and scope globs from the files on disk now, or (None, None, message)."""
    pol = load_policy(hg)
    if pol.errors:
        return None, None, "; ".join(pol.errors)
    if pol.mode == "strict":
        return None, None, ("enforcement mode is strict, and no sandbox has been verified for any harness yet "
                            "(that arrives with the adapters). Strict mode refuses instead of running as standard; "
                            "set enforcement.mode = \"standard\" to use this scope now.")
    try:
        return pol, pol.load_scope(name), None
    except PolicyError as e:
        return None, None, str(e)


def _switch_back(root: str, branch: str, sha: str) -> bool:
    try:
        if branch:
            G.git(root, "switch", branch)
        else:
            G.git(root, "switch", "--detach", sha)
        return True
    except G.GitError:
        return False


def set_scope(name: str | None, root: str | None = None, branch: bool = False, clear: bool = False) -> int:
    root = root or os.getcwd()
    hg = Path(root) / ".hallgoose"
    active = hg / "scope-active.txt"
    if clear:
        active.unlink(missing_ok=True)
        print("Scope cleared. This worktree is locked: agents can read and run checks, but not write project files.")
        return 0

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name or ""):
        print(f"ERROR: '{name}' is not a valid scope name")
        return 2
    want = f"work/{name}"
    switched = created = False
    if branch and G.current_branch(root) != want:
        # The destination branch is the authoritative source of the scope and the policy, so
        # nothing is read from the current branch; everything is loaded after the switch.
        from_branch = G.current_branch(root)
        from_sha = G.git(root, "rev-parse", "-q", "--verify", "HEAD^{commit}", check=False).strip()
        try:
            if G.ok(root, "rev-parse", "--verify", "-q", f"refs/heads/{want}"):
                G.git(root, "switch", want)
            else:
                G.git(root, "switch", "-c", want)
                created = True
            switched = True
        except G.GitError as e:
            print(f"ERROR: could not switch to {want}: {e}")
            print("Scope not changed; this worktree keeps its previous state.")
            return 1

    pol, pats, err = _load(hg, name)
    if err:
        print(f"ERROR: {err}")
        if switched:
            if _switch_back(root, from_branch, from_sha):
                if created:
                    G.git(root, "branch", "-d", want, check=False)
                print(f"Scope not changed; switched back to {from_branch or 'the previous commit'}, with the previous state.")
            else:
                active.unlink(missing_ok=True)
                print(f"Could not switch back to {from_branch or from_sha}; the worktree is locked.")
                return 1
        else:
            print("Scope not changed; this worktree keeps its previous state.")
        return 2
    if not pats:
        print(f"WARNING: scope '{name}' has no globs, so every project write stays denied.")

    previous = active.read_bytes() if active.is_file() else None
    body = (f"{SCOPE_HEADER} {name}\n"
            f"# Copied from .hallgoose/scopes/{name}.txt on {G.current_branch(root) or 'a detached HEAD'} by 'hallgoose set-scope'. Untracked; do not edit.\n"
            + "".join(p + "\n" for p in pats))
    failures = ["the scope could not be written or tested"]
    try:
        _atomic_write(active, body)
        failures = _self_test(name, pats, root, pol)
    finally:
        if failures:
            if previous is not None and not switched:
                active.write_bytes(previous)
                state_msg = "The previous scope is back in place."
            else:
                active.unlink(missing_ok=True)
                state_msg = "The worktree is locked."
            for f in failures:
                print(f"SELF-TEST FAILED: {f}")
            print(f"Scope '{name}' not activated. {state_msg} Report this as a hallgoose bug.")
    if failures:
        return 1

    print(f"Scope '{name}' active in {root} ({len(pats)} glob(s)); path self-test passed.")
    cur = G.current_branch(root)
    if cur == want:
        print(f"On branch {want}.")
    else:
        print(f"Note: you are on '{cur or 'a detached HEAD'}'. Agents may edit files in the scope, but they can only "
              f"commit on {want}; pass --branch to switch.")
    return 0
