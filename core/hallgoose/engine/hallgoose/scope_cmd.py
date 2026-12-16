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

from . import exchange, globs, profiles
from . import gitutil as G
from .engine import decide
from .policy import SCOPE_HEADER, PolicyError, load_policy, load_state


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


def _atomic_write(path: Path, data: str | bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    if isinstance(data, str):
        data = data.encode("utf-8")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


class _Refused(Exception):
    """An expected reason not to activate; carries the exit code."""

    def __init__(self, lines: list[str], code: int):
        super().__init__("; ".join(lines))
        self.lines = lines
        self.code = code


def _load(hg: Path, name: str):
    """Policy and scope globs from the files on disk now. Raises _Refused."""
    pol = load_policy(hg)
    if pol.errors:
        raise _Refused([f"ERROR: {e}" for e in pol.errors], 2)
    if pol.mode == "strict" and not (exchange.enabled(hg.parent) and (hg / "adapters/codex.toml").is_file()):
        raise _Refused(["ERROR: strict mode requires orchestration, Codex and a verified worktree profile. "
                        "A person can set enforcement.mode = \"standard\" to use this scope now."], 2)
    try:
        return pol, pol.load_scope(name)
    except PolicyError as e:
        raise _Refused([f"ERROR: {e}"], 2) from e


class _Transaction:
    """What set-scope changed, so that every failure after the switch can undo all of it.

    Git can change branches and still report an error (a failing post-checkout hook does
    exactly that), so the transaction never trusts git's exit code: it compares the real
    HEAD with the one it started from.
    """

    def __init__(self, root: str, active: Path):
        self.root = root
        self.active = active
        self.from_branch, self.from_sha = self.head()
        self.previous = active.read_bytes() if active.is_file() else None
        self.created = ""

    def head(self) -> tuple[str, str]:
        sha = G.git(self.root, "rev-parse", "-q", "--verify", "HEAD^{commit}", check=False).strip()
        return G.current_branch(self.root), sha

    def moved(self) -> bool:
        return self.head() != (self.from_branch, self.from_sha)

    def switch(self, want: str) -> str | None:
        """Switches to want. Returns None on success, else the error (the switch may have half happened)."""
        existed = G.ok(self.root, "rev-parse", "--verify", "-q", f"refs/heads/{want}")
        err = None
        try:
            G.git(self.root, "switch", want) if existed else G.git(self.root, "switch", "-c", want)
        except G.GitError as e:
            err = str(e)
        if not existed and G.ok(self.root, "rev-parse", "--verify", "-q", f"refs/heads/{want}"):
            self.created = want
        if err is None and G.current_branch(self.root) != want:
            err = f"git reported success, but HEAD is on {G.current_branch(self.root) or 'a detached HEAD'}, not {want}"
        return err

    def rollback(self) -> str:
        """Puts back the previous branch and scope file, checking the real state. Returns what is left."""
        if self.moved():
            try:
                if self.from_branch:
                    G.git(self.root, "switch", self.from_branch)
                else:
                    G.git(self.root, "switch", "--detach", self.from_sha)
            except G.GitError:
                pass                      # judged by the real HEAD below, not by git's exit code
            if self.moved():
                self.active.unlink(missing_ok=True)
                return (f"Could not switch back to {self.from_branch or self.from_sha}; the worktree is locked "
                        "(no active scope). A person should check 'git status' and run set-scope again.")
        if self.created and G.current_branch(self.root) != self.created:
            G.git(self.root, "branch", "-d", self.created, check=False)
        try:
            if self.previous is None:
                self.active.unlink(missing_ok=True)
            elif not self.active.is_file() or self.active.read_bytes() != self.previous:
                _atomic_write(self.active, self.previous)
        except OSError:
            self.active.unlink(missing_ok=True)
            return "The previous scope could not be restored; the worktree is locked (no active scope)."
        where = f" on {self.from_branch or 'the previous commit'}"
        return f"Scope not changed; the worktree is back to its previous state{where}."


def set_scope(name: str | None, root: str | None = None, branch: bool = False, clear: bool = False, provision: bool = False) -> int:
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
    tx = _Transaction(root, active)
    if branch and tx.from_branch != want:
        # The destination branch is the authoritative source of the scope and the policy, so
        # nothing is read from the current branch; everything is loaded after the switch.
        try:
            err = tx.switch(want)
        except BaseException:
            print(tx.rollback())
            raise
        if err:
            print(f"ERROR: could not switch to {want}: {err}")
            print(tx.rollback())
            return 1

    # From here on, every failure (a refusal, a self-test failure, an unexpected error or an
    # interrupt) goes through the same rollback.
    try:
        pol, pats = _load(hg, name)
        role = load_state(root).role
        if not role and exchange.enabled(root):
            raise _Refused(["ERROR: switch to work/<scope> and run hallgoose worktree adopt first"], 2)
        if role and role != "implementer":
            raise _Refused([f"ERROR: {role} requires a locked worktree"], 2)
        if role and G.current_branch(root) != want:
            raise _Refused([f"ERROR: implementer requires {want}"], 2)
        if pol.mode == "strict" and role != "implementer":
            raise _Refused(["ERROR: adopt an implementer worktree to prepare a strict profile"], 2)
        if not pats:
            print(f"WARNING: scope '{name}' has no globs, so every project write stays denied.")
        body = (f"{SCOPE_HEADER} {name}\n"
                f"# Copied from .hallgoose/scopes/{name}.txt on {G.current_branch(root) or 'a detached HEAD'} by 'hallgoose set-scope'. Untracked; do not edit.\n"
                + "".join(p + "\n" for p in pats))
        _atomic_write(active, body)
        # Strict mode cannot run the live guard until doctor verifies the candidate profile.
        failures = _self_test(name, pats, root, pol) if pol.mode != "strict" else []
        if failures:
            raise _Refused([f"SELF-TEST FAILED: {f}" for f in failures]
                           + [f"Scope '{name}' not activated. Report this as a hallgoose bug."], 1)
        if not provision and role and (hg / "adapters/codex.toml").is_file():
            profiles.generate(root, load_state(root), pol.mode == "strict")
    except _Refused as r:
        for line in r.lines:
            print(line)
        print(tx.rollback())
        return r.code
    except BaseException as e:
        print(f"ERROR: activating scope '{name}' failed unexpectedly: {type(e).__name__}: {e}")
        print(tx.rollback())
        if not isinstance(e, Exception):
            raise
        return 1

    status = "path self-test passed" if pol.mode != "strict" else "strict calls refused until doctor verifies the profile"
    print(f"Scope '{name}' active in {root} ({len(pats)} glob(s)); {status}.")
    cur = G.current_branch(root)
    if cur == want:
        print(f"On branch {want}.")
    else:
        print(f"Note: you are on '{cur or 'a detached HEAD'}'. Agents may edit files in the scope, but they can only "
              f"commit on {want}; pass --branch to switch.")
    return 0
