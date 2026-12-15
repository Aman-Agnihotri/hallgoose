"""hallgoose set-scope: activate a scope in this worktree (a person runs this).

Activation is transactional. The branch switch (with --branch) happens first; the new
scope file is written atomically and must pass the path self-test. If any step fails,
the worktree keeps its previous scope, or is locked when the branch already changed.
"""

from __future__ import annotations

import os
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


def set_scope(name: str | None, root: str | None = None, branch: bool = False, clear: bool = False) -> int:
    root = root or os.getcwd()
    hg = Path(root) / ".hallgoose"
    active = hg / "scope-active.txt"
    if clear:
        active.unlink(missing_ok=True)
        print("Scope cleared. This worktree is locked: agents can read and run checks, but not write project files.")
        return 0
    pol = load_policy(hg)
    if pol.errors:
        for e in pol.errors:
            print(f"ERROR: {e}")
        return 2
    if pol.mode == "strict":
        print("ERROR: enforcement mode is strict, and no sandbox has been verified for any harness yet "
              "(that arrives with the adapters). Strict mode refuses instead of running as standard; "
              "set enforcement.mode = \"standard\" to use this scope now.")
        return 2
    try:
        pats = pol.load_scope(name)
    except PolicyError as e:
        print(f"ERROR: {e}")
        return 2
    if not pats:
        print(f"WARNING: scope '{name}' has no globs, so every project write stays denied.")

    want = f"work/{name}"
    switched = False
    if branch:
        try:
            if G.current_branch(root) != want:
                if G.ok(root, "rev-parse", "--verify", "-q", f"refs/heads/{want}"):
                    G.git(root, "switch", want)
                else:
                    G.git(root, "switch", "-c", want)
                switched = True
        except G.GitError as e:
            print(f"ERROR: could not switch to {want}: {e}")
            print("Scope not changed; this worktree keeps its previous state.")
            return 1

    previous = active.read_bytes() if active.is_file() else None
    body = (f"{SCOPE_HEADER} {name}\n"
            f"# Copied from .hallgoose/scopes/{name}.txt by 'hallgoose set-scope'. Untracked; do not edit.\n"
            + "".join(p + "\n" for p in pats))
    try:
        _atomic_write(active, body)
        failures = _self_test(name, pats, root, pol)
    except BaseException:
        failures = ["the scope could not be written or tested"]
        raise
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
