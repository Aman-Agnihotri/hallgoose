"""hallgoose set-scope: activate a scope in this worktree (a person runs this)."""

from __future__ import annotations

import os
from pathlib import Path

from . import globs
from . import gitutil as G
from .engine import decide
from .policy import SCOPE_HEADER, PolicyError, load_policy


def set_scope(name: str | None, root: str | None = None, branch: bool = False, clear: bool = False) -> int:
    root = root or os.getcwd()
    hg = Path(root) / ".hallgoose"
    active = hg / "scope-active.txt"
    if clear:
        if active.exists():
            active.unlink()
        print("Scope cleared. This worktree is locked: agents can read and run checks, but not write project files.")
        return 0
    pol = load_policy(hg)
    if pol.errors:
        for e in pol.errors:
            print(f"ERROR: {e}")
        return 2
    try:
        pats = pol.load_scope(name)
    except PolicyError as e:
        print(f"ERROR: {e}")
        return 2
    if not pats:
        print(f"WARNING: scope '{name}' has no globs, so every project write stays denied.")
    if pol.mode == "strict":
        print("NOTE: strict mode checks each harness's sandbox can represent this scope exactly; "
              "that check arrives with the adapters (phase 2). Until then strict behaves like standard.")
    body = (f"{SCOPE_HEADER} {name}\n"
            f"# Copied from .hallgoose/scopes/{name}.txt by 'hallgoose set-scope'. Untracked; do not edit.\n"
            + "".join(p + "\n" for p in pats))
    active.write_text(body, encoding="utf-8", newline="\n")

    # Path self-test: each glob's literal part is writable, guard and policy files are not.
    failures = []
    for p in pats:
        lit = globs.literal_prefix(p)
        probe = lit if lit and globs.match(p, lit) else None
        if probe is None:
            continue
        v = decide({"kind": "write", "paths": [probe], "project_root": root, "cwd": root})
        cat = pol.category(probe)[0]
        if v.denied and cat == "project":
            failures.append(f"'{probe}' should be writable in scope '{name}' but was denied ({v.rule})")
    if name != "tooling":
        v = decide({"kind": "write", "paths": [".hallgoose/config.toml"], "project_root": root, "cwd": root})
        if not v.denied:
            failures.append("'.hallgoose/config.toml' should be protected but was allowed")
    if failures:
        active.unlink()
        for f in failures:
            print(f"SELF-TEST FAILED: {f}")
        print("Scope not activated; the worktree stays locked. Report this as a hallgoose bug.")
        return 1
    print(f"Scope '{name}' active in {root} ({len(pats)} glob(s)); path self-test passed.")
    if branch:
        want = f"work/{name}"
        if G.ok(root, "rev-parse", "--verify", "-q", f"refs/heads/{want}"):
            G.git(root, "switch", want)
        else:
            G.git(root, "switch", "-c", want)
        print(f"On branch {want}.")
    else:
        cur = G.current_branch(root)
        if cur != f"work/{name}":
            print(f"Note: you are on '{cur or 'a detached HEAD'}'. Implementers commit on work/{name}; pass --branch to switch.")
    return 0
