"""Role rights in the shared, per-clone exchange. No permissions come from tool payloads."""

from __future__ import annotations

import os
import re
from pathlib import Path

from . import repo
from .paths import canonical

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
AREAS = {"orchestrator": ("plans", "packets"), "architect": ("packets", "memory"),
         "reviewer": ("reviews",), "implementer": ()}


def enabled(root) -> bool:
    from .install import read_manifest
    manifest = read_manifest(Path(root))
    return bool(manifest and "orchestration" in manifest["packages"])


def directory(root) -> Path:
    from .install import _is_link
    d = repo.exchange_dir(str(root)).absolute()
    resolved = d.resolve()
    # Windows expands 8.3 names in TEMP even when no link was traversed.
    # Check the original components before using the long path everywhere.
    linked = resolved != d
    if linked and os.name == "nt":
        linked = any(_is_link(p) for p in (d, *d.parents))
    if linked or ".." in d.parts or resolved.is_relative_to(Path(root).resolve()):
        raise ValueError("the exchange must be outside the repository and free of links")
    return resolved


def assigned(root, state) -> bool:
    """A packet belongs to exactly one work/<scope> branch in this clone."""
    if not state.packet or not state.scope or not NAME.fullmatch(state.packet):
        return False
    branch = "work/" + state.scope
    if repo.current_branch(str(root)) != branch:
        return False
    packet = directory(root) / "packets" / (state.packet + ".md")
    try:
        if packet.resolve() != packet or not packet.is_file():
            return False
        with packet.open(encoding="utf-8-sig") as f:
            header = [f.readline(512).strip() for _ in range(3)]
        return header == [f"id: {state.packet}", f"scope: {state.scope}", f"implementer: {branch}"]
    except (OSError, UnicodeError):
        return False


def areas(root, state) -> tuple[str, ...]:
    if state.role == "implementer" and assigned(root, state):
        return ("reports/" + state.packet,)
    return AREAS.get(state.role, ())


def prepare(root, state=None):
    d = directory(root)
    names = ["plans", "packets", "reviews", "reports", "memory"]
    if state and state.role == "implementer":
        names.extend(areas(root, state))
    for name in names:
        area = d / name
        if area.resolve() != area:
            raise ValueError(f"linked exchange directory: {area}")
        area.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def permitted(root, state, rel: str) -> bool:
    if not enabled(root) or not state.role or state.errors:
        return False
    return any(rel.startswith(area + "/") for area in areas(root, state))


def verified_workspace(root, target: str, role: str) -> bool:
    """An explicit Antigravity override requires a provisioned, intact sibling worktree."""
    from . import gitutil, install
    from .policy import load_policy, load_state
    try:
        path = Path(target)
        if not path.is_absolute() or path.resolve() != path or not enabled(path):
            return False
        if not repo.git_common_dir(str(root)) or repo.repo_id(str(root)) != repo.repo_id(str(path)):
            return False
        if path not in worktrees(root) or not (path / ".git").is_file():
            return False
        state = load_state(path)
        if state.errors or state.role != role or state.locked != (role != "implementer"):
            return False
        manifest = install.read_manifest(path)
        if not manifest or "antigravity" not in manifest["packages"] or "orchestration" not in manifest["packages"]:
            return False
        pol = load_policy(path / ".hallgoose")
        if pol.errors or pol.mode != "standard" or role not in pol.subagents_for("antigravity"):
            return False
        return not install.integrity(path, manifest) and marker(path).read_text(encoding="utf-8") == binding(path, state)
    except (OSError, ValueError, RuntimeError, gitutil.GitError, install.InstallError):
        return False


def marker(root) -> Path:
    return Path(repo.git_dir(str(root))) / "hallgoose" / "provisioned"


def binding(root, state) -> str:
    return "\n".join((canonical(str(root)), state.role or "", state.scope or "", state.packet or ""))


def worktrees(root) -> list[Path]:
    from .gitutil import git, z_list
    return [Path(s[9:]).resolve() for s in z_list(git(str(root), "worktree", "list", "--porcelain", "-z"))
            if s.startswith("worktree ")]
