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


def packet_status(root, state) -> dict:
    """Inspect only the assignment header. Never return any packet contents."""
    if not state.packet or not state.scope or not NAME.fullmatch(state.packet):
        return {"status": "unassigned"}
    branch = "work/" + state.scope
    if repo.current_branch(str(root)) != branch:
        return {"status": "wrong_branch"}
    packet = directory(root) / "packets" / (state.packet + ".md")
    try:
        if packet.resolve() != packet:
            return {"status": "linked"}
        if not packet.is_file():
            return {"status": "missing"}
        expected = (f"id: {state.packet}", f"scope: {state.scope}", f"implementer: {branch}")
        with packet.open(encoding="utf-8-sig") as f:
            for line, value in enumerate(expected, 1):
                if f.readline(512).strip() != value:
                    return {"status": "mismatch", "line": line}
        return {"status": "assigned"}
    except (OSError, UnicodeError):
        return {"status": "unreadable"}


def assigned(root, state) -> bool:
    """A packet belongs to exactly one work/<scope> branch in this clone."""
    return packet_status(root, state)["status"] == "assigned"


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


def registrations(root) -> list[dict[str, str]]:
    """Keep Git's record boundaries, including prunable and detached flags."""
    from .gitutil import git
    raw = git(str(root), "worktree", "list", "--porcelain", "-z")
    records = []
    for block in raw.split("\0\0"):
        record = {}
        for field in block.split("\0"):
            key, _, value = field.partition(" ")
            if key:
                record[key] = value
        if "worktree" in record:
            records.append(record)
    return records


def worktrees(root) -> list[Path]:
    return [Path(r["worktree"]).resolve() for r in registrations(root)]
