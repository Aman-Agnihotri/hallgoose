"""Repository identity and per-user state locations (no subprocess needed)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .paths import canonical, to_slashes


def git_common_dir(root: str) -> str | None:
    """The git common dir for a work tree root (shared by all its worktrees)."""
    dotgit = Path(root) / ".git"
    if dotgit.is_dir():
        return canonical(str(dotgit))
    if dotgit.is_file():
        try:
            text = dotgit.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if not text.startswith("gitdir:"):
            return None
        gitdir = to_slashes(text[len("gitdir:"):].strip())
        gd = Path(gitdir) if os.path.isabs(gitdir) else (Path(root) / gitdir)
        common = gd / "commondir"
        if common.is_file():
            c = to_slashes(common.read_text(encoding="utf-8", errors="replace").strip())
            cp = Path(c) if os.path.isabs(c) else (gd / c)
            return canonical(str(cp))
        return canonical(str(gd))
    return None


def git_dir(root: str) -> str | None:
    """The worktree's own git dir (where HEAD lives)."""
    dotgit = Path(root) / ".git"
    if dotgit.is_dir():
        return str(dotgit)
    if dotgit.is_file():
        try:
            text = dotgit.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if text.startswith("gitdir:"):
            gd = to_slashes(text[len("gitdir:"):].strip())
            return gd if os.path.isabs(gd) else str(Path(root) / gd)
    return None


def current_branch(root: str) -> str | None:
    """The checked-out branch name, '' for a detached HEAD, None when unknown."""
    gd = git_dir(root)
    if not gd:
        return None
    try:
        head = (Path(gd) / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if head.startswith("ref: refs/heads/"):
        return head[len("ref: refs/heads/"):]
    return ""


def repo_id(root: str) -> str:
    """A stable id for a clone: every worktree of it shares one id."""
    base = git_common_dir(root) or canonical(root)
    key = base.lower() if os.name == "nt" else base
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def hallgoose_home() -> Path:
    """~/.hallgoose on every OS (HALLGOOSE_HOME overrides it, for tests)."""
    env = os.environ.get("HALLGOOSE_HOME")
    if env:
        return Path(env)
    return Path.home() / ".hallgoose"


def logs_dir(root: str) -> Path:
    return hallgoose_home() / "logs" / repo_id(root)


def exchange_dir(root: str) -> Path:
    return hallgoose_home() / "exchange" / repo_id(root)
