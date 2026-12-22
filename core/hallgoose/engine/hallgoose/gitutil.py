"""Small git helpers for the checks and the stop step."""

from __future__ import annotations

import os
import subprocess
from contextlib import contextmanager
from contextvars import ContextVar

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


class GitError(RuntimeError):
    pass


class EvidenceOverride(GitError):
    pass


_evidence = ContextVar("evidence_git", default=False)


@contextmanager
def evidence_git():
    """Scope the Git view to one evidence operation, including nested CI checks."""
    token = _evidence.set(True)
    try:
        yield
    finally:
        _evidence.reset(token)


def git_env(env=None):
    e = os.environ.copy()
    for k in ("GIT_DIR", "GIT_WORK_TREE"):
        e.pop(k, None)
    if env:
        e.update(env)
    if _evidence.get():
        for name in ("GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE"):
            if name in e:
                raise EvidenceOverride(f"Evidence cannot use {name}.")
        e.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
    return e


def project_env():
    return git_env() if _evidence.get() else None


def _command(root, args):
    # Require Git to recognize the option. Old Git may silently ignore an env var.
    flags = ["--no-lazy-fetch"] if _evidence.get() else []
    return ["git", *flags, "-C", str(root), *args]


def git(root: str, *args: str, check: bool = True, text: bool = True, env: dict | None = None) -> str:
    try:
        p = subprocess.run(_command(root, args), capture_output=True, env=git_env(env), timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitError(f"git {' '.join(args)}: {exc}") from exc
    if check and p.returncode != 0:
        raise GitError(f"git {' '.join(args)} failed: {p.stderr.decode('utf-8', 'replace').strip()}")
    out = p.stdout
    return out.decode("utf-8", "replace") if text else out


def run(root: str, *args: str, env: dict | None = None, timeout: int = 60, input: bytes | None = None) -> tuple[int, str, str]:
    """(exit code, stdout, stderr) of one git command, decoded as UTF-8 whatever the locale.

    git prints paths and config values as UTF-8 bytes; decoding them with the Windows locale
    turns a folder named cafe-with-an-accent into mojibake. Never raises: a git that cannot
    start gives code 127.
    """
    try:
        p = subprocess.run(_command(root, args), capture_output=True, env=git_env(env), timeout=timeout,
                           input=input if input is not None else b"")
    except (GitError, OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace").strip()


def ok(root: str, *args: str) -> bool:
    try:
        git(root, *args)
        return True
    except GitError:
        return False


def z_list(out: str) -> list[str]:
    return [p for p in out.split("\0") if p]


def current_branch(root: str) -> str:
    try:
        return git(root, "symbolic-ref", "--short", "-q", "HEAD").strip()
    except GitError:
        return ""


def has_head(root: str) -> bool:
    return ok(root, "rev-parse", "--verify", "-q", "HEAD")


def resolve_base(root: str) -> str:
    """Base for 'what is on this branch': merge-base with upstream, else main/master."""
    if not has_head(root):
        return EMPTY_TREE
    try:
        up = git(root, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}").strip()
        return git(root, "merge-base", "HEAD", up).strip()
    except GitError:
        pass
    for b in ("main", "master", "origin/main", "origin/master"):
        try:
            return git(root, "merge-base", "HEAD", b).strip()
        except GitError:
            continue
    return "HEAD"


def added_lines(diff_text: str) -> list[str]:
    return [l[1:] for l in diff_text.splitlines() if l.startswith("+") and not l.startswith("+++")]
