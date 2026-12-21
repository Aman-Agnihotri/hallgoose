"""Path resolution against the project root.

Every path is resolved against the project root (relative paths against the
command's working directory), with symlinks followed. The result is one of:
  repo     inside the project root; .rel is the '/'-separated relative path
  exchange inside this clone's shared exchange when orchestration is enabled
  tmp      a scratch location (/tmp, the system temp dirs, null sinks)
  outside  anywhere else, including anything that cannot be resolved
"""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass

IS_WINDOWS = os.name == "nt"

NULL_SINKS = {"$null", "${null}", "/dev/null", "/dev/stdout", "/dev/stderr", "nul", "nul:"}
_DRIVE = re.compile(r"^[A-Za-z]:/")
_MSYS = re.compile(r"^/([A-Za-z])(/|$)")


def to_slashes(p: str) -> str:
    return p.replace("\\", "/")


def _msys_to_windows(p: str) -> str:
    # Git Bash spells C:\x as /c/x
    m = _MSYS.match(p)
    if m and IS_WINDOWS:
        return m.group(1).upper() + ":/" + p[m.end():]
    return p


def is_absolute(p: str) -> bool:
    p = to_slashes(p)
    return p.startswith("/") or bool(_DRIVE.match(p))


def canonical(p: str) -> str:
    """Absolute, symlink-free, '/'-separated, no trailing '/'."""
    p = _msys_to_windows(to_slashes(p))
    real = to_slashes(os.path.realpath(p))
    if len(real) > 1 and real.endswith("/") and not re.fullmatch(r"[A-Za-z]:/", real):
        real = real.rstrip("/")
    return real


def _key(p: str) -> str:
    return p.lower() if IS_WINDOWS else p


def relative_to(path: str, root: str) -> str | None:
    """Relative path of path under root, '.' for root itself, None if outside."""
    kp, kr = _key(path), _key(root)
    if kp == kr:
        return "."
    prefix = kr if kr.endswith("/") else kr + "/"
    if kp.startswith(prefix):
        return path[len(prefix):]
    return None


def is_null_sink(raw: str) -> bool:
    return raw.strip().lower() in NULL_SINKS


def _ambiguous_windows_path(path: str) -> bool:
    # realpath cannot expand a non-existent leaf. Reject stream syntax and
    # spellings that Win32 can trim to a different name before opening it.
    tail = path[2:] if _DRIVE.match(path) else path
    return ":" in tail or any(part not in (".", "..") and part.endswith((".", " "))
                              for part in tail.split("/"))


def _temp_roots() -> list[str]:
    roots = []
    for t in (os.environ.get("TMPDIR"), os.environ.get("TEMP"), os.environ.get("TMP"), tempfile.gettempdir()):
        if t:
            try:
                c = canonical(t)
            except (OSError, ValueError):
                continue
            if c not in roots and c not in ("/", ""):
                roots.append(c)
    return roots


@dataclass
class Resolved:
    kind: str      # "repo", "exchange", "tmp" or "outside"
    rel: str       # repo-relative path ("." for the root) when kind == "repo"
    abs: str       # canonical absolute path ("" for null sinks)
    raw: str

    def describe(self, root: str) -> str:
        return f"path '{self.raw}' resolved to '{self.abs or self.raw}'; project root is '{root}'"


class Resolver:
    def __init__(self, project_root: str, cwd: str | None = None):
        self.root = canonical(project_root)
        base = cwd or project_root
        self.base = canonical(base)
        self.exchange = None
        self.evidence = None
        self.personal = None
        self.codex_home = None

    def resolve(self, raw: str) -> Resolved:
        if is_null_sink(raw):
            return Resolved("tmp", "", "", raw)
        p = _msys_to_windows(to_slashes(raw.strip()))
        if p.startswith("~/") or p == "~":
            p = to_slashes(os.path.expanduser(p))
        if IS_WINDOWS and _ambiguous_windows_path(p):
            return Resolved("outside", "", p, raw)
        if _DRIVE.match(p) and not IS_WINDOWS:
            return Resolved("outside", "", p, raw)
        if not is_absolute(p):
            p = self.base + "/" + p
        try:
            absp = canonical(p)
        except (OSError, ValueError):
            return Resolved("outside", "", p, raw)
        # Existing 8.3 aliases expand through realpath. If an alias remains
        # unresolved, never grant access on the basis of the short spelling.
        if IS_WINDOWS and re.search(r"(?:^|/)[^/]{1,6}~[0-9]+(?:\.[^/]{1,3})?(?:/|$)", absp):
            return Resolved("outside", "", absp, raw)
        # Local evidence is never scratch space, even without orchestration.
        literal = to_slashes(os.path.abspath(p))
        if self.evidence and any(relative_to(path, self.evidence) is not None for path in (literal, absp)):
            return Resolved("outside", "", absp, raw)
        # A test or developer may keep the exchange under /tmp. Its ACL still applies.
        if self.exchange:
            area = relative_to(absp, self.exchange)
            named = relative_to(literal, self.exchange)
            if area is not None or named is not None:
                if area != named or _key(literal) != _key(absp):
                    return Resolved("outside", "", absp, raw)
                return Resolved("exchange", area, absp, raw)
            if any(base and relative_to(absp, base) is not None for base in (self.personal, self.codex_home)):
                return Resolved("outside", "", absp, raw)
        rel = relative_to(absp, self.root)
        if rel is not None:
            return Resolved("repo", rel, absp, raw)
        if self.exchange:
            # A sibling checkout under a temporary directory is never scratch space.
            from pathlib import Path
            target = Path(absp)
            if any((d / ".git").exists() for d in (target, *target.parents)):
                return Resolved("outside", "", absp, raw)
        lit = to_slashes(raw.strip())
        if lit == "/tmp" or lit.startswith("/tmp/"):
            return Resolved("tmp", "", absp, raw)
        for t in _temp_roots():
            if relative_to(absp, t) is not None:
                return Resolved("tmp", "", absp, raw)
        return Resolved("outside", "", absp, raw)
