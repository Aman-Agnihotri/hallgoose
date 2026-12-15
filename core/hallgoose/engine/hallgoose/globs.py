"""Scope globs.

Rules (gitignore-like, anchored at the repository root):
  *     any characters except '/'
  **    any number of path segments ('docs/**' covers docs and everything under it)
  ?     one character except '/'
  [..]  a character class ('[!..]' negates); never matches '/'
A pattern ending in '/' means that directory and everything under it.
Paths are compared with '/' separators, relative to the repository root.
"""

from __future__ import annotations

import re
from functools import lru_cache


class GlobError(ValueError):
    pass


def _translate(pat: str) -> str:
    out = []
    i, n = 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "*":
            if pat[i:i + 2] == "**":
                before_ok = i == 0 or pat[i - 1] == "/"
                after = pat[i + 2:i + 3]
                if not before_ok or after not in ("", "/"):
                    raise GlobError(f"'**' must be a whole path segment in '{pat}'")
                if after == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    # trailing '**': this directory's contents (the '/' before it is optional)
                    if out and out[-1] == "/":
                        out.pop()
                        out.append("(?:/.*)?")
                    else:
                        out.append(".*")
                    i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = i + 1
            if j < n and pat[j] in "!^":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                raise GlobError(f"unclosed '[' in '{pat}'")
            body = pat[i + 1:j]
            neg = body[:1] in ("!", "^")
            if neg:
                body = body[1:]
            body = body.replace("\\", "\\\\")
            out.append(("[^/" if neg else "[") + body + "]")
            i = j
        elif c == "/":
            out.append("/")
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def normalise_pattern(raw: str) -> str:
    pat = raw.strip().replace("\\", "/")
    while pat.startswith("./"):
        pat = pat[2:]
    pat = pat.lstrip("/")
    if pat.endswith("/"):
        pat = pat + "**"
    if not pat:
        raise GlobError("empty pattern")
    if pat.startswith("!"):
        raise GlobError(f"negated patterns are not supported ('{raw.strip()}')")
    parts = pat.split("/")
    if any(p in ("..", ".") for p in parts):
        raise GlobError(f"'.' and '..' segments are not allowed ('{raw.strip()}')")
    if re.match(r"^[A-Za-z]:", pat):
        raise GlobError(f"absolute paths are not allowed ('{raw.strip()}')")
    return pat


@lru_cache(maxsize=4096)
def compile_glob(raw: str) -> re.Pattern:
    pat = normalise_pattern(raw)
    return re.compile(r"\A" + _translate(pat) + r"\Z", re.S)


def match(raw_pattern: str, path: str) -> bool:
    return compile_glob(raw_pattern).match(path) is not None


def match_any(patterns, path: str) -> str | None:
    """Returns the first pattern that matches path, or None."""
    for p in patterns:
        if compile_glob(p).match(path):
            return p
    return None


def read_glob_file(text: str) -> list[str]:
    """Parses a glob list: one pattern per line, '#' starts a comment."""
    pats = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            compile_glob(line)  # validates
            pats.append(line)
    return pats


def literal_prefix(raw: str) -> str:
    """The longest leading part of a pattern with no wildcard (for self-tests)."""
    pat = normalise_pattern(raw)
    out = []
    for seg in pat.split("/"):
        if any(ch in seg for ch in "*?["):
            break
        out.append(seg)
    return "/".join(out)
