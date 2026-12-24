"""Secret material patterns, shared by the stop step, pre-commit, CI and log redaction."""

from __future__ import annotations

import hashlib
import re

HIGH_CONFIDENCE = re.compile(
    r"BEGIN(?: [A-Z]+)? PRIVATE KEY"
    r"|AKIA[0-9A-Z]{16}"
    r"|ocid1\.(?:tenancy|user)\.oc1\.[A-Za-z0-9.]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{36,}"
    r"|github_pat_[A-Za-z0-9_]{40,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant|proj)-[A-Za-z0-9_-]{20,}"
    r"|sk_live_[A-Za-z0-9]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}")

ASSIGNMENT = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|access[_-]?key)[\"'`\s]*[:=][\"'`\s]*([A-Za-z0-9+/_-]{12,})", re.I)
ASSIGNMENT_OK = re.compile(
    r"REPLACE_ME|\$\{|\$\(|secretKeyRef|secretName|valueFrom|configMapKeyRef|example|placeholder|<[A-Za-z_-]+>", re.I)
URL_USERINFO = re.compile(r"(\w+://)[^/\s:@]+:[^/\s@]+@")
FLAG_VALUE = re.compile(r"(--?(?:password|passwd|token|secret|api-key|apikey)[=\s]+)(\S+)", re.I)

_CALL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CALL_ARG_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_., \t")
_LONG_DIGIT_WORD = re.compile(r"(?<![A-Za-z0-9_])[0-9][A-Za-z0-9_]{11,}")
_AFTER_CALL_OK = frozenset(",;}])")


def _is_benign_call(line: str, m: re.Match) -> bool:
    """True when an assignment match is an unquoted same-line function call name(...)
    with safe identifier/short-number arguments and a clean statement/delimiter end."""
    between = line[m.end(1):m.start(2)]
    sep = max(between.find(":"), between.find("="))
    after_sep = between[sep + 1:] if sep >= 0 else between
    if "'" in after_sep or '"' in after_sep or "`" in after_sep:
        return False
    if not _CALL_NAME.match(m.group(2)):
        return False
    pos = m.end(2)
    n = len(line)
    if pos >= n or line[pos] != "(":
        return False
    args_start = pos + 1
    pos = args_start
    depth = 1
    while pos < n and depth > 0:
        ch = line[pos]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch not in _CALL_ARG_CHARS:
            return False
        pos += 1
    if depth != 0:
        return False
    args_text = line[args_start:pos - 1]
    if _LONG_DIGIT_WORD.search(args_text):
        return False
    while pos < n and line[pos] in " \t":
        pos += 1
    return pos == n or line[pos] in _AFTER_CALL_OK


def find_high_confidence(text: str) -> list[str]:
    return [m.group(0)[:24] for m in HIGH_CONFIDENCE.finditer(text)]


def find_assignment_records(lines) -> list[tuple[str, str]]:
    """Return (full_line_sha256, snippet_160) for each line with a flagged assignment."""
    hits: list[tuple[str, str]] = []
    for line in lines:
        if ASSIGNMENT_OK.search(line):
            continue
        for m in ASSIGNMENT.finditer(line):
            if not _is_benign_call(line, m):
                digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
                hits.append((digest, line.strip()[:160]))
                break
    return hits


def find_assignments(lines) -> list[str]:
    return [snippet for _, snippet in find_assignment_records(lines)]


def redact(text: str) -> str:
    text = HIGH_CONFIDENCE.sub("[REDACTED]", text)
    text = URL_USERINFO.sub(r"\1[REDACTED]@", text)
    text = FLAG_VALUE.sub(r"\1[REDACTED]", text)
    text = ASSIGNMENT.sub(lambda m: m.group(0).replace(m.group(2), "[REDACTED]"), text)
    return text
