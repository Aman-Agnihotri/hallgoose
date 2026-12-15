"""Secret material patterns, shared by the stop step, pre-commit, CI and log redaction."""

from __future__ import annotations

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
    r"(password|passwd|secret|token|api[_-]?key|access[_-]?key)[\"'\s]*[:=][\"'\s]*([A-Za-z0-9+/_-]{12,})", re.I)
ASSIGNMENT_OK = re.compile(
    r"REPLACE_ME|\$\{|\$\(|secretKeyRef|secretName|valueFrom|configMapKeyRef|example|placeholder|<[A-Za-z_-]+>", re.I)
URL_USERINFO = re.compile(r"(\w+://)[^/\s:@]+:[^/\s@]+@")
FLAG_VALUE = re.compile(r"(--?(?:password|passwd|token|secret|api-key|apikey)[=\s]+)(\S+)", re.I)


def find_high_confidence(text: str) -> list[str]:
    return [m.group(0)[:24] for m in HIGH_CONFIDENCE.finditer(text)]


def find_assignments(lines) -> list[str]:
    hits = []
    for line in lines:
        if ASSIGNMENT.search(line) and not ASSIGNMENT_OK.search(line):
            hits.append(line.strip()[:160])
    return hits


def redact(text: str) -> str:
    text = HIGH_CONFIDENCE.sub("[REDACTED]", text)
    text = URL_USERINFO.sub(r"\1[REDACTED]@", text)
    text = FLAG_VALUE.sub(r"\1[REDACTED]", text)
    text = ASSIGNMENT.sub(lambda m: m.group(0).replace(m.group(2), "[REDACTED]"), text)
    return text
