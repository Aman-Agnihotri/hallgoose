"""Audit log: what standard mode would deny, kept outside the repository.

Logs go to ~/.hallgoose/logs/<repo-id>/audit-<date>.jsonl and are never
committed. They hold the rule, the verdict and the paths involved. File
contents are never logged; command text is redacted for secret patterns.
"""

from __future__ import annotations

import datetime as _dt
import json
import sys

from . import repo
from .secrets import redact


def log(project_root: str, request: dict, verdict, effective: str) -> None:
    try:
        d = repo.logs_dir(project_root)
        d.mkdir(parents=True, exist_ok=True)
        now = _dt.datetime.now(_dt.timezone.utc)
        entry = {
            "time": now.isoformat(timespec="seconds"),
            "harness": request.get("harness", ""),
            "kind": request.get("kind", ""),
            "rule": verdict.rule,
            "category": verdict.category,
            "standard": "deny",
            "effective": effective,
            "paths": verdict.paths,
        }
        if request.get("kind") == "shell":
            entry["command"] = redact(str(request.get("command", "")))[:2000]
        if request.get("kind") == "mcp":
            entry["tool"] = str(request.get("tool", ""))
        with open(d / f"audit-{now.date().isoformat()}.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError as e:
        print(f"hallgoose: could not write the audit log: {e}", file=sys.stderr)
