"""hallgoose explain: why a write, command or MCP call would be allowed or denied."""

from __future__ import annotations

import json
import os

from .engine import decide
from .policy import load_state
from .verdict import HONK


def build_request(root: str, cwd: str | None, write: str | list[str] | None, command: str | None, mcp: str | None,
                  arguments: dict | None = None, subagent: dict | None = None) -> dict:
    req = {"harness": "explain", "event": "explain", "project_root": root, "cwd": cwd or root}
    if write is not None:
        req.update(kind="write", paths=[write] if isinstance(write, str) else list(write))
    elif command is not None:
        req.update(kind="shell", command=command, dialect="unknown")
    elif subagent is not None:
        req.update(kind="subagent", action=subagent.get("action"), types=subagent.get("types"))
    else:
        req.update(kind="mcp", tool=mcp, arguments=arguments or {})
    return req


def headline(v, kind: str) -> str:
    if v.audit:
        return "Allowed in audit mode (standard mode would deny it, and it was logged)."
    if not v.denied:
        return "Allowed."
    if v.category == "human-only":
        return f"{HONK} Human-only action."
    return {"write": f"{HONK} Write denied.", "shell": f"{HONK} Command denied.", "mcp": f"{HONK} MCP call denied.",
            "subagent": f"{HONK} Subagent denied."}[kind]


def run(root: str | None, cwd: str | None, write=None, command=None, mcp=None, as_json=False, policy_dir=None,
        arguments: dict | None = None, subagent: dict | None = None) -> int:
    root = root or os.getcwd()
    req = build_request(root, cwd, write, command, mcp, arguments, subagent)
    v = decide(req, policy_dir)
    if as_json:
        print(json.dumps(v.to_json()))
        return 0 if not v.denied else 1
    state = load_state(root)
    rows = [("Active scope", state.scope or "none (worktree locked)")]
    if req["kind"] == "write":
        for p in req["paths"]:
            rows.append(("Requested", p))
    elif req["kind"] == "shell":
        rows.append(("Command", command))
    elif req["kind"] == "subagent":
        rows.append(("Subagent", json.dumps(subagent)))
    else:
        rows.append(("MCP tool", mcp))
        if arguments:
            rows.append(("Arguments", json.dumps(arguments)[:200]))
    if v.rule:
        rows.append(("Rule", v.rule))
    if v.policy:
        rows.append(("Policy", v.policy))
    if v.denied or v.audit:
        reason = v.reason.removeprefix(HONK).strip()
        rows.append(("Reason", reason))
    print(headline(v, req["kind"]))
    for k, val in rows:
        print(f"  {k:<15} {val}")
    return 0 if not v.denied else 1
