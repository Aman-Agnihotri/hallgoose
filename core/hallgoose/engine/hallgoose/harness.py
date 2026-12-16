"""Harness adapters' translation layer: native hook payload in, native hook output out.

Each harness sends its own payload shape and expects its own output format. This module
turns a payload into the engine's normalised request and the engine's verdict into the
harness's format. It adds and removes no rules: every decision comes from engine.decide.

Supported harnesses and events:
  claude       pre-tool, stop, subagent-stop, session-start
  codex        pre-tool, stop, subagent-stop, session-start
  antigravity  pre-tool, stop

Output is always one JSON object on stdout with exit 0, so a wrapper can treat anything
else (no output, a non-zero exit) as a failure and print the harness's deny itself.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import repo
from . import verdict as V

HARNESSES = ("claude", "codex", "antigravity")
EVENTS = {
    "claude": ("pre-tool", "stop", "subagent-stop", "session-start"),
    "codex": ("pre-tool", "stop", "subagent-stop", "session-start"),
    "antigravity": ("pre-tool", "stop"),
}
STOP_EVENTS = ("stop", "subagent-stop")


class HarnessError(Exception):
    """The payload has a shape this adapter does not know; the call is denied."""


# ---------------------------------------------------------------- project root

def find_root(start: str | None) -> str | None:
    """The nearest folder at or above start that holds both .git and .hallgoose."""
    if not start:
        return None
    p = Path(start)
    try:
        p = p.resolve()
    except OSError:
        return None
    for d in (p, *p.parents):
        if (d / ".hallgoose").is_dir() and (d / ".git").exists():
            return str(d)
    return None


def _root(payload_paths: list[str], env: dict) -> str:
    """Payload paths first (the harness's own view), then the wrapper's HALLGOOSE_ROOT."""
    for cand in payload_paths:
        r = find_root(cand)
        if r:
            return r
    wr = env.get("HALLGOOSE_ROOT")
    if wr and Path(wr).is_dir():
        return wr
    raise HarnessError("could not find the project root (a folder with .git and .hallgoose) from the hook payload")


def _dict(value, what: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise HarnessError(f"{what} is not a JSON object")
    return value


def _str(value) -> str:
    return value if isinstance(value, str) else ""


# ---------------------------------------------------------------- apply_patch

PATCH_FILE = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+?)\s*$")


def patch_paths(patch: str) -> list[str]:
    """Every file an apply_patch body touches (added, updated, deleted, or moved to)."""
    out = []
    for line in patch.splitlines():
        m = PATCH_FILE.match(line)
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


# ---------------------------------------------------------------- payload -> request

def _base(harness: str, root: str, cwd: str) -> dict:
    return {"harness": harness, "event": "pre_tool", "project_root": root, "cwd": cwd or root}


def claude_request(payload: dict, env: dict) -> dict:
    tool = _str(payload.get("tool_name"))
    ti = _dict(payload.get("tool_input"), "tool_input")
    cwd = _str(payload.get("cwd"))
    root = _root([env.get("CLAUDE_PROJECT_DIR", ""), cwd], env)
    req = _base("claude", root, cwd)
    if tool == "Bash":
        req.update(kind="shell", command=_str(ti.get("command")))
    elif tool in ("Write", "Edit", "MultiEdit"):
        req.update(kind="write", paths=[_str(ti.get("file_path"))])
    elif tool == "NotebookEdit":
        req.update(kind="write", paths=[_str(ti.get("notebook_path"))])
    elif tool.startswith("mcp__"):
        req.update(kind="mcp", tool=tool, arguments=ti)
    elif tool in ("Task", "Agent"):
        # Claude Code runs a Task without subagent_type as its general-purpose agent.
        req.update(kind="subagent", action="invoke", types=[_str(ti.get("subagent_type")) or "general-purpose"])
    else:
        raise HarnessError(f"tool '{tool or '<missing>'}' is not one the Claude Code adapter guards; "
                           "its matcher in .claude/settings.json and this translator disagree")
    return req


def codex_request(payload: dict, env: dict) -> dict:
    tool = _str(payload.get("tool_name"))
    ti = _dict(payload.get("tool_input"), "tool_input")
    cwd = _str(payload.get("cwd"))
    root = _root([cwd], env)
    req = _base("codex", root, cwd)
    if tool == "Bash":
        req.update(kind="shell", command=_str(ti.get("command")))
    elif tool in ("apply_patch", "Edit", "Write"):
        patch = _str(ti.get("command")) or _str(ti.get("patch")) or _str(ti.get("input"))
        req.update(kind="write", paths=patch_paths(patch))
    elif tool.startswith("mcp__"):
        req.update(kind="mcp", tool=tool, arguments=ti)
    else:
        raise HarnessError(f"tool '{tool or '<missing>'}' is not one the Codex adapter guards; "
                           "its matcher in .codex/hooks.json and this translator disagree")
    return req


def _ag_mcp_arguments(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {"raw": raw}
        return parsed if isinstance(parsed, dict) else {"raw": raw}
    return {}


def antigravity_request(payload: dict, env: dict) -> dict:
    tc = _dict(payload.get("toolCall"), "toolCall")
    tool = _str(tc.get("name"))
    args = _dict(tc.get("args"), "toolCall.args")
    ws = payload.get("workspacePaths")
    ws = [w for w in ws if isinstance(w, str)] if isinstance(ws, list) else []
    cwd = _str(payload.get("cwd"))
    root = _root(ws + [cwd], env)
    req = _base("antigravity", root, _str(args.get("Cwd")) or cwd)
    if tool == "run_command":
        req.update(kind="shell", command=_str(args.get("CommandLine")))
    elif tool in ("write_file", "edit_file"):
        req.update(kind="write", paths=[_str(args.get("Path")) or _str(args.get("TargetFile"))])
    elif tool == "define_subagent":
        req.update(kind="subagent", action="define", types=[_str(args.get("name"))])
    elif tool == "invoke_subagent":
        if "TypeName" in args:                       # flat shape seen live in CLI 1.5.30
            specs = [args]
        else:                                        # documented shape: Subagents[]
            specs = args.get("Subagents")
            if not isinstance(specs, list):
                specs = []
        types, other_workspace = [], False
        for s in specs:
            if not isinstance(s, dict):
                types.append("")
                continue
            types.append(_str(s.get("TypeName")))
            if _str(s.get("Workspace")).strip():
                other_workspace = True
        # A subagent in another workspace runs with that workspace's permissions, which this
        # hook cannot verify yet (phase 4), so that shape is denied as unknown.
        req.update(kind="subagent", action="invoke-in-workspace" if other_workspace else "invoke", types=types)
    elif tool == "call_mcp_tool":
        server, name = _str(args.get("ServerName")).strip(), _str(args.get("ToolName")).strip()
        req.update(kind="mcp", tool=f"mcp__{server}__{name}" if server and name else "",
                   arguments=_ag_mcp_arguments(args.get("Arguments")))
    elif tool.startswith("mcp_"):
        rest = tool[len("mcp_"):]
        server, _, name = rest.partition("_")
        req.update(kind="mcp", tool=f"mcp__{server}__{name}" if server and name else "", arguments=args)
    else:
        raise HarnessError(f"tool '{tool or '<missing>'}' is not one the Antigravity adapter guards; "
                           "its matcher in .agents/hooks.json and this translator disagree")
    return req


TRANSLATORS = {"claude": claude_request, "codex": codex_request, "antigravity": antigravity_request}


def stop_request(harness: str, payload: dict, env: dict) -> tuple[dict, str]:
    """The stop-step request, and the session key its attempt counter is kept under."""
    cwd = _str(payload.get("cwd"))
    if harness == "antigravity":
        ws = payload.get("workspacePaths")
        ws = [w for w in ws if isinstance(w, str)] if isinstance(ws, list) else []
        root = _root(ws + [cwd], env)
        key = _str(payload.get("conversationId")) or "session"
    else:
        extra = [env.get("CLAUDE_PROJECT_DIR", "")] if harness == "claude" else []
        root = _root(extra + [cwd], env)
        key = _str(payload.get("agent_id")) or _str(payload.get("session_id")) or "session"
    return {"harness": harness, "event": "stop", "kind": "stop", "project_root": root, "cwd": cwd or root}, key


# ---------------------------------------------------------------- stop attempts

def _attempt_file(root: str, harness: str, key: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", key)[:120] or "session"
    return repo.hallgoose_home() / "state" / repo.repo_id(root) / f"stop-{harness}-{safe}.n"


def next_attempt(root: str, harness: str, key: str) -> int:
    f = _attempt_file(root, harness, key)
    try:
        return int(f.read_text(encoding="utf-8").strip() or 0) + 1
    except (OSError, ValueError):
        return 1


def record_attempt(root: str, harness: str, key: str, attempt: int, denied: bool) -> None:
    f = _attempt_file(root, harness, key)
    try:
        if denied:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(str(attempt), encoding="utf-8")
        else:
            f.unlink(missing_ok=True)
    except OSError:
        pass


# ---------------------------------------------------------------- verdict -> native output

def _reason(v: V.Verdict) -> str:
    tag = f" [{v.rule}]" if v.rule else ""
    return (v.reason or f"{V.HONK} denied.") + tag


def render(harness: str, event: str, v: V.Verdict) -> dict:
    if event == "session-start":
        if not v.denied:
            return {}
        return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": _reason(v)}}
    if event in STOP_EVENTS:
        if not v.denied:
            return {}
        if harness == "antigravity":
            return {"decision": "continue", "reason": _reason(v)}
        return {"decision": "block", "reason": _reason(v)}
    if harness == "antigravity":
        return {"decision": "deny", "reason": _reason(v)} if v.denied else {"decision": "allow"}
    if not v.denied:
        return {}          # no decision: the harness's own permission flow still applies
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": _reason(v)}}


def handle(harness: str, event: str, raw: str, env: dict | None = None) -> dict:
    """The whole hook: raw payload text in, native output out. Never raises."""
    from .engine import decide
    from .policy import load_policy, load_state

    env = dict(os.environ if env is None else env)
    try:
        if harness not in HARNESSES or event not in EVENTS[harness]:
            raise HarnessError(f"unknown harness or event '{harness} {event}'")
        try:
            payload = json.loads(raw)
        except ValueError as e:
            raise HarnessError(f"the hook payload is not valid JSON ({e})") from e
        if not isinstance(payload, dict):
            raise HarnessError("the hook payload is not a JSON object")

        if event == "session-start":
            cwd = _str(payload.get("cwd"))
            root = _root(([env.get("CLAUDE_PROJECT_DIR", "")] if harness == "claude" else []) + [cwd], env)
            pol = load_policy(Path(root) / ".hallgoose")
            problems = list(pol.errors) + list(load_state(root).errors)
            if pol.mode == "strict" and not problems:
                problems.append("enforcement mode is strict and no sandbox is verified for this harness, so every tool call will be denied")
            if not problems:
                return render(harness, event, V.allow())
            return render(harness, event, V.deny("session-check", f"{V.HONK} hallgoose found problems, so tool calls will be denied until a person "
                                                 "fixes them: " + "; ".join(problems[:5]), V.INTERNAL))

        if event in STOP_EVENTS:
            req, key = stop_request(harness, payload, env)
            root = req["project_root"]
            if load_state(root).locked:
                return render(harness, event, V.allow())     # a locked worktree has nothing to hand back
            attempt = next_attempt(root, harness, key)
            req["attempt"] = attempt
            v = decide(req)
            record_attempt(root, harness, key, attempt, v.denied)
            return render(harness, event, v)

        req = TRANSLATORS[harness](payload, env)
        return render(harness, event, decide(req))
    except HarnessError as e:
        v = V.deny("hook-payload", f"{V.HONK} {e}; blocking (fail closed). Stop and report this; do not retry it another way.", V.INTERNAL)
    except Exception as e:  # noqa: BLE001 - every crash becomes the harness's deny
        v = V.deny("internal-error", f"{V.HONK} the hallgoose hook failed ({type(e).__name__}: {e}); blocking (fail closed).", V.INTERNAL)
    if event in STOP_EVENTS or event == "session-start":
        # Never trap an agent in a stop loop because the checker itself broke; say so instead.
        return {"systemMessage": _reason(v)}
    return render(harness, "pre-tool", v)
