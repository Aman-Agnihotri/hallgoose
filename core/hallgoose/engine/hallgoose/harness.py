"""Harness adapters' translation layer: native hook payload in, native hook output out.

Each harness sends its own payload shape and expects its own output format. This module
turns a payload into the engine's normalised request and the engine's verdict into the
harness's format. It adds and removes no rules: every decision comes from engine.decide.

Supported harnesses and events:
  claude       pre-tool, stop, subagent-stop, session-start
  codex        pre-tool, stop, subagent-stop, session-start
  antigravity  pre-tool, stop

Output is always one JSON object on stdout with exit 0, written by dump() in one of the
exact shapes listed in OUTPUT_SHAPES, so a wrapper can treat anything else (no output, a
non-zero exit, any other text) as a failure and print the harness's deny itself.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import canary, repo
from . import verdict as V

HARNESSES = ("claude", "codex", "antigravity")
EVENTS = {
    "claude": ("pre-tool", "stop", "subagent-stop", "session-start"),
    "codex": ("pre-tool", "stop", "subagent-stop", "session-start"),
    "antigravity": ("pre-tool", "stop"),
}
STOP_EVENTS = ("stop", "subagent-stop")
# The shell tools each harness guards. Claude Code's PowerShell tool is its main shell on
# Windows when enabled; the engine analyses bash and PowerShell syntax alike.
CLAUDE_SHELL_TOOLS = ("Bash", "PowerShell")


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
    if tool in CLAUDE_SHELL_TOOLS:
        dialect = "powershell" if tool == "PowerShell" else "bash"
        req.update(kind="shell", command=_str(ti.get("command")), dialect=dialect)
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
        req.update(kind="shell", command=_str(ti.get("command")), dialect="unknown")
    elif tool in ("spawn_agent", "Agent"):
        # Codex has no stable role/permission contract for this input yet.
        req.update(kind="subagent", action="unverified-spawn", types=[])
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


UNKNOWN_SHAPE = "invoke-unknown-shape"     # the engine denies any action but invoke as subagent-shape


def _ag_subagents(args: dict) -> tuple[str, list]:
    """(action, types) for invoke_subagent. Exactly one known shape is accepted: the documented
    Subagents[] array, or the flat TypeName shape seen live in CLI 1.5.30. Both at once, neither,
    or any malformed spec is an unknown shape, which the engine denies."""
    flat, listed = "TypeName" in args, "Subagents" in args
    if flat == listed:
        return UNKNOWN_SHAPE, []
    if listed and "Workspace" in args:
        return UNKNOWN_SHAPE, []
    specs = [args] if flat else args["Subagents"]
    if not isinstance(specs, list) or not specs:
        return UNKNOWN_SHAPE, []
    types, elsewhere = [], False
    for spec in specs:
        if not isinstance(spec, dict) or (not flat and "Subagents" in spec):
            return UNKNOWN_SHAPE, []
        t = spec.get("TypeName")
        if not isinstance(t, str):
            return UNKNOWN_SHAPE, []
        types.append(t)
        if "Workspace" in spec:
            w = spec["Workspace"]
            if not isinstance(w, str):
                return UNKNOWN_SHAPE, []
            if w.strip():
                elsewhere = True
    return ("invoke-in-workspace" if elsewhere else "invoke"), types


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
        req.update(kind="shell", command=_str(args.get("CommandLine")), dialect="unknown")
    elif tool in ("write_file", "edit_file"):
        req.update(kind="write", paths=[_str(args.get("Path")) or _str(args.get("TargetFile"))])
    elif tool == "define_subagent":
        req.update(kind="subagent", action="define", types=[_str(args.get("name"))])
    elif tool == "invoke_subagent":
        action, types = _ag_subagents(args)
        req.update(kind="subagent", action=action, types=types)
        if action == "invoke-in-workspace":
            req["workspaces"] = [s.get("Workspace", "") for s in args.get("Subagents", [args])]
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


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _assignments_file(root: str, harness: str, key: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", key)[:120] or "session"
    return repo.hallgoose_home() / "state" / repo.repo_id(root) / f"stop-{harness}-{safe}.assignments.json"


def load_seen_assignments(root: str, harness: str, key: str) -> tuple[set[str], set[str]] | None:
    """Load (reported, warned) SHA-256 sets for this stop session.

    Returns (set(), set()) if absent, or None if unreadable or corrupt so callers fail closed.
    """
    f = _assignments_file(root, harness, key)
    try:
        raw = f.read_text(encoding="utf-8")
    except FileNotFoundError:
        return set(), set()
    except OSError:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    rep, wrn = data.get("reported"), data.get("warned")
    if not isinstance(rep, list) or not isinstance(wrn, list):
        return None
    if not all(isinstance(x, str) and _HEX64.match(x) for x in rep + wrn):
        return None
    return set(rep), set(wrn)


def save_seen_assignments(root: str, harness: str, key: str, reported: set[str], warned: set[str]) -> bool:
    """Persist (reported, warned) full-line SHA-256 digests next to the stop attempt counter."""
    f = _assignments_file(root, harness, key)
    payload = json.dumps({"reported": sorted(reported), "warned": sorted(warned)}, ensure_ascii=True, separators=(",", ":"))
    try:
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(payload, encoding="utf-8")
        return f.read_text(encoding="utf-8") == payload
    except OSError:
        return False


class AttemptStoreError(Exception):
    """The stop attempt counter cannot be read or saved, so the retry cap cannot be enforced."""


def next_attempt(root: str, harness: str, key: str) -> int:
    f = _attempt_file(root, harness, key)
    try:
        text = f.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return 1
    except OSError as e:
        raise AttemptStoreError(f"cannot read the stop attempt counter ({type(e).__name__})") from e
    if not text.isdigit():
        raise AttemptStoreError("the stop attempt counter is corrupt")
    return int(text) + 1


def record_attempt(root: str, harness: str, key: str, attempt: int, denied: bool) -> None:
    f = _attempt_file(root, harness, key)
    try:
        if denied:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(str(attempt), encoding="utf-8")
            if f.read_text(encoding="utf-8").strip() != str(attempt):
                raise OSError("the counter did not read back")
        else:
            f.unlink(missing_ok=True)
    except OSError as e:
        if denied:
            raise AttemptStoreError(f"cannot save the stop attempt counter ({type(e).__name__})") from e


def clear_attempts(root: str, harness: str, key: str) -> None:
    try:
        _attempt_file(root, harness, key).unlink(missing_ok=True)
    except OSError:
        pass


# ---------------------------------------------------------------- verdict -> native output

def _reason(v: V.Verdict) -> str:
    tag = f" [{v.rule}]" if v.rule else ""
    return (v.reason or f"{V.HONK} denied.") + tag


_S = r'"(?:[^"\\\x00-\x1f\x7f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"'     # a JSON string, as dump() writes it
_WARN = r'\{"systemMessage":' + _S + r'\}'
# Every text the hook may print, by (event, harness family). The wrappers check the same shapes
# before forwarding anything; keep the three copies (here, .sh, .ps1) in step.
OUTPUT_SHAPES = {
    ("pre-tool", "antigravity"): (r'\{"decision":"allow"\}', r'\{"decision":"deny","reason":' + _S + r'\}'),
    ("pre-tool", "other"): (r'\{\}', r'\{"hookSpecificOutput":\{"hookEventName":"PreToolUse","permissionDecision":"deny",'
                                    r'"permissionDecisionReason":' + _S + r'\}\}'),
    ("stop", "antigravity"): (r'\{\}', r'\{"decision":"continue","reason":' + _S + r'\}', _WARN),
    ("stop", "other"): (r'\{\}', r'\{"decision":"block","reason":' + _S + r'\}', _WARN),
    ("session-start", "other"): (r'\{\}', r'\{"hookSpecificOutput":\{"hookEventName":"SessionStart","additionalContext":'
                                         + _S + r'\}\}', _WARN),
}


def valid_output(harness: str, event: str, text: str) -> bool:
    """True when text is exactly one of the shapes the wrappers forward for this harness and event."""
    ev = "stop" if event in STOP_EVENTS else event
    shapes = OUTPUT_SHAPES.get((ev, harness)) or OUTPUT_SHAPES.get((ev, "other"), ())
    return any(re.fullmatch(sh, text) for sh in shapes)


def dump(obj: dict) -> str:
    """The one text form of hook output: compact, ASCII only, so wrappers can check its exact shape."""
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).replace("\x7f", "\\u007f")


def warning(text: str) -> dict:
    """Shown to the person; lets the agent stop (a stop step never traps an agent on its own failure)."""
    return {"systemMessage": text}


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


def handle(harness: str, event: str, raw: str | bytes, env: dict | None = None) -> dict:
    """The whole hook: raw payload (UTF-8 bytes or text) in, native output out. Never raises."""
    from .engine import decide
    from .policy import load_policy, load_state
    from .verify import MAX_ATTEMPTS

    env = dict(os.environ if env is None else env)
    try:
        if harness not in HARNESSES or event not in EVENTS[harness]:
            raise HarnessError(f"unknown harness or event '{harness} {event}'")
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8-sig")
            except UnicodeDecodeError as e:
                raise HarnessError(f"the hook payload is not UTF-8 ({e.reason} at byte {e.start})") from e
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
            state = load_state(root)
            problems = list(pol.errors) + list(state.errors)
            from .engine import strict_session
            if pol.mode == "strict" and not problems and not strict_session(root, state, harness):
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
            # The retry cap holds whatever the checks say, including a broken policy or state.
            try:
                attempt = next_attempt(root, harness, key)
            except AttemptStoreError as e:
                return warning(f"{V.HONK} hallgoose skipped the stop checks: {e}, so it cannot cap retries. "
                               "A person should run the checks and fix the hallgoose state folder. [stop-attempt-store]")
            if attempt >= MAX_ATTEMPTS:
                clear_attempts(root, harness, key)
                return warning(f"{V.HONK} the stop checks failed {MAX_ATTEMPTS - 1} times in a row, so hallgoose lets the agent "
                               "stop. A person should look at what they report before using this work. [stop-attempt-cap]")
            req["attempt"] = attempt
            req["stop_key"] = key
            v = decide(req)
            try:
                record_attempt(root, harness, key, attempt, v.denied)
            except AttemptStoreError as e:
                return warning(f"{_reason(v)}\n{V.HONK} hallgoose also {e}, so it lets the agent stop rather than risk a loop. "
                               "[stop-attempt-store]")
            if not v.denied and v.rule == "stop-assignment-warning" and v.reason:
                return warning(_reason(v))
            return render(harness, event, v)

        req = TRANSLATORS[harness](payload, env)
        v = decide(req)
        canary.record(harness, req, v)
        return render(harness, event, v)
    except HarnessError as e:
        v = V.deny("hook-payload", f"{V.HONK} {e}; blocking (fail closed). Stop and report this; do not retry it another way.", V.INTERNAL)
    except Exception as e:  # noqa: BLE001 - every crash becomes the harness's deny
        v = V.deny("internal-error", f"{V.HONK} the hallgoose hook failed ({type(e).__name__}: {e}); blocking (fail closed).", V.INTERNAL)
    if event in STOP_EVENTS or event == "session-start":
        # Never trap an agent in a stop loop because the checker itself broke; say so instead.
        return warning(_reason(v))
    return render(harness, "pre-tool", v)
