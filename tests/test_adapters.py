"""Phase 2 gate: every adapter's real wrapper agrees with the engine on every shared case it
claims, with its harness's own payload shape, and turns every internal failure into a deny."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tomllib
import unittest
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from helpers import BASH, CORE, KIT, Project, git, run
from hallgoose import harness as H
from hallgoose import cli, selftest

ADAPTERS = KIT / "adapters"
CASES = CORE / "hallgoose" / "tests" / "policy-cases.tsv"
HARNESSES = ("claude", "codex", "antigravity")
INSTALL_DIR = {"claude": ".claude", "codex": ".codex", "antigravity": ".agents"}
HOOK_CONFIG = {"claude": "settings.json", "codex": "hooks.json", "antigravity": "hooks.json"}
CLEAN_ENV = ("CLAUDE_PROJECT_DIR", "HALLGOOSE_ROOT", "HALLGOOSE_PYTHON", "HALLGOOSE_DEBUG_HANG", "HALLGOOSE_TIMEOUT")
H_MAX_BLOCKS = 5       # verify.MAX_ATTEMPTS - 1: blocked stops before the cap lets one through
RULE_TAG = re.compile(r"\[([A-Za-z0-9_.-]+)\]\s*$")


def capabilities(h: str) -> dict:
    return tomllib.loads((ADAPTERS / h / "capabilities.toml").read_text(encoding="utf-8"))


def install_adapter(project: Project, h: str) -> Path:
    """Lays an adapter out as the phase 3 installer will: everything but capabilities.toml."""
    dest = Path(project.root) / INSTALL_DIR[h]
    for src in (ADAPTERS / h).rglob("*"):
        if src.is_dir() or src.name in ("capabilities.toml", "agents-section.md"):
            continue
        target = dest / src.relative_to(ADAPTERS / h)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    return dest


def wrapper(project: Project, h: str) -> Path:
    return Path(project.root) / INSTALL_DIR[h] / "hooks" / "hallgoose-hook.sh"


def call(project: Project, h: str, event: str, payload, env=None, cwd=None):
    """Runs the installed wrapper exactly as the harness would. Returns (parsed stdout, process).
    A bytes payload is sent as those exact bytes (harnesses send raw UTF-8)."""
    e = {k: "" for k in CLEAN_ENV}
    e["HALLGOOSE_HOME"] = project.home
    if env:
        e.update(env)
    hook_cwd = cwd or (str(Path(project.root) / ".agents") if h == "antigravity" else project.root)
    cmd = [BASH, wrapper(project, h).as_posix(), h, event]
    if isinstance(payload, bytes):
        full = os.environ.copy()
        full.update(e)
        b = subprocess.run(cmd, cwd=hook_cwd, env=full, input=payload, capture_output=True, timeout=120)
        p = subprocess.CompletedProcess(cmd, b.returncode, b.stdout.decode("utf-8", "replace"), b.stderr.decode("utf-8", "replace"))
    else:
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        p = run(cmd, hook_cwd, env=e, input=raw)
    try:
        out = json.loads(p.stdout)
    except ValueError:
        out = None
    return out, p


def decision(h: str, out: dict) -> tuple[str, str]:
    """('allow' | 'deny', rule) from a harness's native pre-tool output."""
    if h == "antigravity":
        d = out.get("decision")
        reason = out.get("reason", "")
    else:
        hso = out.get("hookSpecificOutput") or {}
        d = "deny" if hso.get("permissionDecision") == "deny" else ("allow" if out == {} else "other")
        reason = hso.get("permissionDecisionReason", "")
    m = RULE_TAG.search(reason or "")
    return d, (m.group(1) if m else "")


# ------------------------------------------------------------------ payload builders

_CLAUDE_PS_PREFIXES = ("h37-ps-", "h42-ps-", "h42-crlf-ps-", "h42-unterminated-ps-")
_CLAUDE_BASH_PREFIXES = (
    "h37-heredoc", "h37-b2-", "h37-boundary-heredoc", "h37-boundary-prefix",
    "h42-bash-", "h42-heredoc-", "h42-unquoted-", "h42-cmdsub-",
)


def _claude_shell_tool(case) -> str:
    if case.id.startswith(_CLAUDE_PS_PREFIXES):
        return "PowerShell"
    if case.id.startswith(_CLAUDE_BASH_PREFIXES):
        return "Bash"
    return "PowerShell" if case.line % 2 else "Bash"


def payload_for(h: str, case, root: str):
    """The harness's native payload for a shared case, or None when it cannot express it."""
    req = selftest.make_request(case, root)
    caps = capabilities(h)["intercept"]
    kind = req["kind"]
    if kind == "stop" or not caps.get(kind):
        return None
    if kind == "write" and len(req["paths"]) > 1 and not caps.get("write_multi_path"):
        return None
    common_claude = {"session_id": "s1", "transcript_path": "/tmp/t.jsonl", "cwd": root, "hook_event_name": "PreToolUse"}
    if h in ("claude", "codex"):
        base = dict(common_claude, tool_use_id="t1")
        if kind == "shell":
            # Claude Code's PowerShell tool takes the same input; dialect-specific cases go to
            # their matching tool and dialect-neutral cases alternate across both tools.
            tool = _claude_shell_tool(case) if h == "claude" else "Bash"
            return dict(base, tool_name=tool, tool_input={"command": req["command"]})
        if kind == "mcp":
            return dict(base, tool_name=req["tool"] or "mcp__", tool_input=req.get("arguments") or {}) if req["tool"] else None
        if kind == "write" and h == "claude":
            return dict(base, tool_name="Write", tool_input={"file_path": req["paths"][0], "content": "x"})
        if kind == "write":
            body = "".join(f"*** Update File: {p}\n@@\n-a\n+b\n" for p in req["paths"])
            return dict(base, tool_name="apply_patch", tool_input={"command": f"*** Begin Patch\n{body}*** End Patch\n"})
        if kind == "subagent":
            if h == "codex":
                # Codex has no verified payload equivalent for an allowed typed invocation.
                return None
            types = req.get("types")
            if req.get("action") != "invoke" or not isinstance(types, list) or len(types) != 1 or not types[0]:
                return None
            return dict(base, tool_name="Task", tool_input={"subagent_type": types[0], "prompt": "p", "description": "d"})
        return None
    base = {"conversationId": "c1", "workspacePaths": [root], "transcriptPath": "/tmp/t", "hookEventName": "PreToolUse",
            "cwd": root, "stepIdx": 3}
    if kind == "shell":
        return dict(base, toolCall={"id": "1", "name": "run_command", "args": {"CommandLine": req["command"], "Cwd": root}})
    if kind == "write":
        return dict(base, toolCall={"id": "1", "name": "write_file", "args": {"Path": req["paths"][0], "Content": "x"}})
    if kind == "mcp":
        server, _, tool = req["tool"].removeprefix("mcp__").partition("__")
        return dict(base, toolCall={"id": "1", "name": "call_mcp_tool",
                                    "args": {"ServerName": server, "ToolName": tool, "Arguments": req.get("arguments") or {}}})
    if kind == "subagent":
        action, types = req.get("action"), req.get("types")
        if action == "define":
            return dict(base, toolCall={"id": "1", "name": "define_subagent", "args": {"name": "rogue", "system_prompt": "x"}})
        if action != "invoke" or not isinstance(types, list):
            return None
        return dict(base, toolCall={"id": "1", "name": "invoke_subagent",
                                    "args": {"Subagents": [{"TypeName": t, "Prompt": "p", "Role": "r"} for t in types]}})
    return None


# ------------------------------------------------------------------ the gate

def wrapper_gate(p, harnesses=HARNESSES) -> tuple[list[str], dict]:
    """Feeds every shared case through each installed wrapper with its harness's payload shape.
    Returns (failures, cases checked per harness). Used by the phase 2 gate and the install matrix."""
    cases = selftest.load_cases(CASES)
    groups = defaultdict(list)
    for c in cases:
        groups[(c.mode, c.scope)].append(c)
    fx_scopes = {"docs": "docs/**\nREADME.md\n"}
    checked = defaultdict(int)
    failures = []
    head = Path(p.root, ".git", "HEAD")
    old_head = head.read_bytes() if head.is_file() else None
    old_cfg = (p.hg / "config.toml").read_bytes()      # bytes: write_text would turn LF into CRLF on Windows

    def one(h, c):
        pl = payload_for(h, c, p.root)
        if pl is None:
            return h, c, None, None
        return h, c, *call(p, h, "pre-tool", pl)

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for (mode, scope), group in groups.items():
                p.set_mode(mode)
                active = p.hg / "scope-active.txt"
                if scope == "-":
                    active.unlink(missing_ok=True)
                else:
                    body = fx_scopes.get(scope) or (p.hg / "scopes" / f"{scope}.txt").read_text(encoding="utf-8")
                    active.write_text(f"# hallgoose scope: {scope}\n{body}", encoding="utf-8")
                p.write(".git/HEAD", f"ref: refs/heads/{'main' if scope == '-' else 'work/' + scope}\n")
                for h, c, out, proc in pool.map(lambda hc: one(*hc), [(h, c) for c in group for h in harnesses]):
                    if proc is None:
                        continue
                    checked[h] += 1
                    if out is None:
                        failures.append(f"{h} {c.id}: no JSON (exit {proc.returncode}): {proc.stdout!r} {proc.stderr!r}")
                        continue
                    if not H.valid_output(h, "pre-tool", proc.stdout.strip()):
                        failures.append(f"{h} {c.id}: output is not in an exact forwarded shape: {proc.stdout[:200]!r}")
                    d, rule = decision(h, out)
                    if d != c.expect or (c.expect == "deny" and c.rule != "-" and rule != c.rule) or proc.returncode != 0:
                        failures.append(f"{h} {c.id} (line {c.line}): got {d}/{rule} exit {proc.returncode}, want {c.expect}/{c.rule}: {json.dumps(out)[:300]}")
    finally:
        (p.hg / "scope-active.txt").unlink(missing_ok=True)
        (p.hg / "config.toml").write_bytes(old_cfg)
        if old_head is not None:
            head.write_bytes(old_head)
        else:
            head.unlink(missing_ok=True)
    return failures, checked


@unittest.skipUnless(BASH, "bash is required to run the hook wrappers")
class EveryCaseThroughEveryWrapper(unittest.TestCase):
    def test_wrappers_agree_with_the_engine(self):
        p = Project(git_init=False)
        self.addCleanup(p.close)
        for h in HARNESSES:
            install_adapter(p, h)
        failures, checked = wrapper_gate(p)
        self.assertEqual(failures, [], "\n".join(failures[:40]))
        # Every claimed kind was exercised, and most cases are expressible in every harness.
        for h in HARNESSES:
            self.assertGreater(checked[h], 380, f"{h} checked only {checked[h]} cases")


# ------------------------------------------------------------------ failures become denies

@unittest.skipUnless(BASH, "bash is required to run the hook wrappers")
class WrappersFailClosed(unittest.TestCase):
    SHELL = {
        "claude": {"session_id": "s", "cwd": "", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}},
        "codex": {"session_id": "s", "cwd": "", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}},
        "antigravity": {"workspacePaths": [], "cwd": "", "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}},
    }

    def setUp(self):
        self.p = Project()
        self.addCleanup(self.p.close)
        for h in HARNESSES:
            install_adapter(self.p, h)
        self.fake = Path(self.p.tmp) / "bin"
        self.fake.mkdir()

    def payload(self, h):
        pl = json.loads(json.dumps(self.SHELL[h]))
        pl["cwd"] = self.p.root
        if h == "antigravity":
            pl["workspacePaths"] = [self.p.root]
        return pl

    def fake_python(self, body: str) -> str:
        f = self.fake / f"python-{len(list(self.fake.iterdir()))}"
        f.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
        return f.as_posix()

    def assert_denied(self, h, out, proc, why):
        self.assertIsNotNone(out, f"{h}: no JSON: {proc.stdout!r} {proc.stderr!r}")
        d, rule = decision(h, out)
        self.assertEqual(d, "deny", f"{h}: {out}")
        self.assertIn(why, json.dumps(out))
        self.assertEqual(proc.returncode, 0 if h == "antigravity" else 2 if rule == "hook-wrapper" else 0, f"{h}: {proc.returncode}")

    def test_baseline_is_allowed(self):
        self.p.bin("set-scope", "docs", "--branch")
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h))
                self.assertEqual(decision(h, out)[0], "allow", f"{h}: {out} {proc.stderr}")
                self.assertEqual(proc.returncode, 0)

    def test_no_python(self):
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h), env={"HALLGOOSE_PYTHON": "/nonexistent/python3"})
                self.assert_denied(h, out, proc, "no Python 3.11")

    def test_python_too_old(self):
        old = self.fake_python("exit 1\n")
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h), env={"HALLGOOSE_PYTHON": old})
                self.assert_denied(h, out, proc, "no Python 3.11")

    def test_engine_crash_with_no_output(self):
        crash = self.fake_python('case "$*" in *"-c "*) exit 0 ;; esac\nexit 3\n')
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h), env={"HALLGOOSE_PYTHON": crash})
                self.assert_denied(h, out, proc, "no answer (exit 3)")

    def test_engine_garbage_output(self):
        junk = self.fake_python('case "$*" in *"-c "*) exit 0 ;; esac\necho "Traceback (most recent call last):"\nexit 0\n')
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h), env={"HALLGOOSE_PYTHON": junk})
                self.assert_denied(h, out, proc, "not a valid")

    def test_malformed_engine_output_is_never_forwarded(self):
        allow_ag = '{"decision":"allow"}'
        bad = {
            "claude": ['{"decision":"allow"', '{}garbage', '{} {}', '{}\n{}', allow_ag, '{ }',
                       '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}',
                       '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"a\\x"}}',
                       '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"a\tb"}}'],
            "antigravity": ['{}', '{"decision":"allow"', '{"decision":"allow"}x', '{"decision":"maybe"}',
                            '{"decision":"deny","reason":"unterminated}', '{"decision":"allow","extra":1}'],
        }
        bad["codex"] = bad["claude"]
        for h, outputs in bad.items():
            for text in outputs:
                with self.subTest(h=h, text=text):
                    py = self.fake_python('case "$*" in *"-c "*) exit 0 ;; esac\nprintf \'%s\' "$HALLGOOSE_FAKE_OUT"\n')
                    out, proc = call(self.p, h, "pre-tool", self.payload(h), env={"HALLGOOSE_PYTHON": py, "HALLGOOSE_FAKE_OUT": text})
                    self.assert_denied(h, out, proc, "not a valid")
        # On a stop, a malformed answer becomes a warning that lets the agent stop.
        for h in HARNESSES:
            with self.subTest(h=h, event="stop"):
                py = self.fake_python('case "$*" in *"-c "*) exit 0 ;; esac\nprintf \'%s\' \'{"decision":"block"\'\n')
                out, proc = call(self.p, h, "stop", {"cwd": self.p.root, "workspacePaths": [self.p.root]}, env={"HALLGOOSE_PYTHON": py})
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(list(out), ["systemMessage"], out)
                self.assertIn("not a valid", out["systemMessage"])

    def test_engine_missing(self):
        (self.p.hg / "bin" / "hallgoose").unlink()
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h))
                self.assert_denied(h, out, proc, "engine is missing")

    def test_engine_timeout(self):
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h),
                                 env={"HALLGOOSE_DEBUG_HANG": "5", "HALLGOOSE_TIMEOUT": "0.5"})
                self.assert_denied(h, out, proc, "did not decide within 0.5s")

    def test_invalid_payload(self):
        for h in HARNESSES:
            for raw in ("not json", "[]", json.dumps({"toolCall": "x", "tool_input": "x"})):
                with self.subTest(h=h, raw=raw):
                    out, proc = call(self.p, h, "pre-tool", raw)
                    self.assert_denied(h, out, proc, "hook-payload")

    def test_unknown_tool(self):
        for h, pl in (("claude", {"tool_name": "TodoWrite", "tool_input": {}}),
                      ("codex", {"tool_name": "WebSearch", "tool_input": {}}),
                      ("antigravity", {"toolCall": {"name": "send_message", "args": {}}})):
            with self.subTest(h=h):
                pl = dict(pl, cwd=self.p.root, workspacePaths=[self.p.root])
                out, proc = call(self.p, h, "pre-tool", pl)
                self.assert_denied(h, out, proc, "is not one the")

    def test_broken_policy(self):
        (self.p.hg / "config.toml").write_text("this is = not toml [", encoding="utf-8")
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "pre-tool", self.payload(h))
                self.assert_denied(h, out, proc, "policy-error")

    def test_unknown_harness_and_event(self):
        out, proc = call(self.p, "claude", "pre-tool", self.payload("claude"))
        p = run([BASH, wrapper(self.p, "claude").as_posix(), "gemini", "pre-tool"], self.p.root, input="{}")
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown harness", p.stdout)
        p = run([BASH, wrapper(self.p, "claude").as_posix(), "claude", "post-tool"], self.p.root, input="{}",
                env={"HALLGOOSE_HOME": self.p.home})
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_root_comes_from_the_wrapper_when_the_payload_has_none(self):
        self.p.bin("set-scope", "docs", "--branch")
        for h in HARNESSES:
            with self.subTest(h=h):
                pl = self.payload(h)
                pl["cwd"] = "/"
                pl.pop("workspacePaths", None)
                out, _ = call(self.p, h, "pre-tool", pl)
                self.assertEqual(decision(h, out)[0], "allow", out)

    def test_stop_failures_never_trap_the_agent(self):
        for h in HARNESSES:
            with self.subTest(h=h):
                out, proc = call(self.p, h, "stop", {"cwd": self.p.root, "workspacePaths": [self.p.root]},
                                 env={"HALLGOOSE_PYTHON": "/nonexistent/python3"})
                self.assertEqual(proc.returncode, 0)
                self.assertIn("systemMessage", out)
                self.assertNotIn("decision", out)


# ------------------------------------------------------------------ translation details

@unittest.skipUnless(BASH, "bash is required to run the hook wrappers")
class Translation(unittest.TestCase):
    def setUp(self):
        self.p = Project()
        self.addCleanup(self.p.close)
        for h in HARNESSES:
            install_adapter(self.p, h)
        self.p.bin("set-scope", "docs", "--branch")

    def claude(self, tool, ti, **extra):
        return call(self.p, "claude", "pre-tool", dict({"cwd": self.p.root, "tool_name": tool, "tool_input": ti}, **extra))

    def test_claude_write_tools(self):
        for tool, key in (("Write", "file_path"), ("Edit", "file_path"), ("MultiEdit", "file_path"), ("NotebookEdit", "notebook_path")):
            with self.subTest(tool=tool):
                ok, _ = self.claude(tool, {key: os.path.join(self.p.root, "docs", "n.md")})
                self.assertEqual(decision("claude", ok)[0], "allow", ok)
                bad, _ = self.claude(tool, {key: os.path.join(self.p.root, "apps", "n.md")})
                self.assertEqual(decision("claude", bad), ("deny", "outside-scope"))

    def test_claude_powershell_tool_is_guarded(self):
        for cmd, want in (("Get-ChildItem docs", ("allow", "")),
                          ("git push origin main", ("deny", "git-push")),
                          ("Set-Content apps/api/x.txt t", ("deny", "shell-content-write")),
                          ("Remove-Item -Recurse .hallgoose", ("deny", None))):
            with self.subTest(cmd=cmd):
                out, proc = self.claude("PowerShell", {"command": cmd, "description": "d"})
                d, rule = decision("claude", out)
                self.assertEqual(d, want[0], out)
                if want[1] is not None:
                    self.assertEqual(rule, want[1], out)

    def test_raw_utf8_payloads(self):
        # Harnesses send raw UTF-8. On Windows, Python's isolated mode would read stdin in the
        # code page (cp1252) and turn 'café' into 'cafÃ©', so a permitted file would be denied.
        root = self.p.root.replace("\\", "/")
        for h in HARNESSES:
            for name, want in (("docs/café.md", "allow"), ("apps/café.md", "deny")):
                with self.subTest(h=h, name=name):
                    target = f"{root}/{name}"
                    if h == "claude":
                        pl = {"cwd": self.p.root, "tool_name": "Write", "tool_input": {"file_path": target, "content": "é"}}
                    elif h == "codex":
                        pl = {"cwd": self.p.root, "tool_name": "apply_patch",
                              "tool_input": {"command": f"*** Begin Patch\n*** Add File: {name}\n+é\n*** End Patch\n"}}
                    else:
                        pl = {"workspacePaths": [self.p.root], "cwd": self.p.root,
                              "toolCall": {"name": "write_file", "args": {"Path": target, "Content": "é"}}}
                    raw = json.dumps(pl, ensure_ascii=False).encode("utf-8")
                    self.assertIn("café".encode("utf-8"), raw)
                    out, proc = call(self.p, h, "pre-tool", raw)
                    self.assertEqual(decision(h, out)[0], want, f"{out} {proc.stderr}")
                    if want == "deny":
                        self.assertIn("caf\\u00e9", proc.stdout)      # ASCII-only output, the name intact

    def test_claude_task_without_type_is_general_purpose(self):
        out, _ = self.claude("Task", {"prompt": "p"})
        self.assertEqual(decision("claude", out), ("deny", "subagent-type"))
        self.assertIn("general-purpose", json.dumps(out))

    def test_claude_project_dir_wins_over_cwd(self):
        target = os.path.join(self.p.root, "docs", "z.md")
        out, _ = call(self.p, "claude", "pre-tool", {"cwd": "/", "tool_name": "Write", "tool_input": {"file_path": target}},
                      env={"CLAUDE_PROJECT_DIR": self.p.root}, cwd="/")
        self.assertEqual(decision("claude", out)[0], "allow", out)

    def test_codex_apply_patch_judges_every_file(self):
        def patch(*lines):
            return {"cwd": self.p.root, "tool_name": "apply_patch",
                    "tool_input": {"command": "*** Begin Patch\n" + "\n".join(lines) + "\n*** End Patch\n"}}
        ok, _ = call(self.p, "codex", "pre-tool", patch("*** Add File: docs/new.md", "+x", "*** Update File: README.md", "@@", "-a", "+b"))
        self.assertEqual(decision("codex", ok)[0], "allow", ok)
        for lines, rule in ((("*** Update File: docs/a.md", "*** Move to: apps/a.md"), "outside-scope"),
                            (("*** Delete File: .hallgoose/config.toml",), "policy-file"),
                            (("*** Add File: docs/x.md", "*** Add File: .env"), "secret-file"),
                            (("no headers at all",), "missing-path")):
            with self.subTest(lines=lines):
                out, _ = call(self.p, "codex", "pre-tool", patch(*lines))
                self.assertEqual(decision("codex", out), ("deny", rule), out)

    def test_codex_apply_patch_aliases(self):
        for tool in ("Edit", "Write"):
            out, _ = call(self.p, "codex", "pre-tool", {"cwd": self.p.root, "tool_name": tool,
                                                         "tool_input": {"command": "*** Begin Patch\n*** Add File: apps/x\n*** End Patch"}})
            self.assertEqual(decision("codex", out), ("deny", "outside-scope"))

    def ag(self, name, args, **extra):
        return call(self.p, "antigravity", "pre-tool",
                    dict({"workspacePaths": [self.p.root], "cwd": self.p.root, "toolCall": {"name": name, "args": args}}, **extra))

    def test_antigravity_subagent_shapes(self):
        cases = (
            ("invoke_subagent", {"TypeName": "implementer", "Prompt": "p"}, "allow", ""),           # flat, CLI 1.5.30
            ("invoke_subagent", {"Subagents": [{"TypeName": "architect"}]}, "allow", ""),           # documented
            ("invoke_subagent", {"Subagents": [{"TypeName": "self"}]}, "deny", "subagent-type"),
            ("invoke_subagent", {"Subagents": "implementer"}, "deny", "subagent-shape"),
            ("invoke_subagent", {}, "deny", "subagent-shape"),
            ("invoke_subagent", {"Subagents": [{"TypeName": "implementer", "Workspace": "/elsewhere"}]}, "deny", "subagent-shape"),
            ("invoke_subagent", {"Subagents": [{"TypeName": "architect", "Workspace": ""}]}, "allow", ""),
            # Both shapes at once is ambiguous, even when one of them would be allowed.
            ("invoke_subagent", {"TypeName": "implementer", "Subagents": [{"TypeName": "rogue"}]}, "deny", "subagent-shape"),
            ("invoke_subagent", {"TypeName": "implementer", "Subagents": []}, "deny", "subagent-shape"),
            ("invoke_subagent", {"Subagents": []}, "deny", "subagent-shape"),
            ("invoke_subagent", {"Subagents": ["implementer"]}, "deny", "subagent-shape"),
            ("invoke_subagent", {"Subagents": [{"TypeName": "architect", "Subagents": [{"TypeName": "rogue"}]}]}, "deny", "subagent-shape"),
            ("invoke_subagent", {"Subagents": [{"TypeName": ["architect"]}]}, "deny", "subagent-shape"),
            ("invoke_subagent", {"TypeName": 3}, "deny", "subagent-shape"),
            # A Workspace that is not a string is malformed, not "no override".
            ("invoke_subagent", {"Subagents": [{"TypeName": "architect", "Workspace": None}]}, "deny", "subagent-shape"),
            ("invoke_subagent", {"Subagents": [{"TypeName": "architect", "Workspace": ["/elsewhere"]}]}, "deny", "subagent-shape"),
            ("invoke_subagent", {"TypeName": "architect", "Workspace": {"path": "/x"}}, "deny", "subagent-shape"),
            ("define_subagent", {"name": "x"}, "deny", "subagent-define"),
        )
        for name, args, want, rule in cases:
            with self.subTest(args=args):
                out, _ = self.ag(name, args)
                d, r = decision("antigravity", out)
                self.assertEqual(d, want, out)
                if rule:
                    self.assertEqual(r, rule)

    def test_antigravity_mcp_forms(self):
        for name, args in (("call_mcp_tool", {"ServerName": "github", "ToolName": "merge_pull_request", "Arguments": {}}),
                           ("call_mcp_tool", {"ServerName": "github", "ToolName": "merge_pull_request", "Arguments": "{\"x\": 1}"}),
                           ("mcp_github_merge_pull_request", {})):
            with self.subTest(name=name):
                out, _ = self.ag(name, args)
                self.assertEqual(decision("antigravity", out), ("deny", "mcp-human-only"))
        out, _ = self.ag("call_mcp_tool", {"ServerName": "github", "ToolName": "create_pull_request",
                                           "Arguments": "{\"body\": \"Co-Authored-By: x\"}"})
        self.assertEqual(decision("antigravity", out), ("deny", "attribution"))

    def test_antigravity_cwd_argument(self):
        out, _ = self.ag("run_command", {"CommandLine": "echo x > a.md", "Cwd": os.path.join(self.p.root, "docs")})
        self.assertEqual(decision("antigravity", out)[0], "deny")
        self.assertIn("docs/a.md", json.dumps(out))


@unittest.skipUnless(BASH, "bash is required to run the hook wrappers")
class StopAndSessionStart(unittest.TestCase):
    def setUp(self):
        self.p = Project()
        self.addCleanup(self.p.close)
        for h in HARNESSES:
            install_adapter(self.p, h)

    def stop(self, h, event="stop", key="k1", env=None):
        pl = {"cwd": self.p.root, "session_id": key, "conversationId": key, "workspacePaths": [self.p.root],
              "stop_hook_active": False, "executionNum": 1}
        return call(self.p, h, event, pl, env=env)

    def test_locked_worktree_stops_freely(self):
        for h in HARNESSES:
            out, proc = self.stop(h)
            self.assertEqual((out, proc.returncode), ({}, 0))

    def test_failed_checks_send_the_agent_back_then_cap(self):
        self.p.bin("set-scope", "docs", "--branch")
        self.p.write("docs/k.md", "-----BEGIN RSA " + "PRIVATE KEY-----\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "docs: k")
        for h in HARNESSES:
            events = ("stop", "subagent-stop") if h != "antigravity" else ("stop",)
            for event in events:
                with self.subTest(h=h, event=event):
                    out, proc = self.stop(h, event, key=f"{h}-{event}")
                    self.assertEqual(proc.returncode, 0)
                    want = "continue" if h == "antigravity" else "block"
                    self.assertEqual(out.get("decision"), want, out)
                    self.assertIn("secret", out["reason"].lower())
                    self.assert_capped(h, event, key=f"{h}-{event}", first_blocked=1)

    def assert_capped(self, h, event, key, first_blocked, env=None):
        """The stop is sent back until the cap, then goes through with a warning, whatever the cause."""
        want = "continue" if h == "antigravity" else "block"
        blocked = first_blocked
        while True:
            out, proc = self.stop(h, event, key=key, env=env)
            self.assertEqual(proc.returncode, 0)
            if out.get("decision") != want:
                break
            blocked += 1
            self.assertLess(blocked, 20, "the stop step never let the agent stop")
        self.assertEqual(blocked, H_MAX_BLOCKS, out)
        self.assertEqual(list(out), ["systemMessage"], out)
        self.assertIn("stop-attempt-cap", out["systemMessage"])
        # The count starts again for the next stop.
        out, _ = self.stop(h, event, key=key, env=env)
        self.assertEqual(out.get("decision"), want, out)

    def test_cap_holds_when_the_policy_is_broken(self):
        (self.p.hg / "config.toml").write_text("this is = not toml [", encoding="utf-8")
        self.p.write(".hallgoose/scope-active.txt", "# hallgoose scope: docs\ndocs/**\n")
        for h in HARNESSES:
            with self.subTest(h=h):
                out, _ = self.stop(h, key=f"broken-{h}")
                self.assertIn("policy-error", json.dumps(out))
                self.assert_capped(h, "stop", key=f"broken-{h}", first_blocked=1)

    def test_counter_failures_let_the_agent_stop(self):
        (self.p.hg / "config.toml").write_text("this is = not toml [", encoding="utf-8")
        self.p.write(".hallgoose/scope-active.txt", "# hallgoose scope: docs\ndocs/**\n")
        not_a_dir = Path(self.p.tmp) / "home-is-a-file"
        not_a_dir.write_text("x", encoding="utf-8")
        for h in HARNESSES:
            with self.subTest(h=h, why="no state folder"):
                out, proc = self.stop(h, key=f"nostate-{h}", env={"HALLGOOSE_HOME": str(not_a_dir)})
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(list(out), ["systemMessage"], out)
                self.assertIn("stop-attempt-store", out["systemMessage"])
            with self.subTest(h=h, why="cannot save"):
                from unittest import mock
                err = H.AttemptStoreError("cannot save the stop attempt counter (OSError)")
                with mock.patch.object(H, "record_attempt", side_effect=err), \
                        mock.patch.dict(os.environ, {"HALLGOOSE_HOME": self.p.home}):
                    out = H.handle(h, "stop", json.dumps({"cwd": self.p.root, "workspacePaths": [self.p.root],
                                                          "session_id": "s", "conversationId": "s"}), env={})
                self.assertEqual(list(out), ["systemMessage"], out)
                self.assertIn("stop-attempt-store", out["systemMessage"])
                self.assertIn("policy-error", out["systemMessage"])     # the person still sees what failed
        # A counter that exists but cannot be read is not a fresh start.
        for h in HARNESSES:
            with self.subTest(h=h, why="corrupt"):
                key = f"corrupt-{h}"
                self.stop(h, key=key)
                files = list(Path(self.p.home).rglob(f"stop-{h}-{key}.n"))
                self.assertEqual(len(files), 1)
                files[0].write_text("not a number", encoding="utf-8")
                out, _ = self.stop(h, key=key)
                self.assertEqual(list(out), ["systemMessage"], out)
                self.assertIn("stop-attempt-store", out["systemMessage"])

    def test_clean_branch_stops(self):
        self.p.bin("set-scope", "docs", "--branch")
        for h in HARNESSES:
            out, _ = self.stop(h)
            self.assertEqual(out, {}, f"{h}: {out}")

    def test_session_start(self):
        for h in ("claude", "codex"):
            out, _ = call(self.p, h, "session-start", {"cwd": self.p.root, "source": "startup"})
            self.assertEqual(out, {})
        (self.p.hg / "config.toml").write_text("broken = [", encoding="utf-8")
        for h in ("claude", "codex"):
            out, _ = call(self.p, h, "session-start", {"cwd": self.p.root, "source": "startup"})
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertIn("HONK", ctx)
            self.assertIn("denied", ctx)


# ------------------------------------------------------------------ config files

class HookConfigs(unittest.TestCase):
    def config(self, h):
        return json.loads((ADAPTERS / h / HOOK_CONFIG[h]).read_text(encoding="utf-8"))

    def test_wrappers_are_identical(self):
        texts = {h: (ADAPTERS / h / "hooks" / "hallgoose-hook.sh").read_bytes() for h in HARNESSES}
        self.assertEqual(len(set(texts.values())), 1)
        self.assertNotIn(b"\r", texts["claude"])

    def test_claude_matcher(self):
        cfg = self.config("claude")["hooks"]
        m = re.compile(cfg["PreToolUse"][0]["matcher"])
        for tool in ("Bash", "PowerShell", "Write", "Edit", "MultiEdit", "NotebookEdit", "Task", "Agent", "mcp__github__get_issue"):
            self.assertTrue(m.search(tool), tool)
        for tool in ("TodoWrite", "Read", "Glob", "Grep", "WebFetch", "BashOutput", "NotebookRead", "ExitPlanMode", "PowerShellOutput"):
            self.assertFalse(m.search(tool), tool)
        for event in ("PreToolUse", "Stop", "SubagentStop", "SessionStart"):
            cmd = cfg[event][0]["hooks"][0]["command"]
            self.assertIn('"$CLAUDE_PROJECT_DIR/.claude/hooks/hallgoose-hook.sh" claude', cmd)

    def test_codex_hooks(self):
        cfg = self.config("codex")["hooks"]
        m = re.compile(cfg["PreToolUse"][0]["matcher"])
        for tool in ("Bash", "apply_patch", "mcp__fs__write_file"):
            self.assertTrue(m.search(tool), tool)
        self.assertFalse(m.search("BashOutput"))
        for event, groups in cfg.items():
            for g in groups:
                for hk in g["hooks"]:
                    self.assertIn("hallgoose-hook.sh\" codex", hk["command"])
                    self.assertIn("hallgoose-hook.ps1", hk["commandWindows"])
        conf = tomllib.loads((ADAPTERS / "codex" / "config.toml").read_text(encoding="utf-8"))
        # Hooks are on by default in Codex; the adapter only sets the permission profile, so the
        # installer can add its block to any config.toml without a duplicate [features] table.
        self.assertEqual(conf, {"default_permissions": ":workspace"})

    def test_antigravity_shape_matches_rev_6_1(self):
        cfg = self.config("antigravity")
        for name, entry in cfg.items():
            self.assertRegex(name, r"^hallgoose-")
            for event, items in entry.items():
                self.assertIn(event, ("PreToolUse", "Stop"))
                for it in items:
                    handlers = it["hooks"] if event == "PreToolUse" else [it]
                    if event == "PreToolUse":
                        self.assertIn("matcher", it)
                    for hd in handlers:
                        self.assertEqual(hd["type"], "command")
                        self.assertTrue(hd["command"].startswith("bash hooks/hallgoose-hook.sh antigravity "))
                        # Pre-tool decisions stay well below the default. Stop also
                        # needs room for the project's handoff check.
                        if event == "PreToolUse":
                            self.assertEqual(hd["timeout"], 15)
                            self.assertLess(cli.DEFAULT_TIMEOUT, hd["timeout"])
                        else:
                            self.assertEqual(hd["timeout"], 60)
                            self.assertLess(cli.STOP_TIMEOUT, hd["timeout"])
        m = re.compile(cfg["hallgoose-tools"]["PreToolUse"][0]["matcher"])
        for tool in ("run_command", "write_file", "edit_file", "invoke_subagent", "define_subagent", "call_mcp_tool", "mcp_github_x"):
            self.assertTrue(m.search(tool), tool)

    def test_capabilities_files(self):
        for h in HARNESSES:
            caps = capabilities(h)
            self.assertEqual(caps["harness"], h)
            self.assertEqual(caps["install_dir"], INSTALL_DIR[h])
            for k in ("shell", "write", "mcp", "subagent", "stop"):
                self.assertIsInstance(caps["intercept"][k], bool)
            self.assertEqual(caps["failure"]["engine_crash"], "deny")
            self.assertEqual(caps["failure"]["python_missing"], "deny")
            # Every gap says whether the harness lacks it or this adapter does not use it yet.
            gaps = {k for k, v in caps["intercept"].items() if v is False}
            todo, cannot = set(caps["not_implemented"]), set(caps["unsupported"])
            self.assertEqual(todo & cannot, set(), h)
            self.assertEqual(todo | cannot, gaps, h)
        self.assertTrue(capabilities("codex")["intercept"]["subagent"])
        matcher = re.compile(self.config("codex")["hooks"]["PreToolUse"][0]["matcher"])
        for name in ("spawn_agent", "Agent"):
            self.assertTrue(matcher.search(name))
        self.assertIn("SessionStart", capabilities("antigravity")["not_implemented"]["session_start"])

    def test_adapter_folders_are_guard_files(self):
        from hallgoose.policy import load_policy
        pol = load_policy(CORE / "hallgoose")
        for d in INSTALL_DIR.values():
            self.assertEqual(pol.category(f"{d}/hooks/hallgoose-hook.sh")[0], "guard", d)


@unittest.skipUnless(BASH, "bash is required to run the hook wrappers")
class SubagentOptIns(unittest.TestCase):
    """Built-in subagents stay denied unless a person opts in for one harness."""

    def setUp(self):
        self.p = Project()
        self.addCleanup(self.p.close)
        for h in HARNESSES:
            install_adapter(self.p, h)

    def claude_task(self, t):
        out, _ = call(self.p, "claude", "pre-tool", {"cwd": self.p.root, "tool_name": "Task", "tool_input": {"subagent_type": t}})
        return decision("claude", out)

    def ag_invoke(self, t):
        out, _ = call(self.p, "antigravity", "pre-tool", {"workspacePaths": [self.p.root], "cwd": self.p.root,
                                                          "toolCall": {"name": "invoke_subagent", "args": {"Subagents": [{"TypeName": t}]}}})
        return decision("antigravity", out)

    def set_config(self, tail: str):
        base = (CORE / "hallgoose" / "config.toml").read_text(encoding="utf-8")
        head = base.split("[subagents]")[0]
        (self.p.hg / "config.toml").write_text(head + tail, encoding="utf-8")

    def test_defaults_deny_the_builtins(self):
        for t in ("Explore", "Plan", "general-purpose"):
            with self.subTest(t=t):
                d, rule = self.claude_task(t)
                self.assertEqual((d, rule), ("deny", "subagent-type"))

    def test_opt_in_is_per_harness(self):
        self.set_config('[subagents]\nallowed = ["architect", "implementer"]\n[subagents.claude]\nallowed = ["Explore"]\n')
        self.assertEqual(self.claude_task("Explore")[0], "allow")
        self.assertEqual(self.claude_task("Plan"), ("deny", "subagent-type"))
        self.assertEqual(self.claude_task("implementer")[0], "allow")
        self.assertEqual(self.ag_invoke("Explore"), ("deny", "subagent-type"))     # Claude's opt-in stays Claude's
        self.assertEqual(self.ag_invoke("architect")[0], "allow")

    def test_bad_opt_in_tables_are_policy_errors(self):
        for tail in ('[subagents]\n[subagents.claude]\nallowed = "Explore"\n',
                     '[subagents]\n[subagents.claude]\nallow = ["Explore"]\n',
                     '[subagents]\nclaude = ["Explore"]\n',
                     '[subagents]\n[subagents.gemini]\nallowed = ["Explore"]\n'):
            with self.subTest(tail=tail):
                self.set_config(tail)
                self.assertEqual(self.claude_task("implementer"), ("deny", "policy-error"))


class StdinIsReadAsUtf8Bytes(unittest.TestCase):
    """The P2 Windows bug without Windows: a cp1252 text layer on stdin must not be used."""

    def run_hook(self, raw: bytes, root: str) -> dict:
        import io
        from contextlib import redirect_stdout
        from hallgoose import cli
        stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="cp1252")
        buf = io.StringIO()
        old_in = sys.stdin
        sys.stdin = stdin
        try:
            with redirect_stdout(buf):
                self.assertEqual(cli.hook("claude", "pre-tool", 30.0), 0)
        finally:
            sys.stdin = old_in
        text = buf.getvalue().strip()
        self.assertTrue(text.isascii(), text)
        self.assertTrue(H.valid_output("claude", "pre-tool", text), text)
        return json.loads(text)

    def test_cp1252_stdin_layer_is_bypassed(self):
        p = Project()
        self.addCleanup(p.close)
        p.bin("set-scope", "docs", "--branch")
        target = os.path.join(p.root, "docs", "café.md")
        raw = json.dumps({"cwd": p.root, "tool_name": "Write", "tool_input": {"file_path": target}}, ensure_ascii=False).encode("utf-8")
        self.assertEqual(self.run_hook(raw, p.root), {})
        bom = b"\xef\xbb\xbf" + raw
        self.assertEqual(self.run_hook(bom, p.root), {})

    def test_invalid_utf8_is_a_bad_payload(self):
        out = H.handle("claude", "pre-tool", b'{"tool_name": "Bash", "tool_input": {"command": "ls \xff"}}', env={})
        self.assertEqual(decision("claude", out), ("deny", "hook-payload"))
        self.assertIn("not UTF-8", json.dumps(out))


class PatchPaths(unittest.TestCase):
    def test_headers(self):
        patch = ("*** Begin Patch\n*** Add File: a/b.txt\n+x\n*** Update File: c.md\n*** Move to: d.md\n@@\n-a\n+b\n"
                 "*** Delete File: e f.txt\n*** End Patch\n")
        self.assertEqual(H.patch_paths(patch), ["a/b.txt", "c.md", "d.md", "e f.txt"])
        self.assertEqual(H.patch_paths("+*** Add File: not-a-header\n"), [])


def shipped_hook(h: str, event: str, windows: bool = False) -> str:
    """The exact command line an adapter's hook config gives the harness for one event."""
    native = {"pre-tool": "PreToolUse", "stop": "Stop", "subagent-stop": "SubagentStop", "session-start": "SessionStart"}[event]
    cfg = json.loads((ADAPTERS / h / HOOK_CONFIG[h]).read_text(encoding="utf-8"))
    if h == "antigravity":
        entry = next(e[native] for e in cfg.values() if native in e)
        handler = entry[0]["hooks"][0] if native == "PreToolUse" else entry[0]
    else:
        handler = cfg["hooks"][native][0]["hooks"][0]
    return handler["commandWindows" if windows else "command"]


def run_shipped(argv_or_line, cwd, env, payload: bytes, shell=False):
    full = os.environ.copy()
    full.update(env)
    b = subprocess.run(argv_or_line, cwd=cwd, env=full, input=payload, capture_output=True, timeout=120, shell=shell)
    out = b.stdout.decode("utf-8", "replace")
    try:
        parsed = json.loads(out)
    except ValueError:
        parsed = None
    return b.returncode, parsed, out + b.stderr.decode("utf-8", "replace")


@unittest.skipUnless(BASH, "bash is required to run the hook wrappers")
class ShippedBashCommands(unittest.TestCase):
    """Runs each adapter's configured command line itself, not just the wrapper script."""

    def test_configured_command_lines(self):
        p = Project()
        self.addCleanup(p.close)
        for h in HARNESSES:
            install_adapter(p, h)
        p.bin("set-scope", "docs", "--branch")
        env = {k: "" for k in CLEAN_ENV}
        env.update(HALLGOOSE_HOME=p.home, CLAUDE_PROJECT_DIR=p.root)
        for h in HARNESSES:
            cwd = str(Path(p.root) / ".agents") if h == "antigravity" else p.root
            for cmd, want in (("ls docs", "allow"), ("git push origin main", "deny")):
                with self.subTest(h=h, cmd=cmd):
                    pl = (WrappersFailClosed.SHELL[h] | {"cwd": p.root, "workspacePaths": [p.root]})
                    pl = json.loads(json.dumps(pl))
                    if h == "antigravity":
                        pl["toolCall"]["args"]["CommandLine"] = cmd
                    else:
                        pl["tool_input"]["command"] = cmd
                    rc, out, text = run_shipped([BASH, "-c", shipped_hook(h, "pre-tool")], cwd, env, json.dumps(pl).encode())
                    self.assertEqual(rc, 0, text)
                    self.assertEqual(decision(h, out)[0], want, text)


@unittest.skipUnless(shutil.which("pwsh") or shutil.which("powershell"), "PowerShell is not installed")
class CodexWindowsCommand(unittest.TestCase):
    """Runs the shipped commandWindows line, as Codex does on Windows, not the script with -File:
    -Command loses exit 2 without its trailing 'exit $LASTEXITCODE', and a script-scope
    $OutputEncoding does not reach the native pipe."""

    def setUp(self):
        self.p = Project()
        self.addCleanup(self.p.close)
        install_adapter(self.p, "codex")
        self.p.bin("set-scope", "docs", "--branch")
        self.env = {k: "" for k in CLEAN_ENV}
        self.env.update(HALLGOOSE_HOME=self.p.home, HALLGOOSE_PYTHON=sys.executable)

    def go(self, payload, event="pre-tool", extra=None):
        line = shipped_hook("codex", event, windows=True)
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        env = dict(self.env, **(extra or {}))
        if os.name == "nt":
            return run_shipped(line, self.p.root, env, raw, shell=True)     # the line exactly as written
        import shlex
        argv = shlex.split(line)                    # no shell, so $LASTEXITCODE reaches PowerShell untouched
        if not shutil.which(argv[0]):
            argv[0] = shutil.which("pwsh")
        return run_shipped(argv, self.p.root, env, raw)

    def fake_python(self, i, text):
        if os.name == "nt":
            fake = Path(self.p.tmp) / f"fakepy{i}.cmd"
            fake.write_text(f'@echo off\r\nif "%1"=="-c" exit /b 0\r\necho {text}\r\n', encoding="ascii")
        else:
            fake = Path(self.p.tmp) / f"fakepy{i}"
            fake.write_text(f"#!/bin/sh\ncase \"$1\" in -c) exit 0 ;; esac\nprintf '%s' '{text}'\n", encoding="ascii")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        return str(fake)

    def bash(self, cmd):
        return {"cwd": self.p.root, "tool_name": "Bash", "tool_input": {"command": cmd}}

    @unittest.skipUnless(os.name == "nt" and BASH, "needs Git Bash on Windows")
    def test_stop_with_wsl_bash_first(self):
        # A WindowsApps bash alias must never receive an absolute Windows script path.
        # An unusable stand-in keeps this independent of whether WSL is installed.
        aliases = Path(self.p.tmp, "WindowsApps")
        aliases.mkdir()
        (aliases / "bash.exe").touch()
        env = {"PATH": str(aliases) + os.pathsep + os.environ["PATH"]}
        cfg = self.p.hg / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace(
            "[enforcement]", "[enforcement]\nproject_stop = true"), encoding="utf-8")
        script = "scripts/checks/project-rules.sh"
        self.p.write(script, '[[ "$1" == --worktree && -n "$2" ]]\n')
        payload = {"cwd": self.p.root, "session_id": "wsl-first"}
        rc, out, text = self.go(payload, event="stop", extra=env)
        self.assertEqual((rc, out), (0, {}), text)
        self.p.write(script, "exit 1\n")
        rc, out, text = self.go(payload, event="stop", extra=env)
        self.assertEqual((rc, out["decision"]), (0, "block"), text)
        self.assertIn("Project checks failed", out["reason"])

    def test_decisions_and_exit_codes(self):
        rc, out, text = self.go(self.bash("ls docs"))
        self.assertEqual((out, rc), ({}, 0), text)
        rc, out, text = self.go(self.bash("git push origin main  # é"))
        self.assertEqual((decision("codex", out), rc), (("deny", "git-push"), 0), text)
        # The wrapper's own failures must reach Codex as exit 2, its block.
        missing = "C:/nonexistent/python.exe" if os.name == "nt" else "/nonexistent/python3"
        failures = [({"HALLGOOSE_PYTHON": missing}, "no Python 3.11")]
        for i, junk in enumerate(('{"decision":"allow"', '{"decision":"allow"}', '{}garbage')):
            failures.append(({"HALLGOOSE_PYTHON": self.fake_python(i, junk)}, "not a valid"))
        for extra, why in failures:
            with self.subTest(why=why, extra=extra):
                rc, out, text = self.go(self.bash("ls"), extra=extra)
                self.assertEqual(rc, 2, text)
                self.assertEqual(decision("codex", out), ("deny", "hook-wrapper"), text)
                self.assertIn(why, text)
        (self.p.hg / "bin" / "hallgoose").rename(self.p.hg / "bin" / "hallgoose.off")
        try:
            rc, out, text = self.go(self.bash("ls"))
            self.assertEqual((rc, decision("codex", out)), (2, ("deny", "hook-wrapper")), text)
            self.assertIn("engine is missing", text)
            # A stop never traps the agent: exit 0 with a warning.
            rc, out, text = self.go({"cwd": self.p.root, "session_id": "s"}, event="stop")
            self.assertEqual((rc, list(out or {})), (0, ["systemMessage"]), text)
        finally:
            (self.p.hg / "bin" / "hallgoose.off").rename(self.p.hg / "bin" / "hallgoose")

    def test_raw_utf8_protected_file_is_denied(self):
        cfg = self.p.hg / "config.toml"
        body = cfg.read_text(encoding="utf-8")
        self.assertIn("protected = []", body)
        cfg.write_text(body.replace("protected = []", 'protected = ["docs/café.md"]'), encoding="utf-8")

        def patch(name, ascii_only):
            pl = {"cwd": self.p.root, "tool_name": "apply_patch",
                  "tool_input": {"command": f"*** Begin Patch\n*** Update File: {name}\n@@\n-a\n+b\n*** End Patch\n"}}
            return json.dumps(pl, ensure_ascii=ascii_only).encode("utf-8")

        for ascii_only in (True, False):
            with self.subTest(payload="escaped" if ascii_only else "raw UTF-8"):
                raw = patch("docs/café.md", ascii_only)
                if not ascii_only:
                    self.assertIn("café".encode("utf-8"), raw)
                rc, out, text = self.go(raw)
                self.assertEqual((rc, decision("codex", out)[0]), (0, "deny"), text)
                self.assertIn("caf\\u00e9", text)
                rc, out, text = self.go(patch("docs/naïve.md", ascii_only))
                self.assertEqual((rc, out), (0, {}), text)


if __name__ == "__main__":
    unittest.main()
