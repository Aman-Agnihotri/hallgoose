"""H48 regressions:
1. Unquoted '&' and '&&' (with or without surrounding spaces) must terminate
   statements in pswrite.tokenize_stmts while preserving redirections (2>&1,
   >&2, &>file, <&3), PowerShell call operator (& git status, $x = & git status),
   trailing background (&), and quoted '&'/'&&'.
2. Trailing unquoted '\\' before newline in PowerShell (ls docs\\ + LF + cmd)
   and trailing '\\\\' before newline in Bash (echo a\\\\ + LF + cmd) must not
   hide the following line via continuation joining.
3. Escape characters (` and \\) inside command names (R`emove-Item, `rm, r\\m)
   must still match the unescaped command name.
"""

from __future__ import annotations

import os
import unittest

from helpers import BASH, CORE, Project
import test_adapters
from hallgoose import engine, harness, selftest


class H48SeparatorsEscapesAndTrailingBackslash(unittest.TestCase):
    def setUp(self):
        self.fx = selftest.Fixture(CORE / "hallgoose")
        self.addCleanup(self.fx.close)
        self.old_home = os.environ.get("HALLGOOSE_HOME")
        os.environ["HALLGOOSE_HOME"] = self.fx.home
        self.addCleanup(self._restore_home)
        self.fx.set("standard", "docs")

    def _restore_home(self):
        if self.old_home is None:
            os.environ.pop("HALLGOOSE_HOME", None)
        else:
            os.environ["HALLGOOSE_HOME"] = self.old_home

    def _decide(self, cmd: str, *, mode: str = "standard", scope: str = "docs",
                h: str = "claude", tool: str = "Bash"):
        self.fx.set(mode, scope)
        if h == "claude":
            req = harness.claude_request({"tool_name": tool, "tool_input": {"command": cmd}, "cwd": self.fx.root}, {})
        elif h == "codex":
            req = harness.codex_request({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": self.fx.root}, {})
        else:
            req = harness.antigravity_request(
                {"workspacePaths": [self.fx.root], "cwd": self.fx.root,
                 "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": self.fx.root}}},
                {},
            )
        return engine.decide(req)

    def test_item1_ampersand_and_andand_evidence_denied(self):
        cases = [
            ("true&& rm AGENTS.md", "guard-file"),
            ("npm test&&rm AGENTS.md", "guard-file"),
            ('echo "a"&& mv docs/a.md AGENTS.md', "guard-file"),
            ("ls docs&& cp docs/a.md .env", "secret-file"),
            ("sleep 5 & rm AGENTS.md", "guard-file"),
            ("npm start & cp docs/a.md AGENTS.md", "guard-file"),
            ("if true& then rm AGENTS.md; fi", "guard-file"),
            ("Get-Date&& Remove-Item AGENTS.md", "guard-file"),
            ("sleep 5 & vercel", "vercel-default"),
            ("sleep 5&vercel", "vercel-default"),
            ("true&&tee .env", "secret-file"),
            ("sleep 5&tee .env", "secret-file"),
            ("true&&sed -i s/a/b/ .env", "secret-file"),
        ]
        for cmd, want_rule in cases:
            for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_item1_full_separator_spacing_and_lhs_matrix(self):
        """Permanent invariant: every separator (&&, ||, ;, |, &, newline) with and
        without spaces on each side, after a plain word, quoted word, variable, and
        number, followed by a protected write must deny."""
        lhs_forms = (
            ("word", "true"),
            ("quoted", 'echo "a"'),
            ("var", "echo $x"),
            ("num", "sleep 5"),
        )
        seps = ("&&", "||", ";", "|", "&", "\n")
        spacings = (("", ""), (" ", ""), ("", " "), (" ", " "))
        for lname, lhs in lhs_forms:
            for sep in seps:
                sp_list = (("", ""),) if sep == "\n" else spacings
                for pre, post in sp_list:
                    cmd = f"{lhs}{pre}{sep}{post}rm AGENTS.md"
                    for h, tool in (("claude", "Bash"), ("codex", "Bash")):
                        with self.subTest(lhs=lname, sep=repr(sep), pre=pre, post=post, harness=h):
                            v = self._decide(cmd, h=h, tool=tool)
                            self.assertEqual((v.decision, v.rule), ("deny", "guard-file"), f"{cmd!r} -> {v.to_json()}")

    def test_item1_benign_ampersand_and_redirect_controls_stay_allowed(self):
        controls = [
            "echo ok 2>&1",
            "echo ok >&2",
            "echo ok &>/tmp/out.txt",
            "cat <&3",
            "& git status",
            "$x = & git status",
            "npm run dev &",
            'git commit -m "a && b & c"',
            "curl 'http://x?a=1&b=2'",
        ]
        for cmd in controls:
            for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

    def test_item2_trailing_backslash_does_not_hide_next_line(self):
        # PowerShell has no backslash continuation
        for cmd, want_rule in (
            ("ls docs\\\nRemove-Item .env", "secret-file"),
            ("ls docs\\\r\nRemove-Item .env", "secret-file"),
            ("cd docs\\\nrm AGENTS.md", "guard-file"),
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Bash double backslash before newline ends the line
        for cmd, want_rule in (
            ("echo a\\\\\nrm AGENTS.md", "guard-file"),
            ("echo a\\\\\\\\\nrm AGENTS.md", "guard-file"),
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Benign trailing backslash controls stay allowed
        self.assertEqual(self._decide("ls docs\\\nWrite-Output ok", h="claude", tool="PowerShell").decision, "allow")
        self.assertEqual(self._decide("echo a\\\\\necho ok", h="claude", tool="Bash").decision, "allow")

    def test_item3_escaped_command_names_denied(self):
        cases = [
            ("R`emove-Item AGENTS.md", "guard-file"),
            ("`rm AGENTS.md", "guard-file"),
            (r"r\m AGENTS.md", "guard-file"),
            (r"c\p docs/a.md AGENTS.md", "guard-file"),
            (r"Set-`Content .env x", "secret-file"),
            (r"c\hmod 000 AGENTS.md", "guard-file"),
        ]
        for cmd, want_rule in cases:
            for h, tool in (("claude", "PowerShell"), ("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Controls: relative scripts with backslashes stay allowed
        for cmd in (r".\install", r"scripts\install"):
            v = self._decide(cmd, h="codex", tool="Bash")
            self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")


@unittest.skipUnless(BASH, "bash is required to run the installed hook wrappers")
class InstalledHooksH48(unittest.TestCase):
    def setUp(self):
        self.p = Project(git_init=False)
        self.addCleanup(self.p.close)
        for h in ("claude", "codex", "antigravity"):
            test_adapters.install_adapter(self.p, h)
        (self.p.hg / "scopes" / "docs.txt").write_text("docs/**\nREADME.md\n", encoding="utf-8")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\nREADME.md\n", encoding="utf-8")
        self.p.write(".git/HEAD", "ref: refs/heads/work/docs\n")

    def _payload(self, h: str, cmd: str, tool: str = "Bash") -> dict:
        if h in ("claude", "codex"):
            h_tool = "Bash" if h == "codex" else tool
            return {"session_id": "s1", "cwd": self.p.root, "hook_event_name": "PreToolUse",
                    "tool_name": h_tool, "tool_input": {"command": cmd}}
        return {"conversationId": "c1", "workspacePaths": [self.p.root], "cwd": self.p.root,
                "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": self.p.root}}}

    def test_installed_wrappers_enforce_h48(self):
        checks = [
            ("true&& rm AGENTS.md", "Bash", "deny", "guard-file"),
            ("npm test&&rm AGENTS.md", "Bash", "deny", "guard-file"),
            ('echo "a"&& mv docs/a.md AGENTS.md', "Bash", "deny", "guard-file"),
            ("sleep 5 & rm AGENTS.md", "Bash", "deny", "guard-file"),
            ("Get-Date&& Remove-Item AGENTS.md", "PowerShell", "deny", "guard-file"),
            ("ls docs\\\nRemove-Item .env", "PowerShell", "deny", "secret-file"),
            ("echo a\\\\\nrm AGENTS.md", "Bash", "deny", "guard-file"),
            ("R`emove-Item AGENTS.md", "PowerShell", "deny", "guard-file"),
            ("`rm AGENTS.md", "Bash", "deny", "guard-file"),
            (r"r\m AGENTS.md", "Bash", "deny", "guard-file"),
            ("echo ok 2>&1", "Bash", "allow", ""),
            ("& git status", "PowerShell", "allow", ""),
            ("$x = & git status", "PowerShell", "allow", ""),
            ('git commit -m "a && b & c"', "Bash", "allow", ""),
            ("curl 'http://x?a=1&b=2'", "Bash", "allow", ""),
        ]
        for cmd, tool, want_dec, want_rule in checks:
            for h in ("claude", "codex", "antigravity"):
                with self.subTest(harness=h, tool=tool, cmd=cmd):
                    out, proc = test_adapters.call(self.p, h, "pre-tool", self._payload(h, cmd, tool))
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    d, rule = test_adapters.decision(h, out)
                    self.assertEqual((d, rule), (want_dec, want_rule), f"{out}")


if __name__ == "__main__":
    unittest.main()
