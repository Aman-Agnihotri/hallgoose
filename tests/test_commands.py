"""H43 regressions: built-in hallgoose and gh command checks and CLI leading '--' rejection.

No supplied shell commands are executed. Only the safe '-- selftest --quiet' CLI invocation
runs as a subprocess to confirm the launcher rejects leading '--'.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from helpers import BASH, CORE, KIT, Project
from hallgoose import cli, engine, harness, install, selftest
import test_adapters

CASES = CORE / "hallgoose" / "tests" / "policy-cases.tsv"


class CliLeadingOptions(unittest.TestCase):
    def assert_usage_error(self, fn):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            fn()
        self.assertEqual(ctx.exception.code, 2)
        return err.getvalue()

    def test_cli_rejects_leading_double_dash_and_abbrev(self):
        msg = self.assert_usage_error(lambda: cli.main(["--", "selftest", "--quiet"]))
        self.assertIn("unexpected '--' before subcommand", msg)
        msg = self.assert_usage_error(lambda: cli.main(["--", "set-scope", "tooling"]))
        self.assertIn("unexpected '--' before subcommand", msg)
        msg = self.assert_usage_error(lambda: cli.main(["policy", "--", "acknowledge", "--all"]))
        self.assertIn("unexpected '--' before 'policy' action", msg)
        msg = self.assert_usage_error(lambda: cli.main(["policy", "--all", "--", "acknowledge"]))
        self.assertIn("unexpected '--' before 'policy' action", msg)
        msg = self.assert_usage_error(lambda: cli.main(["policy", "--a", "--", "acknowledge"]))
        self.assertIn("unrecognized arguments", msg)
        msg = self.assert_usage_error(lambda: cli.main(["worktree", "--", "list"]))
        self.assertIn("unexpected '--' before 'worktree' action", msg)
        msg = self.assert_usage_error(lambda: install.kit_main(["--", "install", "--harness", "claude"], KIT))
        self.assertIn("unexpected '--' before subcommand", msg)
        msg = self.assert_usage_error(lambda: install.kit_main(["policy", "--", "acknowledge", "--all"], KIT))
        self.assertIn("unexpected '--' before 'policy' action", msg)
        msg = self.assert_usage_error(lambda: install.kit_main(["policy", "--all", "--", "acknowledge"], KIT))
        self.assertIn("unexpected '--' before 'policy' action", msg)
        msg = self.assert_usage_error(lambda: install.kit_main(["policy", "--a", "--", "acknowledge"], KIT))
        self.assertIn("unrecognized arguments", msg)
        msg = self.assert_usage_error(lambda: cli.main(["doctor", "--v"]))
        self.assertIn("unrecognized arguments", msg)

    def test_launcher_subprocess_rejects_double_dash_selftest(self):
        launcher = CORE / "hallgoose" / "bin" / "hallgoose"
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(launcher), "--", "selftest", "--quiet"],
            cwd=str(KIT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("unexpected '--' before subcommand", proc.stderr)


class BuiltinCommands(unittest.TestCase):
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

    def _decide(self, cmd: str, mode: str = "standard", scope: str = "docs", h: str = "claude", tool: str = "Bash"):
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

    def test_shared_h43_cases_across_harnesses(self):
        cases = [c for c in selftest.load_cases(CASES) if c.id.startswith("h43-")]
        self.assertGreater(len(cases), 50)
        for c in cases:
            cmd = selftest.make_request(c, self.fx.root)["command"]
            want_rule = "" if c.rule == "-" else c.rule
            for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(case=c.id, harness=h, tool=tool):
                    v = self._decide(cmd, mode=c.mode, scope=c.scope, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), (c.expect, want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_resilience_when_deny_commands_customized_empty(self):
        # Removing hallgoose-admin and gh-human-only from deny-commands.txt must not weaken built-ins.
        (self.fx.hg / "deny-commands.txt").write_text("# customized empty deny list\n", encoding="utf-8")
        protected = [
            ("hallgoose set-scope tooling", "hallgoose-admin"),
            ("python3 -I .hallgoose/bin/hallgoose set-scope tooling", "hallgoose-admin"),
            ("python3 -I .hallgoose/bin/hallgoose -- set-scope tooling", "hallgoose-global-option"),
            ("X=set-scope; hallgoose $X tooling", "hallgoose-dynamic-subcommand"),
            ("hallgoose $(echo set-scope) tooling", "hallgoose-dynamic-subcommand"),
            ("hallgoose launch", "hallgoose-launch"),
            ("hallgoose doctor --verify-sandbox", "hallgoose-launch"),
            ("hallgoose policy acknowledge --all", "hallgoose-admin"),
            ("gh pr merge 1", "gh-human-only"),
            ("gh -- pr merge 1", "gh-global-option"),
            ("gh $X", "gh-dynamic-subcommand"),
            ("gh -R o/r release create v1", "gh-human-only"),
            ("gh -R o/r secret set K", "gh-human-only"),
            ("gh repo delete o/r", "gh-human-only"),
            ("echo 'python3 -I .hallgoose/bin/hallgoose set-scope tooling' | bash", "hallgoose-admin"),
            ("echo 'python3 -I .hallgoose/bin/hallgoose launch' | bash", "hallgoose-launch"),
            ("echo 'gh pr merge 1' | bash", "gh-human-only"),
            ("source <(echo 'python3 -I .hallgoose/bin/hallgoose set-scope tooling')", "hallgoose-admin"),
            ("awk 'BEGIN{system(\"python3 -I .hallgoose/bin/hallgoose set-scope tooling\")}'", "hallgoose-admin"),
            ("X='python3 -I .hallgoose/bin/hallgoose set-scope tooling'; $X", "hallgoose-admin"),
            ("python3 -I .hallgoose/bin/hallgoose {set-scope,tooling}", "hallgoose-dynamic-subcommand"),
            ("python3 -I .hallgoose/bin/hallgoos? set-scope tooling", "hallgoose-dynamic-program"),
            ("h=.hallgoose/bin/hallgoose; python3 -I $h set-scope tooling", "hallgoose-dynamic-program"),
            ("h=hallgoose; $h set-scope tooling", "hallgoose-dynamic-program"),
            ("$'hallgoose' set-scope tooling", "hallgoose-admin"),
            ("alias g=hallgoose; g set-scope tooling", "hallgoose-alias"),
            ("h=hallgoose; $h ui", "hallgoose-dynamic-program"),
            ("h=hallgoose; $h dashboard", "hallgoose-dynamic-program"),
            ("python3 -I .hallgoose/bin/hallgoos? ui", "hallgoose-dynamic-program"),
            ("python3 -I .hallgoose/bin/hallgoos? dashboard", "hallgoose-dynamic-program"),
            ("hallgoose <<< x ui", "hallgoose-dashboard"),
            ("hallgoose <<< x dashboard", "hallgoose-dashboard"),
            ("hallgoose -- ui", "hallgoose-global-option"),
            ("hallgoose -- dashboard", "hallgoose-global-option"),
        ]
        for mode in ("standard", "audit"):
            for cmd, want_rule in protected:
                with self.subTest(mode=mode, cmd=cmd):
                    v = self._decide(cmd, mode=mode)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")
        # Unverified strict fails closed with strict-unavailable; even with strict_session=True, built-ins deny.
        v = self._decide("hallgoose set-scope tooling", mode="strict")
        self.assertEqual((v.decision, v.rule), ("deny", "strict-unavailable"))
        with mock.patch.object(engine, "strict_session", return_value=True):
            for cmd, want_rule in protected:
                with self.subTest(mode="strict-verified", cmd=cmd):
                    v = self._decide(cmd, mode="strict", h="codex")
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")


@unittest.skipUnless(BASH, "bash is required to run the installed hook wrappers")
class InstalledHooksH43(unittest.TestCase):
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
            return {"session_id": "s1", "cwd": self.p.root, "hook_event_name": "PreToolUse",
                    "tool_name": tool, "tool_input": {"command": cmd}}
        return {"conversationId": "c1", "workspacePaths": [self.p.root], "cwd": self.p.root,
                "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": self.p.root}}}

    def test_installed_wrappers_enforce_h43_in_standard_and_audit(self):
        checks = [
            ("python3 -I .hallgoose/bin/hallgoose -- set-scope tooling", "deny", "hallgoose-global-option"),
            ("X=set-scope; hallgoose $X tooling", "deny", "hallgoose-dynamic-subcommand"),
            ("gh -- pr merge 1", "deny", "gh-global-option"),
            ("gh $X", "deny", "gh-dynamic-subcommand"),
            ('script -c "hallgoose set-scope tooling" /dev/null', "deny", "hallgoose-admin"),
            ("echo 'python3 -I .hallgoose/bin/hallgoose set-scope tooling' | bash", "deny", "hallgoose-admin"),
            ("python3 -I .hallgoose/bin/hallgoose {set-scope,tooling}", "deny", "hallgoose-dynamic-subcommand"),
            ("python3 -I .hallgoose/bin/hallgoos? set-scope tooling", "deny", "hallgoose-dynamic-program"),
            ("h=.hallgoose/bin/hallgoose; python3 -I $h set-scope tooling", "deny", "hallgoose-dynamic-program"),
            ("ls hallgoose -la", "allow", ""),
            ("hallgoose -h", "allow", ""),
        ]
        for mode in ("standard", "audit"):
            self.p.set_mode(mode)
            for cmd, want_dec, want_rule in checks:
                for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                    with self.subTest(mode=mode, harness=h, tool=tool, cmd=cmd):
                        out, proc = test_adapters.call(self.p, h, "pre-tool", self._payload(h, cmd, tool))
                        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                        d, rule = test_adapters.decision(h, out)
                        self.assertEqual((d, rule), (want_dec, want_rule), f"{out}")


if __name__ == "__main__":
    unittest.main()
