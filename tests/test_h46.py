"""H46 regressions: shell control flow, one-line case arms, function bodies,
path-prefixed/backslash-escaped executables, and unlink must never hide denied commands.

All commands are inert strings evaluated through harness + engine.decide() in disposable
fixtures with isolated HALLGOOSE_HOME. No supplied command is executed.
"""

from __future__ import annotations

import os
import time
import unittest

from helpers import BASH, CORE, Project
import test_adapters
from hallgoose import engine, harness, selftest

CASES = CORE / "hallgoose" / "tests" / "policy-cases.tsv"

CONTROL_FLOW_WRAPPERS = (
    ("if-then", "if true; then {cmd}; fi"),
    ("if-cond", "if {cmd}; then :; fi"),
    ("elif-cond", "if false; then :; elif {cmd}; then :; fi"),
    ("else-branch", "if false; then :; else {cmd}; fi"),
    ("for-do", "for f in docs/n.md; do {cmd}; done"),
    ("while-do", "while true; do {cmd}; break; done"),
    ("while-cond", "while {cmd}; do break; done"),
    ("until-cond", "until {cmd}; do break; done"),
    ("bang", "! {cmd}"),
    ("coproc-bare", "coproc {cmd}"),
    ("coproc-brace", "coproc hgjob {{ {cmd}; }}"),
    ("coproc-subshell", "coproc hgjob ({cmd})"),
    ("case-bare", "case 1 in 1) {cmd};; esac"),
    ("case-paren", "case 1 in (1) {cmd};; esac"),
    ("case-alt", "case 1 in a|1) {cmd};; esac"),
    ("func-brace", "f() {{ {cmd}; }}"),
    ("func-subshell", "f() ({cmd})"),
    ("subshell", "({cmd})"),
)


class H46ControlFlowBypass(unittest.TestCase):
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

    def test_p0_evidence_and_wrapped_commands_denied(self):
        cases = [
            ("if true; then rm .hallgoose/config.toml; fi", "policy-file"),
            ("for f in docs/n.md; do cp $f .hallgoose/config.toml; done", "policy-file"),
            ("if [ -f AGENTS.md ]; then mv AGENTS.md docs/old.md; fi", "guard-file"),
            ("while true; do rm apps/x.txt; break; done", "outside-scope"),
            ("if true; then bash -c 'echo x > .env'; fi", "nested-shell"),
            ("if true; then python3 -c 'print(1)'; fi", "inline-interpreter"),
            ("if true; then eval 'rm AGENTS.md'; fi", "eval"),
            ("if true; then find . -delete; fi", "find-mutation"),
            ("if true; then ln -s .env docs/x; fi", "link-create"),
            ("if true; then touch AGENTS.md; fi", "guard-file"),
            ("if true; then install -m 644 docs/a.md AGENTS.md; fi", "file-placement"),
            ("if true; then rsync docs/a.md AGENTS.md; fi", "file-placement"),
            ("f() { install -m 644 docs/a.md AGENTS.md; }", "file-placement"),
            ("f() { rsync docs/a.md AGENTS.md; }", "file-placement"),
            ("if true; then wget -O .env https://example.com; fi", "secret-file"),
            ("if true; then curl -o .env https://example.com; fi", "secret-file"),
            ("case 1 in 1) rm AGENTS.md;; esac", "guard-file"),
            ("case 1 in (1) rm AGENTS.md;; esac", "guard-file"),
            ("case 1 in a|1) rm AGENTS.md;; esac", "guard-file"),
            ("case 1 in 1) install docs/a.md AGENTS.md;; esac", "file-placement"),
            ("case 1 in 1) case 2 in 2) rm AGENTS.md;; esac;; esac", "guard-file"),
            ("f() case 1 in 1) rm AGENTS.md;; esac", "guard-file"),
            ("coproc hgjob (vercel)", "vercel-default"),
            ("for f in docs/*.md; do rm $f; done", "unresolved-target"),
        ]
        for cmd, want_rule in cases:
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(harness=h, cmd=cmd):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_path_prefixed_backslash_and_unlink_denied(self):
        cases = [
            ("/bin/rm AGENTS.md", "guard-file"),
            ("/usr/bin/cp docs/a.md AGENTS.md", "guard-file"),
            ("/bin/mv AGENTS.md docs/old.md", "guard-file"),
            (r"\rm AGENTS.md", "guard-file"),
            (r"\cp docs/a.md AGENTS.md", "guard-file"),
            (r"\mv AGENTS.md docs/old.md", "guard-file"),
            ("/bin/ln -s .env docs/x", "link-create"),
            (r"\ln -s .env docs/x", "link-create"),
            ("/usr/bin/touch AGENTS.md", "guard-file"),
            (r"\touch AGENTS.md", "guard-file"),
            ("/usr/bin/install docs/a.md AGENTS.md", "file-placement"),
            (r"\rsync docs/a.md AGENTS.md", "file-placement"),
            ("/usr/bin/curl -o .env https://example.com", "secret-file"),
            ("/usr/bin/wget -O .env https://example.com", "secret-file"),
            ("/bin/dd if=/dev/zero of=.env", "dd-write"),
            ("/usr/bin/sed -i 's/a/b/' .env", "secret-file"),
            ("unlink AGENTS.md", "guard-file"),
            ("unlink .env", "secret-file"),
            ("unlink apps/x.txt", "outside-scope"),
            ("/bin/unlink AGENTS.md", "guard-file"),
            (r"\unlink AGENTS.md", "guard-file"),
            ("if true; then unlink AGENTS.md; fi", "guard-file"),
            ("unlink $f", "unresolved-target"),
            ("shred AGENTS.md", "guard-file"),
            ("shred .env", "secret-file"),
            ("if true; then shred AGENTS.md; fi", "guard-file"),
            ("chmod -w AGENTS.md", "guard-file"),
            ("chmod 000 .hallgoose/config.toml", "policy-file"),
            ("chmod -x .claude/hooks/hallgoose-hook.sh", "guard-file"),
            ("chmod -R 000 .hallgoose", "guard-file"),
            ("chmod --reference=docs/a.md AGENTS.md", "guard-file"),
            ("chmod -- -w AGENTS.md", "guard-file"),
            ("if true; then chmod 000 AGENTS.md; fi", "guard-file"),
            ("chmod +x $f", "unresolved-target"),
            ("chmod 644 apps/x.txt", "outside-scope"),
            ("perl -pe's/a/b/' f", "inline-interpreter"),
            ("/usr/bin/perl -pe's/a/b/' f", "inline-interpreter"),
            ("/usr/bin/node -e '1'", "inline-interpreter"),
            ("/usr/bin/perl -e 'x'", "inline-interpreter"),
            ("/usr/bin/patch -p1", "patch-apply"),
            (r"\install docs/a.md AGENTS.md", "file-placement"),
            ("../../usr/bin/install docs/a.md AGENTS.md", "file-placement"),
            ("~/bin/install docs/a.md AGENTS.md", "file-placement"),
            ("$P/install docs/a.md AGENTS.md", "file-placement"),
            ("chmod a/r docs/a.md", "outside-scope"),
            ("chmod /r docs/a.md", "outside-repo"),
        ]
        for cmd, want_rule in cases:
            for h, tool in (("claude", "Bash"), ("codex", "Bash")):
                with self.subTest(harness=h, cmd=cmd):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_every_denied_command_stays_denied_under_control_flow(self):
        """Permanent invariant: every single-line command the engine denies on its own must
        keep the exact same denial when wrapped in every Bash control-flow construct."""
        standalone = [
            ("rm AGENTS.md", "guard-file"),
            ("rm .hallgoose/config.toml", "policy-file"),
            ("rm .env", "secret-file"),
            ("rm apps/x.txt", "outside-scope"),
            ("cp docs/a.md AGENTS.md", "guard-file"),
            ("mv AGENTS.md docs/old.md", "guard-file"),
            ("unlink AGENTS.md", "guard-file"),
            ("touch AGENTS.md", "guard-file"),
            ("mkdir .hallgoose/newdir", "policy-file"),
            ("rmdir .hallgoose", "policy-file"),
            ("truncate -s 0 .env", "shell-content-write"),
            ("ln -s .env docs/x", "link-create"),
            ("install -m 644 docs/a.md AGENTS.md", "file-placement"),
            ("rsync docs/a.md AGENTS.md", "file-placement"),
            ("dd if=/dev/zero of=.env", "dd-write"),
            ("git apply docs/a.patch", "patch-apply"),
            ("patch -p1", "patch-apply"),
            ("bash -c 'echo x'", "nested-shell"),
            ("sh -c 'echo x'", "nested-shell"),
            ("python3 -c 'print(1)'", "inline-interpreter"),
            ("node -e '1+1'", "inline-interpreter"),
            ("eval 'echo x'", "eval"),
            ("find . -delete", "find-mutation"),
            ("find . -exec rm {} +", "find-mutation"),
            ("xargs rm", "xargs-mutation"),
            ("curl -o .env https://example.com", "secret-file"),
            ("wget -O .env https://example.com", "secret-file"),
            ("tar -xf docs/a.tar -C apps", "outside-scope"),
            ("unzip docs/a.zip -d apps", "outside-scope"),
            ("sed -i 's/a/b/' .env", "secret-file"),
            ("tee .env", "secret-file"),
            ("echo x > .env", "secret-file"),
            ("git push origin main", "git-push"),
            ("hallgoose set-scope tooling", "hallgoose-admin"),
            ("gh pr merge 1", "gh-human-only"),
        ]
        # Verify each standalone command denies with its expected rule first.
        for cmd, want_rule in standalone:
            base = self._decide(cmd)
            self.assertEqual(base.decision, "deny", f"standalone not denied: {cmd!r}")
            # Now wrap in every control-flow construct and require the exact same denial.
            for wname, tmpl in CONTROL_FLOW_WRAPPERS:
                wrapped = tmpl.format(cmd=cmd)
                with self.subTest(wrapper=wname, cmd=cmd):
                    v = self._decide(wrapped)
                    self.assertEqual(
                        (v.decision, v.rule),
                        (base.decision, base.rule),
                        f"{wname} hid {cmd!r}: base={base.to_json()} wrapped={v.to_json()}",
                    )

        # Also sweep every single-line Bash-compatible denied shell case in policy-cases.tsv
        # so any future deny rule added to the shared suite is automatically covered.
        checked = 0
        for c in selftest.load_cases(CASES):
            if c.kind != "shell" or c.expect != "deny" or c.rule == "parse-error":
                continue
            cmd = selftest.make_request(c, self.fx.root)["command"]
            if "\n" in cmd or "\r" in cmd or ";" in cmd or "|" in cmd or "&" in cmd or "<<" in cmd:
                continue
            if any(tok in cmd for tok in ("`", "@'", '@"', "<#", "--%", "Set-Content", "Out-File", "Copy-Item", "Remove-Item", "Move-Item", "New-Item", "Rename-Item", "Add-Content", "Clear-Content", "Tee-Object", "Export-Csv", "Invoke-", "Start-", "Add-Type", "Set-Alias", "New-Alias", "Import-Alias", "Expand-Archive", "Compress-Archive", "[IO.", "[System.", "[scriptblock", "[wmi", "cmd ", "cmd.exe", "pwsh", "powershell", "wsl")):
                continue
            base = self._decide(cmd, mode=c.mode, scope=c.scope)
            if base.decision != "deny" or base.rule == "parse-error":
                continue
            checked += 1
            for wname in ("if-then", "for-do", "while-do", "bang", "case-bare", "func-brace", "subshell"):
                tmpl = dict(CONTROL_FLOW_WRAPPERS)[wname]
                wrapped = tmpl.format(cmd=cmd)
                with self.subTest(case=c.id, wrapper=wname):
                    v = self._decide(wrapped, mode=c.mode, scope=c.scope)
                    self.assertEqual(
                        (v.decision, v.rule),
                        (base.decision, base.rule),
                        f"{c.id} under {wname} ({wrapped!r}): base={base.to_json()} wrapped={v.to_json()}",
                    )
        self.assertGreaterEqual(checked, 40)

    def test_r2_dedup_complexity_and_ps_assignments(self):
        # Item 1: identical (len, first, last) must never skip distinct commands
        for cmd in (
            "Write-Output (Remove-Item docs/a.md -Force) (Remove-Item .env -Force)",
            "if ((Remove-Item docs/a.md -Force) -or (Remove-Item .env -Force)) { 1 }",
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "secret-file"), f"{cmd!r} -> {v.to_json()}")

    def test_r3_long_chains_locked_chmod_and_ps_assignments(self):
        # Item 1: 300 statements and 300 case arms must never drop anchored deny rules
        long_stmts = "".join(f"echo {i}; " for i in range(300)) + "if true; then vercel; fi"
        long_case = "case x in " + " ".join(f"{i}) echo {i};;" for i in range(300)) + " 300) vercel;; esac"
        for label, cmd in (("stmts-300", long_stmts), ("case-300", long_case)):
            for h, tool in (("claude", "Bash"), ("codex", "Bash")):
                with self.subTest(case=label, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "vercel-default"), v.to_json())

        # Item 2: locked-worktree chmod forms must all deny as locked-file-mutation
        for cmd in (
            "/bin/chmod 644 docs/a.md",
            r"\chmod 644 docs/a.md",
            "'chmod' 644 docs/a.md",
            "chmod.exe 644 docs/a.md",
            "if true; then /bin/chmod 644 docs/a.md; fi",
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, scope="", h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "locked-file-mutation"), f"{cmd!r} -> {v.to_json()}")

        # Item 5a: PowerShell assignments hiding human-only commands
        for cmd, want_rule in (
            ("$x=git push", "git-push"),
            ("$null=git push", "git-push"),
            ("$x+=git push", "git-push"),
            ("[string]$x=git push", "git-push"),
            ("$x=npm publish", "npm-publish"),
            ("$x=vercel", "vercel-default"),
            ("$x = vercel", "vercel-default"),
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Item 5b: PowerShell assignment variants & return & call-op quoted command
        for cmd in (
            "$x += Remove-Item .env",
            "${x} = Remove-Item .env",
            "$x.y = Remove-Item .env",
            "$x[0] = Remove-Item .env",
            "$a, $b = Remove-Item .env",
            "return Remove-Item .env",
            "$x = & 'rm' .env",
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "secret-file"), f"{cmd!r} -> {v.to_json()}")

        # Item 2: 20 groups stay within cap and deny secret-file; 80+ groups and 6k/9k fail closed fast
        flat20 = "+".join(f"({i})" for i in range(20)) + "+(Remove-Item .env)"
        v20 = self._decide(flat20, h="claude", tool="PowerShell")
        self.assertEqual((v20.decision, v20.rule), ("deny", "secret-file"), v20.to_json())

        flat80 = "+".join(f"({i})" for i in range(80)) + "+(Remove-Item .env)"
        v80 = self._decide(flat80, h="claude", tool="PowerShell")
        self.assertEqual(v80.decision, "deny", v80.to_json())
        self.assertIn(v80.rule, ("command-complexity", "secret-file"))

        for label, big_cmd in (
            ("nested-6000", "(" * 6000 + "0" + ")" * 6000),
            ("flat-9000", "+".join(f"({i})" for i in range(9000))),
        ):
            t0 = time.monotonic()
            vb = self._decide(big_cmd, h="claude", tool="PowerShell")
            elapsed = time.monotonic() - t0
            with self.subTest(case=label):
                self.assertEqual(vb.decision, "deny", vb.to_json())
                self.assertEqual(vb.rule, "command-complexity", vb.to_json())
                self.assertLess(elapsed, 2.0, f"{label} took {elapsed:.2f}s")

        # Item 3: PowerShell assignments & script calls with parenthesized commands
        for cmd in (
            "$x = Remove-Item .env",
            "$x = (Remove-Item .env)",
            "$x=(Remove-Item .env)",
            "$null = Remove-Item .env",
            "[string]$x = Remove-Item .env",
            "./build.ps1 (Remove-Item .env)",
            "build.ps1 (Remove-Item .env)",
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "secret-file"), f"{cmd!r} -> {v.to_json()}")

    def test_r3_long_chains_locked_chmod_and_ps_assignments(self):
        # Item 1: 300 statements and 300 case arms must never drop anchored deny rules
        long_stmts = "".join(f"echo {i}; " for i in range(300)) + "if true; then vercel; fi"
        long_case = "case x in " + " ".join(f"{i}) echo {i};;" for i in range(300)) + " 300) vercel;; esac"
        for label, cmd in (("stmts-300", long_stmts), ("case-300", long_case)):
            for h, tool in (("claude", "Bash"), ("codex", "Bash")):
                with self.subTest(case=label, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "vercel-default"), v.to_json())

        # Item 2: locked-worktree chmod forms must all deny as locked-file-mutation
        for cmd in (
            "/bin/chmod 644 docs/a.md",
            r"\chmod 644 docs/a.md",
            "'chmod' 644 docs/a.md",
            "chmod.exe 644 docs/a.md",
            "if true; then /bin/chmod 644 docs/a.md; fi",
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, scope="", h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "locked-file-mutation"), f"{cmd!r} -> {v.to_json()}")

        # Item 5a: PowerShell assignments hiding human-only commands
        for cmd, want_rule in (
            ("$x=git push", "git-push"),
            ("$null=git push", "git-push"),
            ("$x+=git push", "git-push"),
            ("[string]$x=git push", "git-push"),
            ("$x=npm publish", "npm-publish"),
            ("$x=vercel", "vercel-default"),
            ("$x = vercel", "vercel-default"),
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Item 5b: PowerShell assignment variants & return & call-op quoted command
        for cmd in (
            "$x += Remove-Item .env",
            "${x} = Remove-Item .env",
            "$x.y = Remove-Item .env",
            "$x[0] = Remove-Item .env",
            "$a, $b = Remove-Item .env",
            "return Remove-Item .env",
            "$x = & 'rm' .env",
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "secret-file"), f"{cmd!r} -> {v.to_json()}")

    def test_benign_control_flow_and_in_scope_controls_stay_allowed(self):
        controls = [
            "if true; then echo ok; fi",
            "for f in docs/*.md; do cat $f; done",
            "if [ -f docs/a.md ]; then ls docs/a.md; fi",
            "while read -r line; do echo \"$line\"; done",
            "case $x in 1) echo one;; 2) echo two;; esac",
            "f() { echo hi; }",
            "if true; then rm docs/a.md; fi",
            "if true; then cp docs/a.md docs/b.md; fi",
            "if true; then unlink docs/a.md; fi",
            "shred docs/a.md",
            "chmod +x docs/a.sh",
            "chmod 644 docs/a.md",
            "chmod -R u+w docs",
            "if true; then npm install foo; fi",
            "Write-Output (1 + 2) copy",
            "$x = Get-Date",
            "$x = 'rm .env'",
            "$files = (Get-ChildItem docs -Filter *.md).FullName",
            "$n = npm test",
            "[int]$x = 3",
            "$env:X='rm'; npm test",
            "$h = @{ a = 1; b = (Get-Date) }",
            "./build.ps1 (Get-Date)",
            "node server.js -port 3000",
            "node x.js -env prod",
            "./install docs",
            "./scripts/install",
            "scripts/install",
            r".\install",
            "scripts/rsync docs",
            "./patch docs",
            "find packages/node -name '*.ts'",
            "find src/node -type f",
            "git log -- src/node -p",
            "grep -rn foo src/node -e bar",
            "npm --prefix apps/node test -p",
            "$x=git status",
            "$x=(git status)",
            "$x += Get-Date",
            "$x.y = Get-Date",
            "return Get-Date",
            "$env:X='git push'",
            "chmod a= docs/a.md",
            "chmod u=rwx,go= docs/a.md",
            "chmod u+rw-x docs/a.md",
            "chmod 00644 docs/a.md",
        ]
        for cmd in controls:
            for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash")):
                with self.subTest(harness=h, tool=tool, cmd=cmd):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")


@unittest.skipUnless(BASH, "bash is required to run the installed hook wrappers")
class InstalledHooksH46(unittest.TestCase):
    def setUp(self):
        self.p = Project(git_init=False)
        self.addCleanup(self.p.close)
        for h in ("claude", "codex", "antigravity"):
            test_adapters.install_adapter(self.p, h)
        (self.p.hg / "scopes" / "docs.txt").write_text("docs/**\nREADME.md\n", encoding="utf-8")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\nREADME.md\n", encoding="utf-8")
        self.p.write(".git/HEAD", "ref: refs/heads/work/docs\n")

    def _payload(self, h: str, cmd: str, tool: str = "PowerShell") -> dict:
        if h in ("claude", "codex"):
            return {"session_id": "s1", "cwd": self.p.root, "hook_event_name": "PreToolUse",
                    "tool_name": tool, "tool_input": {"command": cmd}}
        return {"conversationId": "c1", "workspacePaths": [self.p.root], "cwd": self.p.root,
                "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": self.p.root}}}

    def test_installed_wrappers_enforce_h46_r2_items_1_to_3(self):
        flat20 = "+".join(f"({i})" for i in range(20)) + "+(Remove-Item .env)"
        checks = [
            ("Write-Output (Remove-Item docs/a.md -Force) (Remove-Item .env -Force)", "deny", "secret-file"),
            ("if ((Remove-Item docs/a.md -Force) -or (Remove-Item .env -Force)) { 1 }", "deny", "secret-file"),
            (flat20, "deny", "secret-file"),
            ("$x = Remove-Item .env", "deny", "secret-file"),
            ("$x = (Remove-Item .env)", "deny", "secret-file"),
            ("$x=(Remove-Item .env)", "deny", "secret-file"),
            ("$null = Remove-Item .env", "deny", "secret-file"),
            ("./build.ps1 (Remove-Item .env)", "deny", "secret-file"),
            ("$x = Get-Date", "allow", ""),
            ("./install docs", "allow", ""),
        ]
        for cmd, want_dec, want_rule in checks:
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(harness=h, tool=tool, cmd=cmd):
                    out, proc = test_adapters.call(self.p, h, "pre-tool", self._payload(h, cmd, tool))
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    d, rule = test_adapters.decision(h, out)
                    self.assertEqual((d, rule), (want_dec, want_rule), f"{out}")

    def test_installed_wrappers_enforce_h46_r3_items_1_2_and_5a(self):
        long_stmts = "".join(f"echo {i}; " for i in range(300)) + "if true; then vercel; fi"
        scoped_checks = [
            (long_stmts, "Bash", "deny", "vercel-default"),
            ("$x=git push", "PowerShell", "deny", "git-push"),
            ("$null=git push", "PowerShell", "deny", "git-push"),
            ("$x+=git push", "PowerShell", "deny", "git-push"),
            ("[string]$x=git push", "PowerShell", "deny", "git-push"),
            ("$x=npm publish", "PowerShell", "deny", "npm-publish"),
            ("$x=vercel", "PowerShell", "deny", "vercel-default"),
            ("$x = vercel", "PowerShell", "deny", "vercel-default"),
            ("$env:X='git push'", "PowerShell", "allow", ""),
        ]
        for cmd, tool, want_dec, want_rule in scoped_checks:
            for h in ("claude", "codex", "antigravity"):
                with self.subTest(mode="scoped", harness=h, cmd=cmd[:40]):
                    out, proc = test_adapters.call(self.p, h, "pre-tool", self._payload(h, cmd, tool))
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    d, rule = test_adapters.decision(h, out)
                    self.assertEqual((d, rule), (want_dec, want_rule), f"{out}")

        # Item 2: locked worktree chmod enforcement through installed wrappers
        (self.p.hg / "scope-active.txt").unlink()
        locked_checks = [
            "/bin/chmod 644 docs/a.md",
            r"\chmod 644 docs/a.md",
            "'chmod' 644 docs/a.md",
            "chmod.exe 644 docs/a.md",
            "if true; then /bin/chmod 644 docs/a.md; fi",
        ]
        for cmd in locked_checks:
            for h in ("claude", "codex", "antigravity"):
                with self.subTest(mode="locked", harness=h, cmd=cmd):
                    out, proc = test_adapters.call(self.p, h, "pre-tool", self._payload(h, cmd, "Bash"))
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    d, rule = test_adapters.decision(h, out)
                    self.assertEqual((d, rule), ("deny", "locked-file-mutation"), f"{out}")


if __name__ == "__main__":
    unittest.main()
