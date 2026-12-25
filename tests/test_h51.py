"""H51 regressions: stop false command-rule hits on literal search patterns.

Covers grep, egrep, fgrep, rg, git grep, and Select-String across bash,
powershell, and unknown dialects, all three harnesses, harmless pipes,
redirections, globs, Kos Minar project rules, and linear timing near MAX_INPUT.
"""

from __future__ import annotations

import os
import time
import unittest

from helpers import BASH, CORE, Project
import test_adapters
from hallgoose import engine, harness, selftest
from hallgoose.shell import lexer

KM_RULES = (
    "km-supabase-cli  (?i)(^|[;&|\\s])supabase\\s+(link|login|db|functions|secrets|projects|orgs|branches|migration|storage|sso|domains|backups|inspect|snippets|postgres-config|network-restrictions|ssl-enforcement)  => Supabase CLI changes are human-only.\n"
    "km-eas  (?i)(^|[;&|\\s])eas\\s+(build|submit|update|credentials|secret|env|channel|branch|device|metadata|webhook|project|init|deploy|workflow)  => EAS CLI changes are human-only.\n"
)


class H51SearchPatternMasking(unittest.TestCase):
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

    def _all_contexts(self):
        return (
            ("claude", "Bash"),
            ("claude", "PowerShell"),
            ("codex", "Bash"),
            ("antigravity", "run_command"),
        )

    def test_reported_and_ordinary_search_commands_allowed_all_dialects(self):
        cmds = [
            "grep -n 'git push' docs/configuration.md",
            "rg 'vercel deploy' docs",
            "grep -rn 'gh pr merge' docs",
            "grep -rn 'gh pr merge' docs | head",
            "grep -rn 'git push' docs 2>/dev/null | head -20",
            "grep -rn 'git push' docs 2>&1 | tail -n 10",
            "grep -n 'git push' docs/*.md",
            "rg 'vercel deploy' docs/*.md | wc -l",
            "rg -n 'git push' docs | sort -u | uniq -c | head -20",
            "grep -n 'git push' docs/a.md | cut -f 1 | cat",
            "grep -rn 'git push' docs | grep -v 'example'",
            "egrep 'git push|vercel deploy' docs/a.md",
            "fgrep 'gh pr merge' docs/a.md",
            "git grep 'git push' docs/",
            "git grep -n -e 'git push' -e 'vercel deploy' -- docs/",
            "grep -e 'git push' -e 'gh pr merge' docs/a.md",
            "grep --regexp='git push' docs/a.md",
            "rg --regexp 'vercel deploy' -g '*.md' -t md docs",
            'rg -n "vercel deploy" docs',
            'rg -n "git push \\n" docs',
            "Select-String -Pattern 'git push' -Path docs/configuration.md",
            "Select-String -Pattern 'gh pr merge' -Path docs/a.md",
            "Select-String -SimpleMatch 'vercel deploy' docs/a.md",
            "grep -n 'git push' docs/a.md > /tmp/out.txt",
            "grep -n 'git push' docs/a.md; echo $(date)",
            "git -C . grep 'gh pr merge' docs | head",
        ]
        for cmd in cmds:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

    def test_locked_worktree_and_human_commit_mode_allow_searches(self):
        # Locked worktree (no active scope): search for git add/commit/rm allowed; real commands denied.
        for cmd in (
            'grep -n " git add" docs/a.md',
            "grep -n 'git commit' docs/a.md",
            'grep -n " git rm" docs/a.md',
            "rg 'git push' docs | head -20",
        ):
            for h, tool in self._all_contexts():
                with self.subTest(locked=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, scope="-", h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

        for cmd in (
            "grep -n 'git add' docs/a.md && git add docs/a.md",
            "grep -n 'git commit' docs/a.md && git commit -m 'docs: x'",
        ):
            v = self._decide(cmd, scope="-", h="claude", tool="Bash")
            self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")

        # commits.mode = "human" in config.toml: search for 'git commit' allowed, real git commit denied.
        cfg = self.fx.hg / "config.toml"
        old_cfg = cfg.read_text(encoding="utf-8")
        cfg.write_text(old_cfg.replace('mode = "agent"', 'mode = "human"', 1), encoding="utf-8")
        try:
            for cmd in (
                "grep -n 'git commit' docs/a.md",
                "rg 'git commit' docs",
                "git grep 'git commit' docs/",
                "Select-String -Pattern 'git commit' -Path docs/a.md",
            ):
                for h, tool in self._all_contexts():
                    with self.subTest(human_commit_allow=cmd, harness=h, tool=tool):
                        v = self._decide(cmd, h=h, tool=tool)
                        self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")
            v_real = self._decide("git commit -m 'docs: x'", h="claude", tool="Bash")
            self.assertEqual((v_real.decision, v_real.rule), ("deny", "commit-human-only"), v_real.to_json())
        finally:
            cfg.write_text(old_cfg, encoding="utf-8")

    def test_dangerous_pipes_and_pipe_filter_abuse_stay_denied(self):
        cmds = [
            "grep -n 'git push' docs/a.md | bash",
            "grep -n 'git push' docs/a.md | sh",
            "grep -n 'git push' docs/a.md | xargs sh -c",
            "grep -rn 'git push' docs | head -20 | sh",
            "grep -rn 'gh pr merge' docs | head -20 | bash",
            "grep -n 'git push' docs/a.md | sort -o /tmp/out",
            "grep -n 'git push' docs/a.md | sort -T /tmp",
            "grep -n 'git push' docs/a.md | sort -ro /tmp/out",
            "grep -n 'git push' docs/a.md | head docs/a.md",
            "grep -n 'git push' docs/a.md | cat docs/a.md",
            "rg 'vercel deploy' docs | bash",
            ("grep -n 'git push' docs/a.md | xargs echo", "git-push"),
        ]
        for entry in cmds:
            if isinstance(entry, tuple):
                cmd, want_rule = entry
            else:
                cmd, want_rule = entry, None
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")
                    if want_rule is not None:
                        self.assertEqual(v.rule, want_rule, f"{cmd!r} -> {v.to_json()}")

    def test_substitutions_escapes_stops_and_real_commands_stay_denied(self):
        cmds = [
            "$(grep -n 'git push' docs/a.md)",
            "`grep -n 'git push' docs/a.md`",
            'grep -n "$(git push)" docs/a.md',
            'rg "`vercel deploy`" docs',
            'grep -n "a $FOO git push" docs/a.md',
            'Select-String -Pattern "$(git push)" -Path docs/a.md',
            'grep -n "git push \\"x\\"" docs/a.md',
            'grep -n "git push \\\\" docs/a.md',
            "grep -n 'git push' docs/a.md < /dev/null",
            "echo \u201chi\u201d; grep -n 'git push' docs/a.md",
            "echo --%; grep -n 'git push' docs/a.md",
            "grep -n 'git push' docs/a.md && git push",
            "grep -n 'git push' docs/a.md; vercel deploy",
            "grep -n 'git push' docs/a.md || gh pr merge 1",
            "grep -n 'git push' docs/a.md\ngit push",
            "Select-String -Pattern 'git push' -Path docs/a.md; git push",
            "grep -n 'git push' docs/a.md && echo $(git push)",
        ]
        for cmd in cmds:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")

    def test_program_running_options_per_tool_options_globs_and_dashes_stay_denied(self):
        cmds = [
            "rg --pre sh 'vercel deploy' docs",
            "rg --pre=sh 'vercel deploy' docs",
            "rg --pre-glob '*.md' 'vercel deploy' docs",
            "rg --hostname-bin sh 'vercel deploy' docs",
            "rg -z 'vercel deploy' docs",
            "rg --search-zip 'vercel deploy' docs",
            "rg -r 'vercel deploy' 'foo' docs",
            "rg -E 'vercel deploy' 'foo' docs",
            "git grep -O sh 'git push'",
            "git grep --open-files-in-pager=sh 'git push'",
            "git grep --textconv 'git push'",
            "grep -f 'git push' docs/a.md",
            "grep -n 'safe' 'git push'",
            "grep --unknown-flag 'git push' docs/a.md",
            "grep -n 'git push' *",
            "rg 'vercel deploy' *.md",
            "grep -n '-e' 'git push' docs/a.md",
            "grep -n -- '-x git push' docs/a.md",
            "grep -n -- -v 'git push' docs/a.md",
            "rg '--pre' sh 'vercel deploy' docs",
            "bash -c 'git push'",
            "sh -c 'gh pr merge 1'",
            "eval 'vercel deploy'",
            "git 'push'",
            # Known limits stay denied
            "if true; then grep -n 'git push' docs/a.md; fi",
            "A=1 grep -n 'git push' docs/a.md",
            "env grep -n 'git push' docs/a.md",
            "grep -n 'git push' $FILE",
            "sls -Pattern 'git push' -Path docs/a.md",
        ]
        for cmd in cmds:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")

    def test_redirections_and_protected_targets_stay_checked_on_unmodified_command(self):
        cases = [
            ("grep -n 'git push' docs/a.md > AGENTS.md", "guard-file"),
            ("grep -n 'git push' docs/a.md > .env", "secret-file"),
            ("grep -n 'git push' docs/a.md > docs/out.md", "shell-redirect"),
            ("rg 'vercel deploy' docs 2> AGENTS.md", "guard-file"),
            ("Select-String -Pattern 'git push' -Path docs/a.md > AGENTS.md", "guard-file"),
        ]
        for cmd, want_rule in cases:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_kos_minar_project_rules_allow_searches_and_deny_real_cli(self):
        deny_file = self.fx.hg / "deny-commands.txt"
        deny_file.write_text(deny_file.read_text(encoding="utf-8") + "\n" + KM_RULES, encoding="utf-8")

        must_allow = [
            "grep -niE 'r2|supabase storage|s3' db/migrations/0001_init.sql docs/TECHNICAL_SPEC.md",
            'grep -rn "supabase db" docs 2>/dev/null | head -20',
            "grep -n 'eas build' deploy/staging/runbook.md",
            "rg -n 'eas update|eas build' docs | head",
        ]
        for cmd in must_allow:
            for h, tool in self._all_contexts():
                with self.subTest(allow=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

        must_deny = [
            ("supabase db push", ("km-supabase-cli", "cli-deploy")),
            ("npx eas build --platform android", ("km-eas",)),
            ("grep 'eas build' docs/a.md | sh", ("km-eas",)),
            ("grep 'supabase db' docs/a.md; supabase storage ls", ("km-supabase-cli",)),
            ("rg --pre 'supabase db' x docs", ("km-supabase-cli",)),
        ]
        for cmd, want_rules in must_deny:
            for h, tool in self._all_contexts():
                with self.subTest(deny=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")
                    self.assertIn(v.rule, want_rules, f"{cmd!r} -> {v.to_json()}")

    def test_r1_review_block_and_warn_regressions_denied(self):
        # BLOCK-1: trailing characters after a closing quote split in PowerShell
        # BLOCK-2: non-ASCII / control whitespace splits PowerShell tokens
        # BLOCK-3: empty-quote prefix before leading glob (''*)
        # BLOCK-4: pipe-filter standalone numeric filenames (uniq 1 2, cat 123, etc.)
        # BLOCK-5: positional before -e / -f / -Pattern must not mask the positional file
        # WARN-1: trailing empty quotes on boolean options (-n'', --line-number'')
        # WARN-2: line continuations joined by gitnorm before searchmask
        cases = [
            ("rg 'vercel deploy '--pre=bash docs", "cli-deploy"),
            ('rg \'vercel deploy \'"--pre=bash" docs', "cli-deploy"),
            ("rg 'a'--pre=sh -e 'git push' docs", "git-push"),
            ("rg 'a'--hostname-bin=sh -e 'vercel deploy' docs", "cli-deploy"),
            ("rg 'vercel deploy '-z docs", "cli-deploy"),
            ("git grep 'git push'-Osh", "git-push"),
            ("git grep 'git push'--open-files-in-pager=sh", "git-push"),
            ("git grep 'git push'--textconv", "git-push"),
            ("grep -n 'git push'*", "git-push"),
            ("rg 'vercel deploy'\x0c--pre=bash\x0cdocs", "cli-deploy"),
            ("rg 'vercel deploy'\u00a0--pre=bash\u00a0docs", "cli-deploy"),
            ("git grep 'git push'\x0b-Osh", "git-push"),
            ("grep -n foo\u00a0gh\u00a0pr\u00a0merge", "gh-human-only"),
            ("grep -n 'git push' ''*", "git-push"),
            ("rg 'vercel deploy' ''*.md", "cli-deploy"),
            ('rg \'vercel deploy\' ""?', "cli-deploy"),
            ("grep -n 'git push' docs/a.md | uniq 1 2", "git-push"),
            ("grep -n 'git push' docs/a.md | uniq -c 1 2", "git-push"),
            ("grep -n 'git push' docs/a.md | cat 123", "git-push"),
            ("grep -n 'git push' docs/a.md | wc 123", "git-push"),
            ("grep -n 'git push' docs/a.md | sort 123", "git-push"),
            ("grep -n 'git push' docs/a.md | head -n 5 123", "git-push"),
            ("grep 'git push' -e 'foo' docs/a.md", "git-push"),
            ("grep 'git push' -f /dev/null docs/a.md", "git-push"),
            ("rg 'vercel deploy' -e 'foo' docs", "cli-deploy"),
            ("rg 'vercel deploy' -f /dev/null docs", "cli-deploy"),
            ("Select-String 'git push' -Pattern 'foo'", "git-push"),
            ("git grep 'git push' -e 'foo'", "git-push"),
            ("git grep 'git push' -f /dev/null", "git-push"),
            ("grep -n'' 'git push' docs/a.md", "git-push"),
            ("grep --line-number'' 'git push' docs/a.md", "git-push"),
            ("grep -n 'git push\\\n' docs/a.md", "git-push"),
            ("grep -n 'git push`\n' docs/a.md", "git-push"),
            ("grep -n \\\ngit push", "git-push"),
            ("grep -n `\ngit push", None),
        ]
        for cmd, want_rule in cases:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")
                    if want_rule is not None:
                        self.assertEqual(v.rule, want_rule, f"{cmd!r} -> {v.to_json()}")

        # Locked worktree check for pipe-filter numeric output file
        v_lock = self._decide("grep -n 'git push' docs/a.md | uniq 1 2", scope="-", h="claude", tool="Bash")
        self.assertEqual((v_lock.decision, v_lock.rule), ("deny", "git-push"), v_lock.to_json())

        # Valid pipe-filter options with numeric arguments stay allowed
        for ok_pipe in (
            "grep -n 'git push' docs/a.md | head -20",
            "grep -n 'git push' docs/a.md | head -n 20",
            "grep -n 'git push' docs/a.md | tail -n +5",
            "grep -n 'git push' docs/a.md | uniq -f 1",
            "grep -n 'git push' docs/a.md | cut -f 1",
            "grep -n 'git push' docs/a.md | sort -k 1",
        ):
            for h, tool in self._all_contexts():
                with self.subTest(ok_pipe=ok_pipe, harness=h, tool=tool):
                    v = self._decide(ok_pipe, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{ok_pipe!r} -> {v.to_json()}")

    def test_r2_review_star_redir_unicode_dash_backtick_and_val_dash_denied(self):
        # R2-BLOCK-1: *> / *>> / *>&1 swallows Bash leading glob *
        # R2-BLOCK-2: PowerShell Unicode parameter dashes (\u2013, \u2014, \u2015)
        # R2-WARN-1: backtick stripped by gitnorm before searchmask
        # R2-WARN-2: non-pattern value options accepting unquoted dash-prefixed tokens
        cases = [
            ("rg 'vercel deploy' *>&1", "cli-deploy"),
            ("rg 'vercel deploy' *>/tmp/out", "cli-deploy"),
            ("rg 'vercel deploy' *>>/tmp/out", "cli-deploy"),
            ("grep -n 'git push' *>/tmp/out", "git-push"),
            ("grep -n 'git push' *>|/tmp/out", "git-push"),
            ("git grep 'git push' *>/tmp/out", "git-push"),
            ("Select-String 'git push' \u2013Pattern foo", "git-push"),
            ("Select-String 'git push' \u2014Pattern foo", "git-push"),
            ("Select-String 'git push' \u2015Pattern foo", "git-push"),
            ("Select-String 'git push' \u2015Patt foo", "git-push"),
            ("Select-String -Pattern 'git push' \u2013OutVariable x", "git-push"),
            ("git `-p grep 'git push' docs/a.md", None),
            ("git `-C . grep 'git push' docs/a.md", None),
            ("rg -A --pre=bash 'vercel deploy' docs", "cli-deploy"),
            ("git grep -A -Osh 'git push'", "git-push"),
            ("Select-String -Path -Pattern 'git push'", "git-push"),
            ("grep -A -f 'git push' docs/a.md", "git-push"),
        ]
        for cmd, want_rule in cases:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")
                    if want_rule is not None:
                        self.assertEqual(v.rule, want_rule, f"{cmd!r} -> {v.to_json()}")

    def test_r3_review_ps_comma_and_leading_rbracket_denied(self):
        # R3-BLOCK-1: PowerShell comma ',' operator injects options or shifts -Path
        # R3-BLOCK-2: PowerShell leading ']' token-splitting injects options or leading glob
        cases = [
            ("rg 'vercel deploy' ,--pre=sh docs", "cli-deploy"),
            ("rg 'vercel deploy' ,'--pre=sh' docs", "cli-deploy"),
            ("rg 'vercel deploy' ,--hostname-bin=sh docs", "cli-deploy"),
            ("rg 'vercel deploy' ,-z docs", "cli-deploy"),
            ("git grep -A 1 ,-Osh -e 'git push' docs/a.md", "git-push"),
            ("git grep -A 1 ,--open-files-in-pager=sh -e 'git push' docs/a.md", "git-push"),
            ("git grep -A 1 ,--textconv -e 'git push' docs/a.md", "git-push"),
            ("grep -n 'git push' ,-f docs/a.md", "git-push"),
            ("Select-String -Path a.txt, 'git push' foo", "git-push"),
            ("Select-String -InputObject a, 'git push' foo", "git-push"),
            ("rg 'vercel deploy' ]--pre=sh docs", "cli-deploy"),
            ("rg 'vercel deploy' ]'--pre=sh' docs", "cli-deploy"),
            ("rg 'vercel deploy' ]--hostname-bin=sh docs", "cli-deploy"),
            ("rg 'vercel deploy' ]-z docs", "cli-deploy"),
            ("rg 'vercel deploy' ]* docs", "cli-deploy"),
            ("grep -n 'git push' docs/a.md ]-f", "git-push"),
            ("grep -n 'git push' docs/a.md ]*", "git-push"),
            ("Select-String -Pattern 'git push' docs/a.md ]-OutVariable ov", "git-push"),
        ]
        for cmd, want_rule in cases:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Quoted commas and mid-word ']' (e.g. docs/a[0].md) stay allowed
        for ok_cmd in (
            "grep -n 'git push, vercel deploy' docs/a.md",
            "grep -n 'git push' docs/a[0].md",
        ):
            for h, tool in self._all_contexts():
                with self.subTest(ok_cmd=ok_cmd, harness=h, tool=tool):
                    v = self._decide(ok_cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{ok_cmd!r} -> {v.to_json()}")

    def test_r4_review_mixed_unquoted_prefix_quote_denied(self):
        # R4-BLOCK-1: PowerShell dot-quote splitting (.'...', -g.'...', -e.'...', 2>.'...')
        from hallgoose.shell import searchmask

        cases = [
            ("rg 'vercel deploy' .'--pre=sh' docs", "cli-deploy"),
            ('rg \'vercel deploy\' ."--pre=sh" docs', "cli-deploy"),
            ("rg -g .'--pre=sh' 'vercel deploy' docs", "cli-deploy"),
            ("rg -g.'--pre=sh' 'vercel deploy' docs", "cli-deploy"),
            ('rg -g."--pre=sh" \'vercel deploy\' docs', "cli-deploy"),
            ("rg -e.'--pre=sh' -e 'vercel deploy' docs", "cli-deploy"),
            ("rg 'vercel deploy' .'--hostname-bin=sh' docs", "cli-deploy"),
            ("rg 'vercel deploy' .'-z' docs", "cli-deploy"),
            ("rg 'vercel deploy' .'*' docs", "cli-deploy"),
            ("git grep -e .'-Osh' -e 'git push' docs/a.md", "git-push"),
            ("git grep -e .'--open-files-in-pager=sh' -e 'git push' docs/a.md", "git-push"),
            ("git grep -e .'--textconv' -e 'git push' docs/a.md", "git-push"),
            ("git grep -e.'-Osh' -e 'git push' docs/a.md", "git-push"),
            ("git grep -e.'--open-files-in-pager=sh' -e 'git push' docs/a.md", "git-push"),
            ("grep -n 'git push' .'-f' docs/a.md", "git-push"),
            ("grep -e.'-f' -e 'git push' docs/a.md", "git-push"),
            ("Select-String -Path .'foo' 'git push'", "git-push"),
        ]
        for cmd, want_rule in cases:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Redirection target with mixed unquoted-prefix + quote must never mask the pattern
        redir_cmd = "rg 'vercel deploy' 2>.'--pre=sh' docs"
        self.assertEqual(searchmask.mask(redir_cmd), redir_cmd)

        # Attached option values immediately followed by a quote remain allowed
        for ok_cmd in (
            "grep -e'git push' docs/a.md",
            "grep -ne'git push' docs/a.md",
            "grep --regexp='git push' docs/a.md",
            "rg -g'*.md' 'vercel deploy' docs",
        ):
            for h, tool in self._all_contexts():
                with self.subTest(ok_cmd=ok_cmd, harness=h, tool=tool):
                    v = self._decide(ok_cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{ok_cmd!r} -> {v.to_json()}")

    def test_r5_review_ps_singlequote_commandline_argv_injection_denied(self):
        # R5-BLOCK-1: PowerShell 5.1 CommandLineToArgvW bug via embedded '"' or trailing '\' inside '...'
        cases = [
            ('rg \'vercel deploy" --pre=sh "\' docs', "cli-deploy"),
            ('rg \'vercel deploy" --pre=sh\' docs', "cli-deploy"),
            ('rg -e \'vercel deploy" --pre=sh "\' docs', "cli-deploy"),
            ('rg --regexp=\' vercel deploy" --pre=sh "\' docs', "cli-deploy"),
            ('rg -g \'a b" --pre=sh "\' \'vercel deploy\' docs', "cli-deploy"),
            ('rg \'vercel deploy\' \'a b" --pre=sh "\' docs', "cli-deploy"),
            ('rg \'vercel deploy\' \'a"\' \'b --pre=sh\' docs', "cli-deploy"),
            ('rg \'vercel deploy" --hostname-bin=sh "\' docs', "cli-deploy"),
            ('rg \'vercel deploy" -z "\' docs', "cli-deploy"),
            ('git grep -e \'git push" -Osh\' -e \'MASK\' docs/a.md', "git-push"),
            ('git grep -e \'git push" --open-files-in-pager=sh\' -e \'MASK\' docs/a.md', "git-push"),
            ('git grep -e \'a"\' \'b -Osh\' -e \'git push\' docs/a.md', "git-push"),
            ('grep -n \'git push" -f /etc/passwd "\' docs/a.md', "git-push"),
            ("rg 'vercel deploy \\' ' --pre=sh ' docs", "cli-deploy"),
            ("rg -g 'a \\' ' --pre=sh ' -e 'vercel deploy' docs", "cli-deploy"),
            ("rg 'vercel deploy' 'a \\' ' --pre=sh ' docs", "cli-deploy"),
            ("git grep -e 'git push \\' ' -Osh -e MASK docs/a.md'", "git-push"),
            ("grep -n 'git push \\' ' -f /etc/passwd ' docs/a.md", "git-push"),
        ]
        for cmd, want_rule in cases:
            for h, tool in self._all_contexts():
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Mid-string regex backslashes inside single quotes remain allowed
        for ok_cmd in (
            r"rg 'git push\b' docs",
            r"grep -E 'git\s+push' docs/a.md",
        ):
            for h, tool in self._all_contexts():
                with self.subTest(ok_cmd=ok_cmd, harness=h, tool=tool):
                    v = self._decide(ok_cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{ok_cmd!r} -> {v.to_json()}")

    def test_h51_r2_upstream_pipes_cut_ranges_and_git_grep_r(self):
        # All 8 everyday commands requested in H51 R2 must be allowed across all 3 dialects
        must_allow = [
            "cat docs/a.md | grep -n 'git push'",
            "git log --oneline -50 | grep 'git push' | head",
            "ls docs | grep 'git push'",
            "Get-Content docs/a.md | Select-String 'git push'",
            "pnpm test 2>&1 | grep -E 'git push|x'",
            "grep -rn 'git push' docs | cut -c1-200",
            "grep -rn 'git push' docs | cut -d: -f1 | sort -u",
            "git grep -rn 'git push'",
            "grep -rn 'git push' docs | cut -c5-",
            "grep -rn 'git push' docs | cut -b1-20",
            "grep -rn 'git push' docs | cut -d/ -f1",
            "grep -rn 'git push' docs | cut -d= -f1",
            "grep -rn 'git push' docs | cut -d. -f1",
            "grep -rn 'git push' docs | cut -d_ -f1",
            "grep -rn 'git push' docs | cut -s -f 1",
            "grep -rn 'git push' docs | cut -s -d: -f1",
            "grep -rn 'git push' docs | cut -c 1-200",
            "grep -rn 'git push' docs | cut -d : -f 1",
        ]
        for cmd in must_allow:
            for h, tool in self._all_contexts():
                with self.subTest(allow=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

        # Must stay denied across all 3 dialects
        must_deny = [
            ("cat a.md | grep 'git push' | sh", "git-push"),
            ("grep 'git push' a.md | cut -c1-9 | sh", "git-push"),
            ("vercel deploy | grep x", "cli-deploy"),
            ("Get-Content a.md | Select-String 'git push' | iex", None),
            ("grep 'git push' a.md | uniq 1 2", "git-push"),
            ("grep -rn 'git push' docs | cut -f1,2", "git-push"),
            ("grep -rn 'git push' docs | cut -d':' -f1", "git-push"),
            ("grep -rn 'git push' docs | cut -d", "git-push"),
            ("grep -rn 'git push' docs | cut -sd: -f1", "git-push"),
            ("grep -rn 'git push' docs | cut -c1-200 docs/a.md", "git-push"),
            ("git push | grep 'vercel deploy'", "git-push"),
            # Known limits stay denied
            ("grep -n 'git push' docs/a.md | awk '{print $1}'", "git-push"),
            ("grep -n 'git push' docs/a.md | sed 's/a/b/'", "git-push"),
            ("Select-String 'git push' docs/a.md | Select-Object -First 5", "git-push"),
            ("find docs | xargs grep 'git push'", "git-push"),
            ('grep -n "git push$" docs/a.md', "git-push"),
        ]
        for cmd, want_rule in must_deny:
            for h, tool in self._all_contexts():
                with self.subTest(deny=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")
                    if want_rule is not None:
                        self.assertEqual(v.rule, want_rule, f"{cmd!r} -> {v.to_json()}")

    def test_searchmask_linear_timing_near_max_input(self):
        from hallgoose.shell import searchmask

        shapes = [
            f"grep -n '{'a' * (lexer.MAX_INPUT - 100)}' docs/a.md",
            "grep " + ("-n " * 20_000) + "'git push' docs/a.md",
            "grep -n 'git push' docs/a.md" + (" | head -20" * 5_000),
            "grep " + ("-e a " * 10_000) + "docs/a.md",
        ]
        for cmd in shapes:
            t0 = time.monotonic()
            masked = searchmask.mask(cmd)
            elapsed = time.monotonic() - t0
            self.assertNotEqual(masked, cmd)
            self.assertLess(elapsed, 1.0, f"searchmask took {elapsed:.3f}s on {len(cmd)} chars")


@unittest.skipUnless(BASH, "bash is required to run the installed hook wrappers")
class InstalledHooksH51(unittest.TestCase):
    def setUp(self):
        self.p = Project(git_init=False)
        self.addCleanup(self.p.close)
        for h in ("claude", "codex", "antigravity"):
            test_adapters.install_adapter(self.p, h)
        (self.p.hg / "scopes" / "docs.txt").write_text("docs/**\nREADME.md\n", encoding="utf-8")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\nREADME.md\n", encoding="utf-8")
        self.p.write(".git/HEAD", "ref: refs/heads/work/docs\n")
        deny_file = self.p.hg / "deny-commands.txt"
        deny_file.write_text(deny_file.read_text(encoding="utf-8") + "\n" + KM_RULES, encoding="utf-8")

    def _payload(self, h: str, cmd: str, tool: str = "Bash") -> dict:
        if h in ("claude", "codex"):
            h_tool = "Bash" if h == "codex" else tool
            return {"session_id": "s1", "cwd": self.p.root, "hook_event_name": "PreToolUse",
                    "tool_name": h_tool, "tool_input": {"command": cmd}}
        return {"conversationId": "c1", "workspacePaths": [self.p.root], "cwd": self.p.root,
                "toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": cmd, "Cwd": self.p.root}}}

    def test_installed_wrappers_enforce_h51(self):
        checks = [
            ("grep -n 'git push' docs/configuration.md", "Bash", "allow", ""),
            ("rg 'vercel deploy' docs", "Bash", "allow", ""),
            ("grep -rn 'gh pr merge' docs", "Bash", "allow", ""),
            ("grep -rn 'gh pr merge' docs | head", "Bash", "allow", ""),
            ('grep -rn "supabase db" docs 2>/dev/null | head -20', "Bash", "allow", ""),
            ("rg -n 'eas update|eas build' docs | head", "Bash", "allow", ""),
            ("Select-String -Pattern 'git push' -Path docs/configuration.md", "PowerShell", "allow", ""),
            ("grep -n 'git push' docs/a.md | bash", "Bash", "deny", "git-push"),
            ("grep -rn 'git push' docs | head -20 | sh", "Bash", "deny", "git-push"),
            ("grep -n 'git push' docs/a.md && git push", "Bash", "deny", "git-push"),
            ('grep -n "$(git push)" docs/a.md', "Bash", "deny", "git-push"),
            ("rg --pre sh 'vercel deploy' docs", "Bash", "deny", "cli-deploy"),
            ("git grep -O sh 'git push'", "Bash", "deny", "git-push"),
            ("grep -n 'git push' docs/a.md > AGENTS.md", "Bash", "deny", "guard-file"),
            ("grep 'eas build' docs/a.md | sh", "Bash", "deny", "km-eas"),
            ("rg --pre 'supabase db' x docs", "Bash", "deny", "km-supabase-cli"),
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
