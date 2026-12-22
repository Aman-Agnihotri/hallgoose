"""Exercise real hook inputs without running any of the supplied commands."""

import unittest

from helpers import CORE
from hallgoose import harness, selftest
from hallgoose.engine import decide
from hallgoose.shell import gitnorm, pswrite, tokens


class Messages(unittest.TestCase):
    def setUp(self):
        self.fx = selftest.Fixture(CORE / "hallgoose")
        self.addCleanup(self.fx.close)
        self.fx.set("standard", "docs")

    def check(self, command, expected="", tool="Bash"):
        payload = {"tool_name": tool, "tool_input": {"command": command}, "cwd": self.fx.root}
        v = decide(harness.claude_request(payload, {}))
        self.assertEqual((v.decision, v.rule), ("deny" if expected else "allow", expected), command)
        return v.reason

    def test_shared_cases_through_claude_shell_tools(self):
        cases = selftest.load_cases(CORE / "hallgoose/tests/policy-cases.tsv")
        for c in cases:
            if c.id.startswith("h37-"):
                tool = "PowerShell" if c.id.startswith("h37-ps-") else "Bash"
                with self.subTest(case=c.id, tool=tool):
                    self.fx.set(c.mode, c.scope)
                    self.check(selftest.make_request(c, self.fx.root)["command"], "" if c.rule == "-" else c.rule, tool)

    def test_ambiguous_here_string_in_every_scanner(self):
        for nl in ("\n", "\r\n"):
            cmd = f"echo @'{nl}' > .env ; git commit -F file ; echo '{nl}'@"
            with self.subTest(newline=repr(nl)):
                self.assertIsNone(tokens.literal_block(cmd, cmd.index("@")))
                self.assertFalse(gitnorm.quoted_positions(cmd)[cmd.index("git")])
                self.assertEqual(tokens.redirect_targets(cmd), [".env"])
                self.assertIn("commit", tokens.shell_words(cmd))
                groups = list(tokens.invocations(cmd))
                self.assertEqual([v for v, _ in groups[1]], ["git", "commit", "-F", "file"])
                self.assertIn(("WORD", "git"), pswrite.tokenize_stmts(cmd)[1])
                self.check(cmd, "commit-message-source")

    def test_block_values_cannot_terminate_write_checks(self):
        for value in (";", "|", "&&", ">", "2>", "&1", "&name"):
            for block in (f"@'\n{value}\n'@", f'"$(cat <<\'EOF\'\n{value}\nEOF\n)"'):
                with self.subTest(block=block):
                    self.check("echo data > " + block, "shell-redirect")
                    self.check(f"echo data | tee {block} .env", "secret-file")
                    self.check(f"sed -i {block} .env", "secret-file")
        self.check("echo data > @'\n.env\n'@", "shell-redirect")

    def test_joined_blocks_are_unverified_message_sources(self):
        for nl in ("\n", "\r\n"):
            for suffix in ("\\", "\\\\", "`"):
                for body in ("text" + suffix, "one" + suffix + nl + "two"):
                    for tool, block in (
                        ("Bash", nl.join(['"$(cat <<\'EOF\'', body, "EOF", ')"'])),
                        ("PowerShell", nl.join(["@'", body, "'@"])),
                    ):
                        with self.subTest(tool=tool, block=block):
                            self.check("git commit -m " + block, "commit-message-source", tool)
                            self.check("gh pr create --body " + block, "commit-message-source", tool)

    def test_fallback_quotes_do_not_hide_message_commands(self):
        for nl in ("\n", "\r\n"):
            for tail in ("\\", "\\\\", "`", ""):
                block = nl.join(["$(cat <<'END'", 'a "' + tail, "END", ')"'])
                for prefix in ("prefix ", ""):
                    for action in ("git commit -F file", "git commit -m 'Co-Authored-By: X'",
                                   "gh pr new -F file", "gh pr -R o/r edit 2 -F file"):
                        cmd = 'echo "' + prefix + block + ' ; ' + action + ' ; echo "prefix ' + block
                        with self.subTest(command=cmd):
                            verdict = decide(harness.claude_request(
                                {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": self.fx.root}, {}))
                            self.assertTrue(verdict.denied)
                            self.assertIn(verdict.rule, {"commit-message-source", "attribution"})

    def test_ordinary_multiline_data_and_proven_blocks(self):
        self.check("echo 'ok'\ngit commit -m 'explain git commit -F'")
        self.check("git commit -m \"$(cat <<'EOF'\ngit commit -F example\nEOF\n)\"")
        self.check("git commit -m 'Examples\ngit commit -F file\ngh pr edit 1 -F file'")
        self.check("# it's\ngit 'commit' -F file\n# it's", "commit-message-source")
        self.check("# it's\ngh pr -R o/r 'merge' 4\n# it's", "gh-human-only")
        self.check("echo 'first\nsecond'\ngit commit -m ok")
        self.check("grep -c x README.md\ngh pr create --body 'see gh pr edit'")
        self.check("# it's\ngit -C . commit -F file\n# it's", "commit-message-source")
        self.check("# it's\ngh pr -R o/r merge 1\n# it's", "gh-human-only")

    def test_hidden_heads_are_normalized_before_matching(self):
        for nl in ("\n", "\r\n"):
            for marker in ("\\", "`", ""):
                for cmd, rule in (('g"it" commit -F file', "commit-message-source"),
                                  ("g'h' pr new -F file", "commit-message-source"),
                                  ('g"h" pr -R o/r merge 1', "gh-human-only"),
                                  ("git " + "\\" + nl + "commit -F file", "commit-message-source")):
                    with self.subTest(nl=nl, marker=marker, cmd=cmd):
                        self.check(nl.join(["ls # don't" + marker, cmd, "# don't"]), rule)
            self.check("grep -c x README.md && \\" + nl + "git commit -m clean")
            self.check("git commit \\" + nl + "-m clean")
            self.check("echo ok # comment" + nl + "git commit -m clean")

    def test_heredoc_quote_suggests_literal_paragraphs(self):
        reason = self.check('git commit -m "$(cat <<\'E\'\na " character\nE\n)"', "parse-error")
        self.assertIn("-m", reason)

    def test_write_scanners_ignore_message_block_recognition(self):
        from unittest.mock import patch
        for nl in ("\n", "\r\n"):
            block = nl.join(['"$(cat <<\'EOF\'', "text\\", "EOF", ')"'])
            cmd = gitnorm.join_continuations("echo " + block + " > .env ; echo " + block)
            with patch.object(tokens, "literal_block", side_effect=AssertionError):
                self.assertFalse(gitnorm.quoted_positions(cmd)[cmd.index(">")])
                self.assertEqual(tokens.redirect_targets(cmd), [".env"])
                self.assertIn(".env", tokens.shell_words(cmd))
                self.assertIn(("WORD", ".env"), pswrite.tokenize_stmts(cmd)[0])

    def test_ambiguous_here_string_without_attribution_policy(self):
        self.fx.config = self.fx.config.replace("forbid_attribution = true", "forbid_attribution = false")
        self.fx.mode = None
        self.fx.set("standard", "docs")
        self.check("echo @'\n' > .env ; echo '\n'@", "secret-file")
        self.check("echo @'\n' ; cp docs/a.md AGENTS.md ; echo '\n'@", "guard-file")

    def test_invocations_and_quoting(self):
        for tool in ("Bash", "PowerShell"):
            for separator in (";", "&&", "||", "|", "\r\n"):
                with self.subTest(tool=tool, separator=separator):
                    self.check(f'grep -c "x" README.md {separator} git -C . commit -am "docs ; -t"', "", tool)
                    self.check(f'git commit -m ok {separator} git commit -m "docs\r\nCo-Authored-By: X"',
                               "attribution", tool)
                    self.check(f'gh pr edit 1 --body "example -F" {separator} gh pr comment 2 -Fx',
                               "commit-message-source", tool)

    def test_only_entire_quoted_cat_is_literal(self):
        block = '''$(cat <<"END"
$MSG and `date` are literal here
END
)'''
        self.check(f'git commit -m "{block}"')
        for unsafe in (block + " extra", block.replace("cat ", "cat file "),
                       block.replace("END\n)", "END\ncat file\n)"), "$(cat file)", "$MSG"):
            with self.subTest(unsafe=unsafe):
                self.check(f'git commit -m ok -m "{unsafe}"', "commit-message-source")

    def test_powershell_here_strings(self):
        self.check("git commit -m @'\r\nliteral $env:MSG\r\n'@", "", "PowerShell")
        self.check("gh pr edit 1 --body @'\r\nbody\r\nGenerated with Codex\r\n'@", "attribution", "PowerShell")
        self.check('gh pr edit 1 --body @"\n$env:MSG\n"@', "commit-message-source", "PowerShell")

    def test_attached_values_and_option_terminator(self):
        self.check('git commit --author "A <a@b>" -qam"docs --template" -- -cHEAD')
        self.check('git commit -m clean --trai="Co-authored-by=X"', "attribution")
        self.check('git commit --message="Generated with Claude"', "attribution")
        self.check('git commit -m clean --fixup=HEAD', "commit-message-source")
        self.check('gh pr create -tDocs -b"mention --fill and -F"')
        self.check('gh pr edit 12 --add-label docs')
        self.check('gh pr create --body="$text"', "commit-message-source")

    def test_nested_program_and_dynamic_paths(self):
        self.check("bash -c 'git commit -F input'", "nested-shell")
        for cmd in ('echo "$(git commit -F msg)"',
                    "git commit --message=<(cat file)", "git commit -m ok $opts",
                    "gh pr create --body=<(cat file)"):
            self.check(cmd, "commit-message-source")

    def test_denials_explain_alternative(self):
        self.assertIn("-m", self.check("git commit", "commit-message-source"))
        self.assertIn("--body", self.check("gh pr create --fill-first", "commit-message-source"))
        self.check("git commit -m ok && git push", "git-push")
        self.check("git commit -m ok > README.md", "shell-redirect")

    def test_policy_switch(self):
        self.fx.config = self.fx.config.replace("forbid_attribution = true", "forbid_attribution = false")
        self.fx.mode = None
        self.fx.set("standard", "docs")
        self.check("git commit -F msg && gh pr create --fill")
        self.check("gh pr -R o/r merge 1", "gh-human-only")
        self.check("# it's\ngh pr -R o/r merge 1\n# it's", "gh-human-only")
        self.check("# it's\ngit commit -F file\n# it's")
        self.check("git -c foo=bar commit -m clean", "git-global-option")

    def test_wrapped_commands_and_text_operands(self):
        for tool in ("Bash", "PowerShell"):
            with self.subTest(tool=tool):
                self.check('launcher --flag gh pr --repo o/r new -Ffile', "commit-message-source", tool)
                self.check('launcher git commit -m "git commit -F docs/a.md"', "", tool)
                self.check('echo git commit -F docs/a.md && launcher git commit -m clean', "", tool)
                self.check('printf "%s" git commit -F msg ; winpty git commit -F file',
                           "commit-message-source", tool)
                self.check("gh pr new --body clean && gh pr -R o/r comment 1 -F file",
                           "commit-message-source", tool)
