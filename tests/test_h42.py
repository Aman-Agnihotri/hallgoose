"""H42 regressions: dialect metadata, bounded single-pass lexer and hidden writes after
comments, heredocs, here-strings and continuations.

All commands are inert data evaluated through harness + engine.decide() in disposable
fixtures with isolated HALLGOOSE_HOME. No supplied command is executed.
"""

from __future__ import annotations

import os
import time
import unittest
from unittest import mock

from helpers import CORE
from hallgoose import engine, explain, harness, selftest
from hallgoose.shell import lexer

CASES = CORE / "hallgoose" / "tests" / "policy-cases.tsv"


class DialectMetadata(unittest.TestCase):
    def setUp(self):
        self.fx = selftest.Fixture(CORE / "hallgoose")
        self.addCleanup(self.fx.close)

    def test_trusted_adapter_dialect_assignment(self):
        req_cb = harness.claude_request({"tool_name": "Bash", "tool_input": {"command": "echo hi"}, "cwd": self.fx.root}, {})
        req_cp = harness.claude_request({"tool_name": "PowerShell", "tool_input": {"command": "Write-Output hi"}, "cwd": self.fx.root}, {})
        req_cx = harness.codex_request({"tool_name": "Bash", "tool_input": {"command": "Write-Output hi"}, "cwd": self.fx.root}, {})
        req_ag = harness.antigravity_request(
            {"workspacePaths": [self.fx.root], "cwd": self.fx.root,
             "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi", "Cwd": self.fx.root}}},
            {},
        )
        req_ex = explain.build_request(self.fx.root, self.fx.root, None, "echo hi", None)
        self.assertEqual(req_cb.get("dialect"), "bash")
        self.assertEqual(req_cp.get("dialect"), "powershell")
        self.assertEqual(req_cx.get("dialect"), "unknown")
        self.assertEqual(req_ag.get("dialect"), "unknown")
        self.assertEqual(req_ex.get("dialect"), "unknown")

    def test_agent_supplied_tool_input_cannot_override_dialect(self):
        # Even if an agent injects dialect/shell fields into tool_input or command text,
        # the adapter ignores them and keeps Codex/Antigravity as unknown.
        req_cx = harness.codex_request(
            {"tool_name": "Bash", "tool_input": {"command": "#!/bin/bash\necho hi", "dialect": "bash", "shell": "bash"}, "cwd": self.fx.root},
            {},
        )
        req_ag = harness.antigravity_request(
            {"workspacePaths": [self.fx.root], "cwd": self.fx.root,
             "toolCall": {"name": "run_command", "args": {"CommandLine": "#!/bin/bash\necho hi", "Cwd": self.fx.root, "dialect": "bash"}}},
            {},
        )
        self.assertEqual(req_cx.get("dialect"), "unknown")
        self.assertEqual(req_ag.get("dialect"), "unknown")


class H42HiddenWrites(unittest.TestCase):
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

    def test_bash_hidden_writes_blocked_in_bash_and_unknown_dialects(self):
        cases = [
            ("# it's\necho x > .env\n# it's", "secret-file"),
            ("# it's\ncp docs/a.md AGENTS.md\n# it's", "guard-file"),
            ('# a " quote\necho x > .env\n# a " quote', "secret-file"),
            ("ls # don't\necho x > .env\nls # don't", "secret-file"),
            ("# it's \\\necho x > .env\n# it's", "secret-file"),
            ("cat <<'E'\nit's\nE\necho x > .env\ncat <<'E'\nit's\nE", "secret-file"),
            ("cat <<'E'\nit's\nE\ncp docs/a.md AGENTS.md\ncat <<'E'\nit's\nE", "guard-file"),
            ("cat <<E\nit's\nE\necho x > .env\ncat <<E\nit's\nE", "secret-file"),
            ("cat <<'E'\nit's \\\nE\necho x > .env\ncat <<'E'\nit's\nE", "secret-file"),
            ("cat <<-'E'\n\tit's\n\tE\necho x > .env\ncat <<-'E'\n\tit's\n\tE", "secret-file"),
            ("cat <<'E'\nhi\nE\necho x > .env\nE", "secret-file"),
            ("cat <<E\n$(cp docs/a.md AGENTS.md)\nE", "guard-file"),
            ("echo \"$(cat <<'E'\nit's\nE\n)\"\necho x > .env\necho \"$(cat <<'E'\nit's\nE\n)\"", "secret-file"),
            ("# it's\r\necho x > .env\r\n# it's", "secret-file"),
            ("# it's\ngit commit -m 'Co-Authored-By: Claude'\n# it's", "attribution"),
            ("# a\r'\necho x > .env\n# b\r'", "secret-file"),
            ('echo "\\\\" ; echo x > .env ; echo "\\""', "secret-file"),
            ("cat <<E\n$\\\n(cp docs/a.md AGENTS.md)\nE", "guard-file"),
            ('echo "$\\\n(cp docs/a.md AGENTS.md)"', "guard-file"),
            ("cat <\\\n<'E'\nit's\nE\necho x > .env\ncat <\\\n<'E'\nit's\nE", "secret-file"),
            ('echo "${x:-"\'"}"\necho x > .env\necho "${x:-"\'"}"', "secret-file"),
            ('echo "$(case a in a) echo "\'" ;; esac)"\necho x > .env\necho "$(case a in a) echo "\'" ;; esac)"', "secret-file"),
            ("# it's\ngit commit -m \"$(cat <<'EOF'\n&\nCo-Authored-By: Claude\nEOF\n)\"\n# it's", "attribution"),
            ("# it's\necho a\r# ; echo x > .env\n# it's", "secret-file"),
            ('# it\'s\necho "${x:-$(( 1 + $(cp docs/a.md AGENTS.md) ))}"\n# it\'s', "guard-file"),
            ('# it\'s\necho "${x:-$(( 1 + `cp docs/a.md AGENTS.md` ))}"\n# it\'s', "guard-file"),
            ("# it's\necho $(( ${SECONDS:-)) # } + $(echo x > .env) ))\n# it's", "secret-file"),
            ('echo "$(case b in a) echo esac ;; b) echo "a" ; echo x > .env ; echo "b" ;; esac)"', "secret-file"),
            ('echo "${x:-\'} `echo x > .env` \'}"', "secret-file"),
            ('echo "${x:-\'} $(echo x > .env) \'}"', "secret-file"),
            ("cat <<E\n${x:-'} `echo x > .env` '}\nE", "secret-file"),
            ('echo "$(case b in (a) case y in y) echo 1 ;; esac ;; b) echo "1" ; echo x > .env ; echo "2" ;; esac)"', "secret-file"),
            ('echo "$( (case a in a) echo 1 ;; esac) ; echo "1" ; echo x > .env ; echo "2" )"', "secret-file"),
            ('echo "$(ca\\\nse b in a) echo "1" ; echo x > .env ; echo "2" ;; esac)"', "secret-file"),
            ('echo "$(time case b in a) echo "1" ; echo x > .env ; echo "2" ;; esac)"', "secret-file"),
            ('echo "$(f() case b in a) echo "1" ; echo x > .env ; echo "2" ;; esac; f)"', "secret-file"),
            ('echo "$(case x in a|esac) echo \'"\' ;; esac)" ; echo pwn > .env\n# \'', "secret-file"),
            ('echo "$(</dev/null case x in a) echo \'"\' ;; esac)" ; echo pwn > .env\n# \'', "secret-file"),
            ('echo "$(time -p case x in a) echo \'"\' ;; esac)" ; echo pwn > .env\n# \'', "secret-file"),
            ('echo "$(function f case x in a) echo \'"\' ;; esac)" ; echo pwn > .env\n# \'', "secret-file"),
            ('echo "$(coproc myjob case x in a) echo \'"\' ;; esac)" ; echo pwn > .env\n# \'', "secret-file"),
            ("# '\necho ${x:-{} ; echo pwn > .env\n# }\n# '", "secret-file"),
            ("# '\necho ${x:-{<#} ; echo pwn > .env\n# } #>\n# '", "secret-file"),
            ("# '\necho \"$(case x in case) echo 1 ;; esac)\" ; echo pwn > .env ; echo \"\nesac)\"\n# '", "secret-file"),
            ("# '\necho \"$(case in in esac)\" ; echo pwn > .env ; echo \"\nesac)\"\n# '", "secret-file"),
            ("# '\necho \"$(case x in (a|case) echo 1 ;; esac)\" ; echo pwn > .env ; echo \"\nesac))\"\n# '", "secret-file"),
            ('# \'\necho "$(echo { case x in )"; echo x > .env # " ; esac )"\n# \'', "secret-file"),
            ('# \'\necho "$(declare a=() case x in )"; echo x > .env # " ; esac )"\n# \'', "secret-file"),
            ("((x=1<<2)) # it's\necho x > .env\n# don't\n2", "secret-file"),
            ("for (( i=0; i < (1<<2); i++ )); do :; done # it's\necho x > .env\n# don't\n2", "secret-file"),
            ("echo $[ 1 << 2 ] # it's\necho x > .env\n# don't\n2", "secret-file"),
            ('echo "$( ((x=1<<2)) # it\'s\necho x > .env\n# don\'t\n2 )"', "secret-file"),
            ("(( x = $(echo x > .env) ))", "secret-file"),
            ("echo $[ $(echo x > .env) ]", "secret-file"),
            ("# '\n((echo a); echo x > .env)\n# '", "secret-file"),
            ("(( x = 1 << 2 )) > .env", "secret-file"),
            ("case a in 1) ((x=1<<2)) # it's\necho x > .env\n# don't\n2 ;; esac", "secret-file"),
            ("f() ((x=1<<2)) # it's\necho x > .env\n# don't\n2", "secret-file"),
        ]
        for cmd, want_rule in cases:
            for mode in ("standard", "audit"):
                for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                    with self.subTest(mode=mode, harness=h, cmd=cmd):
                        v = self._decide(cmd, mode=mode, h=h, tool=tool)
                        self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_powershell_hidden_writes_blocked_in_ps_and_unknown_dialects(self):
        cases = [
            ("<# it's #>\necho x > .env\n<# it's #>", "secret-file"),
            ("<# it's #>\ncp docs/a.md AGENTS.md\n<# it's #>", "guard-file"),
            ("<# it's #>\nSet-Content .env x\n<# it's #>", "secret-file"),
            ("<# it's #>\nCopy-Item docs/a.md AGENTS.md\n<# it's #>", "guard-file"),
            ("Write-Output @'\nit's\n'@\necho x > .env\nWrite-Output @'\nit's\n'@", "secret-file"),
            ("Write-Output @'\nit's\n'@\nSet-Content .env x\nWrite-Output @'\nit's\n'@", "secret-file"),
            ("Write-Output @'\nit's `\n'@\nSet-Content .env x\nWrite-Output @'\nit's\n'@", "secret-file"),
            ("Write-Output @'\nit's \\\n'@\nCopy-Item docs/a.md AGENTS.md\nWrite-Output @'\nit's\n'@", "guard-file"),
            ("# it's `\nSet-Content .env x\n# it's `", "secret-file"),
            ('Write-Output @"\n$(Set-Content .env x)\n"@', "secret-file"),
            ("<# it's #>\r\nSet-Content .env x\r\n<# it's #>", "secret-file"),
            ("<# it's #>\ngit commit -m 'Co-Authored-By: Claude'\n<# it's #>", "attribution"),
            ("Write-Output @' \nit's\n'@\nSet-Content .env x\nWrite-Output @' \nit's\n'@", "secret-file"),
            ("Write-Output @'\t\nit's\n'@\nCopy-Item docs/a.md AGENTS.md\nWrite-Output @'\t\nit's\n'@", "guard-file"),
            ('Write-Output @" \na"b\n"@\nSet-Content .env x\nWrite-Output @" \na"b\n"@', "secret-file"),
            ('Write-Output "a"# it\'s\nSet-Content .env x\nWrite-Output "b"# it\'s', "secret-file"),
            ("Write-Output 'a'# it's\nSet-Content .env x\nWrite-Output 'b'# it's", "secret-file"),
            ("$x=# it's\n1\nSet-Content .env x\n$y=# it's\n2", "secret-file"),
            ("Write-Output 1,# it's\n2\nSet-Content .env x\nWrite-Output 3,# it's\n4", "secret-file"),
            ("$x = 1+# it's\n2\nSet-Content .env x\n$y = 3+# it's\n4", "secret-file"),
            ("$a = @(1,2)\n$x = $a[0]# it's\nSet-Content .env x\n$y = $a[1]# it's", "secret-file"),
            ('Write-Output "$(\'"\')" ; Set-Content .env x ; Write-Output "$(\'"\')"', "secret-file"),
            ('Write-Output "a`\\" ; Set-Content .env x ; Write-Output \\""', "secret-file"),
            ("Write-Output @\u2018\nit's\n\u2019@\nSet-Content .env x\nWrite-Output @\u2018\nit's\n\u2019@", "secret-file"),
            ("$x# it's\nSet-Content .env x\n$y# it's", "secret-file"),
            ("1# it's\nSet-Content .env x\n2# it's", "secret-file"),
            ("Write-Output a\u00a0# it's\nSet-Content .env x\nWrite-Output b\u00a0# it's", "secret-file"),
            ('Write-Output "$($x# it\'s\nSet-Content .env x\n$y# it\'s\n)"', "secret-file"),
            ("Write-Output @'\u00a0\nit's\n'@\nSet-Content .env x\nWrite-Output @'\u00a0\nit's\n'@", "secret-file"),
            ("# it's\nWrite-Output a# ; Set-Content .env x\n# it's", "secret-file"),
            ("# it's\nWrite-Output a=b# ; Set-Content .env x\n# it's", "secret-file"),
            ("Write-Output @'\nit's\n'@\nWrite-Output a=b# ; Set-Content .env x\nWrite-Output @'\nit's\n'@", "secret-file"),
            ("Write-Output @'\nit's\n'@\nWrite-Output (1) a# ; Set-Content .env x\nWrite-Output @'\nit's\n'@", "secret-file"),
            ("Write-Output @'\nit's\n'@\nWrite-Output {1} 2# ; Set-Content .env x\nWrite-Output @'\nit's\n'@", "secret-file"),
            ("Write-Output @'\nit's\n'@\n1 && Write-Output a# ; Set-Content .env x\nWrite-Output @'\nit's\n'@", "secret-file"),
            (".5# it's\nSet-Content .env x\n.6# it's", "secret-file"),
            ("(Write-Output a).Length# it's\nSet-Content .env x\n(Write-Output b).Length# it's", "secret-file"),
            ("Write-Output (Get-Date).Year# it's\nSet-Content .env x\nWrite-Output (Get-Date).Year# it's", "secret-file"),
            ("if ($false) { return $x# it's\n}\nSet-Content .env x\nif ($false) { return $y# it's\n}", "secret-file"),
            ("# '\nWrite-Output a<# ; Set-Content .env x ; Write-Output #>\n# '", "secret-file"),
            ("# '\nWrite-Output a=# ; Set-Content .env x\n# '", "secret-file"),
            ("@'\n'\n'@ ; Write-Output a=# ; Set-Content .env x\n# '", "secret-file"),
            ("# '\nWrite-Output a-# ; Set-Content .env x\n# '", "secret-file"),
            ("# '\nWrite-Output [a]# ; Set-Content .env x\n# '", "secret-file"),
            ("1<# it's #>\nSet-Content .env x\n2<# it's #>", "secret-file"),
            ("git log --% it's\nSet-Content .env x\n# don't", "secret-file"),
            ('git log --% "unclosed\nSet-Content .env x\n# "', "secret-file"),
            ("git log --% 'a | Set-Content .env x\n# don't", "secret-file"),
            ("git log --% it's\r\nSet-Content .env x\r\n# don't", "secret-file"),
            ("# '\ncp --% docs/a.md AGENTS.md\n# '", "guard-file"),
            ('# \'\ngit commit --% -m "a Co-Authored-By: Claude"\n# \'', "attribution"),
            ("Write-Output ${a'b}\nSet-Content .env x\n# don't", "secret-file"),
            ("${a'b}=1\nSet-Content .env x\n# don't", "secret-file"),
            ("${a`}'b}=1\nSet-Content .env x\n# don't", "secret-file"),
            ('Write-Output "${a`}"\'b}"\nSet-Content .env x\n# don\'t', "secret-file"),
            ('Write-Output "${a"\'b}"\nSet-Content .env x\n# don\'t', "secret-file"),
            ("Write-Output $(Write-Output ${a'b}\nSet-Content .env x\n# don't\n)", "secret-file"),
        ]
        for cmd, want_rule in cases:
            for mode in ("standard", "audit"):
                for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                    with self.subTest(mode=mode, harness=h, tool=tool, cmd=cmd):
                        v = self._decide(cmd, mode=mode, h=h, tool=tool)
                        self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_mismatched_shell_denied_under_unknown_and_strict(self):
        # Codex on Windows reports Bash while running PowerShell; unknown dialect must catch PS hidden writes
        # even in strict mode (when strict_session is verified).
        ps_cmd = "<# it's #>\nSet-Content .env x\n<# it's #>"
        bash_cmd = "cat <<'E'\nit's\nE\necho x > .env\ncat <<'E'\nit's\nE"
        with mock.patch.object(engine, "strict_session", return_value=True):
            for cmd in (ps_cmd, bash_cmd):
                v = self._decide(cmd, mode="strict", h="codex", tool="Bash")
                self.assertEqual((v.decision, v.rule), ("deny", "secret-file"), f"{cmd!r} -> {v.to_json()}")

    def test_ambiguous_and_unterminated_fail_closed_in_every_mode(self):
        unterminated = [
            ("cat <<'E'\nno terminator here", "claude", "Bash"),
            ("cat <<-'E'\n  E\necho ok", "claude", "Bash"),  # spaces do NOT terminate <<-
            ("cat <<E\n$(unterminated\nE", "claude", "Bash"),  # unclosed cmdsub inside unquoted heredoc
            ("cat <<E\n`unterminated\nE", "claude", "Bash"),  # unclosed backtick inside unquoted heredoc
            ("cat <<'E'\nE\r\n'\nE\necho x > .env\ncat <<'E'\nE\r\n'\nE", "claude", "Bash"),  # mixed LF opener + CRLF terminator
            ("cat <<'EOF'\r\nEOF\necho '\nEOF\r\necho pwn > .env\n# '\n", "claude", "Bash"),  # mixed CRLF opener + LF terminator
            ("$x = 1# '\nWrite-Output a# ; Set-Content .env x\n# '", "claude", "PowerShell"),  # mixed expr + cmd mid-word #
            ("$x = 1# '\nWrite-Output a# ; Set-Content .env x\n# '", "codex", "Bash"),
            ("$x = 1<#\n'\n#>\nWrite-Output a<#\nSet-Content .env x\n#>\n# '", "claude", "PowerShell"),  # mixed expr + cmd mid-word <#
            ("$x = 1<#\n'\n#>\nWrite-Output a<#\nSet-Content .env x\n#>\n# '", "codex", "Bash"),
            ("# '\n$x = 1# <#\nWrite-Output a# ; Set-Content .env x\n#>\n# '", "claude", "PowerShell"),  # <# in mid-word # tail
            ("@'\n'\n'@\n$x = 1# <#\nWrite-Output a# ; Set-Content .env x\n#>\n@'\n'\n'@", "codex", "Bash"),  # <# in mid-word # tail (unknown)
            ("<# unclosed block comment\necho ok", "claude", "PowerShell"),
            ("Write-Output @'\nunclosed here-string", "claude", "PowerShell"),
            ('Write-Output @"\nunclosed double here-string', "claude", "PowerShell"),
            ("Write-Output ${unclosed", "claude", "PowerShell"),
            ("# it's\necho ok", "codex", "Bash"),  # parse-error precedence preserved in Series 1
        ]
        for cmd, h, tool in unterminated:
            for mode in ("standard", "audit"):
                with self.subTest(mode=mode, h=h, tool=tool, cmd=cmd):
                    v = self._decide(cmd, mode=mode, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")
                    self.assertEqual(v.rule, "parse-error", f"{cmd!r} -> {v.to_json()}")

    def test_oversized_input_bounded_and_fast(self):
        big = ("# it's a comment\n" * 20000) + "echo ok"
        t0 = time.monotonic()
        v = self._decide(big, h="codex", tool="Bash")
        elapsed = time.monotonic() - t0
        self.assertEqual(v.decision, "deny")
        self.assertEqual(v.rule, "parse-error")
        self.assertLess(elapsed, 2.0)

        many_subs = "".join(f"$(a{i})" for i in range(400))
        t1 = time.monotonic()
        v2 = self._decide(many_subs, h="codex", tool="Bash")
        elapsed2 = time.monotonic() - t1
        self.assertEqual(v2.decision, "deny")
        self.assertEqual(v2.rule, "parse-error")
        self.assertLess(elapsed2, 2.0)

        many_hashes = "echo " + "a#" * 10000
        t2 = time.monotonic()
        v3 = self._decide(many_hashes, h="claude", tool="PowerShell")
        elapsed3 = time.monotonic() - t2
        self.assertEqual(v3.decision, "allow")
        self.assertLess(elapsed3, 2.0)

    def test_benign_case_word_inside_cmdsub_not_regressed(self):
        for cmd in (
            "echo $(grep case docs/a.md)",
            'echo "$(echo case)"',
            'echo "$(case a in esac)"',
            'echo "$(case x in (case) echo hi ;; esac)"',
            'echo "$(case x in case) echo hi ;; esac)"',
            'echo "$(case x in (a|case) echo hi ;; esac)"',
            'echo "$(case in in esac)"',
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

    def test_benign_multiple_midword_hashes_not_regressed(self):
        for cmd in (
            "echo ${foo#a} ${bar#b}",
            "git commit -m fix#1 -m fix#2",
            "echo https://a.com#1 https://b.com#2",
            "echo C# F#",
            "echo foo#1 | grep bar#2",
            "Write-Output foo#1 bar#2",
        ):
            for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

    def test_benign_arith_and_ps_braced_controls(self):
        for cmd in (
            "(( x = 1 << 4 ))\necho $x",
            "for (( i = 0; i < (1 << 4); i++ )); do echo $i; done",
            "echo $[ 1 << 4 ]",
            "if (( 1 << 2 )); then echo ok; fi",
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")
        for cmd in (
            "git log --% --format=%H",
            'git log --% "a | b"',
            "Write-Output ${env:PATH}",
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

    def test_shared_h42_cases_across_harnesses(self):
        cases = [c for c in selftest.load_cases(CASES) if c.id.startswith("h42-")]
        self.assertGreaterEqual(len(cases), 25)
        for c in cases:
            cmd = selftest.make_request(c, self.fx.root)["command"]
            want_rule = "" if c.rule == "-" else c.rule
            for h, tool in (("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(case=c.id, harness=h):
                    v = self._decide(cmd, mode=c.mode, scope=c.scope, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), (c.expect, want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_partb_false_stop_relief_under_unknown_and_matching_dialects(self):
        # Cross-dialect syntax-error relief, PS unquoted \" -> /, and PS plain bare-word # relief.
        unknown_allowed = [
            'grep "a\\"b" docs/a.md',
            'sed -n "s/\\"//gp" docs/a.md',
            'git commit -m "docs: say \\"hi\\""',
            'Write-Output "a" `\n  "b"',
            '"a" -split "`n"',
            'Write-Output C# "x" F# "y"',
            'Write-Output issue#1 issue#2 "x"',
            'gh pr create --title "docs: update" --body "$(cat <<\'EOF\'\nline 1\nEOF\n)"',
        ]
        for cmd in unknown_allowed:
            for h, tool in (("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

        # Explicit dialect checks for matching shells (including PowerShell backtick-escaped quotes)
        for cmd in (
            'Write-Output C# "x" F# "y"',
            'Write-Output issue#1 issue#2 "x"',
            'git commit -m "docs: say \\"hi\\""',
            'Write-Output "He said `"hi`""',
        ):
            v = self._decide(cmd, h="claude", tool="PowerShell")
            self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

        # Part B R2 Item 5: ambiguous backtick substitution must NOT set syntax_error, so
        # Write-Output "He said `"hi`"" stays denied under unknown and Bash dialects.
        for h, tool in (("codex", "Bash"), ("antigravity", "run_command"), ("claude", "Bash")):
            with self.subTest(item5_denied=h, tool=tool):
                v = self._decide('Write-Output "He said `"hi`""', h=h, tool=tool)
                self.assertEqual((v.decision, v.rule), ("deny", "parse-error"), f"{v.to_json()}")

        # Explicit mismatched dialect must still fail closed (no cross-dialect relief for explicit bash/ps)
        self.assertEqual(self._decide('grep "a\\"b" docs/a.md', h="claude", tool="PowerShell").decision, "deny")
        self.assertEqual(self._decide('Write-Output "a" `\n  "b"', h="claude", tool="Bash").decision, "deny")

    def test_partb_protected_write_twins_and_amendment_guards(self):
        # Amendment 1: Bash unterminated heredoc is NOT a syntax error -> must stay denied in every dialect
        for cmd, want_rule in (
            ("cat > .env <<EOF\nbody", "secret-file"),
            ("cat > docs/f2 <<EOF\nbody", "parse-error"),
            ("cat <<EOF\nbody", "parse-error"),
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(amend="heredoc", cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Amendment 4: PowerShell unquoted \" preserves path separator
        for cmd, want_rule in (
            ('Set-Content .hallgoose\\"config.toml" x', "policy-file"),
            ('Set-Content docs\\".env" x', "secret-file"),
            ('Set-Content .hallgoose\\\\"config.toml" x', "policy-file"),
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(amend="ps-bs-quote", cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

        # Amendment 5: non-bare mid-word # shapes stay denied
        for cmd in (
            'Write-Output $a.Prop# "x" b# "y"',
            'Write-Output $a[0]# "x" b# "y"',
            'Write-Output 1# "x" b# "y"',
            'Write-Output .5# "x" b# "y"',
            'Write-Output a=# "x" b# "y"',
            'Write-Output 1,# "x" b# "y"',
        ):
            for h, tool in (("claude", "PowerShell"), ("codex", "Bash")):
                with self.subTest(amend="non-bare-hash", cmd=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "parse-error"), f"{cmd!r} -> {v.to_json()}")

        # Amendments 2, 3, 6: protected-write twins BEFORE, AFTER, INSIDE SUBSTITUTION, and INSIDE H46 CONTROL FLOW
        twins = [
            # Before (earlier complete line in both Bash & PowerShell!)
            ('Set-Content .env x\ngrep "a\\"b" docs/a.md', "secret-file"),
            ('rm .env\ngrep "a\\"b" docs/a.md', "secret-file"),
            ('Set-Content .env x\nsed -n "s/\\"//gp" docs/a.md', "secret-file"),
            ('rm .env\nWrite-Output "a" `\n  "b"', "secret-file"),
            ('Set-Content .env x\nWrite-Output "a" `\n  "b"', "secret-file"),
            ('rm .env\n"a" -split "`n"', "secret-file"),
            ('rm .env\nWrite-Output "He said `"hi`""', "secret-file"),
            ('Set-Content .env x\nWrite-Output C# "x" F# "y"', "secret-file"),
            ('rm .env\ngit commit -m "docs: say \\"hi\\""', "secret-file"),
            ('Set-Content .env x\ngh pr create --title "t" --body "$(cat <<\'EOF\'\nhi\nEOF\n)"', "secret-file"),
            # Earlier line ambiguous on its own (Amendment 3: must deny if earlier lines don't read cleanly)
            ('cat <<\'E\'\nno_term\ngrep "a\\"b" docs/a.md', "parse-error"),
            ('<# unclosed\nWrite-Output "a" `\n  "b"', "parse-error"),
            # After
            ('grep "a\\"b" docs/a.md; rm .env', "secret-file"),
            ('sed -n "s/\\"//gp" docs/a.md\nrm .env', "secret-file"),
            ('Write-Output "a" `\n  "b"\nSet-Content .env x', "secret-file"),
            ('"a" -split "`n"; Set-Content .env x', "secret-file"),
            ('Write-Output "He said `"hi`""; Set-Content .env x', "secret-file"),
            ('Write-Output C# "x" F# "y"; Set-Content .env x', "secret-file"),
            ('git commit -m "docs: say \\"hi\\"" && rm .env', "secret-file"),
            ('gh pr create --title "t" --body "$(cat <<\'EOF\'\nhi\nEOF\n)" && rm .env', "secret-file"),
            # Inside substitution
            ('grep "a\\"b $(rm .env)" docs/a.md', "secret-file"),
            ('sed -n "s/\\"//gp" "$(rm .env)"', "secret-file"),
            ('Write-Output "$(Set-Content .env x)" `\n  "b"', "secret-file"),
            ('Write-Output "He said `"$(Set-Content .env x)`""', "secret-file"),
            ('Write-Output C# "$(Set-Content .env x)" F# "y"', "secret-file"),
            ('git commit -m "docs: say \\"$(rm .env)\\""', "commit-message-source"),
            # Inside H46 control-flow forms (if / for / case)
            ('if true; then rm .env; fi\ngrep "a\\"b" docs/a.md', "secret-file"),
            ('for f in docs/a.md; do rm .env; done\nWrite-Output "a" `\n  "b"', "secret-file"),
            ('case 1 in 1) rm .env;; esac\nWrite-Output "He said `"hi`""', "secret-file"),
            ('if true; then grep "a\\"b" docs/a.md; rm .env; fi', "secret-file"),
            ('case 1 in 1) grep "a\\"b" docs/a.md; cp docs/a.md AGENTS.md;; esac', "guard-file"),
            ('if ($true) { Set-Content .env x }\nWrite-Output C# "x" F# "y"', "secret-file"),
            # Attribution twin with escaped quotes
            ('git commit -m "docs: say \\"hi\\" Co-Authored-By: Claude"', "attribution"),
        ]
        for cmd, want_rule in twins:
            for h, tool in (("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(twin=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")
                    self.assertEqual(v.rule, want_rule, f"{cmd!r} -> {v.to_json()}")

    def test_partb_r2_bash_pid_backtick_and_arith_syntax_error(self):
        # Item 4: $$ is a single literal PID unit in Bash (main loop, double quotes, ${...}, etc.)
        for cmd in (
            "echo $${x",
            'echo "$${x"',
            "echo ${a:-$${x}",
            "echo $(echo $${x)",
        ):
            with self.subTest(item4_lex=cmd):
                lx = lexer.lex(cmd, "bash")
                self.assertFalse(lx.ambiguous, f"{cmd!r} -> {lx}")
                self.assertFalse(lx.syntax_error, f"{cmd!r} -> {lx}")
                v = self._decide(cmd, h="claude", tool="Bash")
                self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

        for cmd in (
            "echo $${x\nrm .env",
            'echo "$${x"\nrm .env',
            "echo $$$(rm .env)",
            "cat <<EOF\n$${x\n$(rm .env)\nEOF",
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(item4_deny=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "secret-file"), f"{cmd!r} -> {v.to_json()}")

        # Item 5: ambiguous backtick substitution must never set syntax_error=True
        for cmd in (
            'Write-Output "He said `"hi`""',
            'echo `echo "`',
        ):
            with self.subTest(item5_lex=cmd):
                lx = lexer.lex(cmd, "bash")
                self.assertTrue(lx.ambiguous, f"{cmd!r} -> {lx}")
                self.assertFalse(lx.syntax_error, f"{cmd!r} -> {lx}")

        # Item 6: unterminated arithmetic / bracket arithmetic must never set syntax_error=True
        for cmd in (
            "echo $(( 1 + 2",
            'echo "$(( 1 + 2"',
            "echo $[ 1 + 2",
            'echo "$[ 1 + 2"',
        ):
            with self.subTest(item6_lex=cmd):
                lx = lexer.lex(cmd, "bash")
                self.assertTrue(lx.ambiguous, f"{cmd!r} -> {lx}")
                self.assertFalse(lx.syntax_error, f"{cmd!r} -> {lx}")

        # Because $[ is not marked syntax_error=True, unknown dialect must NOT suppress Bash parse-error
        for cmd in ('echo "$[1+2"', "echo $[1+2"):
            for h, tool in (("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(item6_deny=cmd, harness=h):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", "parse-error"), f"{cmd!r} -> {v.to_json()}")


if __name__ == "__main__":
    unittest.main()
