"""H50 regressions: word-based sed option parsing for in-place detection.

Fixes false stops on read-only sed commands whose paths or scripts contain '-i'
(e.g. sign-in.ts, 0001-init.sql, s/a-i/b/) and closes real in-place bypasses
(-Ei, -ni, -zi, -nEi.bak, -"i", --in-place prefixes, post-filename -i, etc.).
"""

from __future__ import annotations

import os
import unittest

from helpers import BASH, CORE, Project
import test_adapters
from hallgoose import engine, harness, selftest


class H50SedInPlaceParsing(unittest.TestCase):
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

    def test_read_only_sed_with_dash_i_in_path_or_script_allowed(self):
        cmds = [
            "sed -n '1,40p' apps/api/src/sign-in.ts",
            "sed -n 1,5p db/migrations/0001-init.sql",
            "sed 's/a-i/b/' docs/a.md",
            "sed -nE '1,40p' apps/api/src/sign-in.ts",
            "sed -r 's/a-i/b/' docs/a.md",
            "sed -e 's/a-i/b/' docs/a.md",
            "sed -e '-i' docs/a.md",
            "sed -ne-i docs/a.md",
            "sed -f sign-in.sed docs/a.md",
            "sed -l 80 '1,5p' apps/api/src/sign-in.ts",
            "sed --expression='s/a-i/b/' docs/a.md",
            "sed --file=sign-in.sed docs/a.md",
            "sed --line-length 80 '1,5p' apps/api/src/sign-in.ts",
            "sed --quiet '1,40p' apps/api/src/sign-in.ts",
            "sed -n -- -i docs/a.md",
            "sed -n 1p docs/a.md\ngrep -i foo docs/a.md",
            "sed -n '\n1,5p\n' apps/api/src/sign-in.ts",
            "sed -nErsuzb '1,5p' apps/api/src/sign-in.ts",
        ]
        for cmd in cmds:
            for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

    def test_in_place_sed_forms_denied(self):
        cases = [
            ("sed -Ei s/a/b/ AGENTS.md", "guard-file"),
            ("sed -ni 1p docs/a.md", "sed-in-place"),
            ("sed -zi s/a/b/ AGENTS.md", "guard-file"),
            ("sed -nEi.bak p AGENTS.md", "guard-file"),
            ('sed -"i" s/a/b/ docs/a.md', "sed-in-place"),
            ("sed -i s/a/b/ docs/a.md", "sed-in-place"),
            ("sed -i.bak s/a/b/ AGENTS.md", "guard-file"),
            ("sed --in-place s/a/b/ docs/a.md", "sed-in-place"),
            ("sed --in-place=.bak s/a/b/ AGENTS.md", "guard-file"),
            ("sed --in s/a/b/ AGENTS.md", "guard-file"),
            ("sed --i=.bak s/a/b/ AGENTS.md", "guard-file"),
            ("sed '-i' s/a/b/ docs/a.md", "sed-in-place"),
            ("sed s/a/b/ docs/a.md -i", "sed-in-place"),
            ("sed s/a/b/ AGENTS.md -i", "guard-file"),
            ("sed -f s.sed -i docs/a.md", "sed-in-place"),
            ("sed -f s.sed -i AGENTS.md", "guard-file"),
            ("sed -l 5 -i", "sed-in-place"),
            ("sed -l 5 -i s/a/b/ AGENTS.md", "guard-file"),
            ("xargs sed -i", "xargs-mutation"),
            ("if true; then sed -i s/a/b/ AGENTS.md; fi", "guard-file"),
            ("if true; then sed -Ei s/a/b/ AGENTS.md; fi", "guard-file"),
            ("sed -Ei '\ns/a/b/\n' AGENTS.md", "guard-file"),
            ("sed -c s/a/b/ docs/a.md", "sed-in-place"),
            ("sed -i.elf s/a/b/ AGENTS.md", "guard-file"),
            ("sed --file s.sed --in-place AGENTS.md", "guard-file"),
            ("sed --expression s/a/b/ --in AGENTS.md", "guard-file"),
        ]
        for cmd, want_rule in cases:
            for h, tool in (("claude", "Bash"), ("claude", "PowerShell"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_in_place_sed_protected_targets_denied_in_audit_mode(self):
        for cmd, want_rule in (
            ("sed -Ei s/a/b/ AGENTS.md", "guard-file"),
            ("sed -zi s/a/b/ .env", "secret-file"),
            ("sed -nEi.bak p AGENTS.md", "guard-file"),
            ("sed --in-place=.bak s/a/b/ .env", "secret-file"),
            ("sed -f s.sed -i AGENTS.md", "guard-file"),
            ("if true; then sed -Ei s/a/b/ AGENTS.md; fi", "guard-file"),
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash")):
                with self.subTest(cmd=cmd, harness=h):
                    v = self._decide(cmd, mode="audit", h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_read_only_and_in_place_sed_in_same_pipeline(self):
        # First sed only reads AGENTS.md; second sed edits docs/a.md in place -> sed-in-place (not guard-file)
        v = self._decide("sed -n 1p AGENTS.md | sed -i s/a/b/ docs/a.md", h="claude", tool="Bash")
        self.assertEqual((v.decision, v.rule), ("deny", "sed-in-place"), v.to_json())
        # In-place sed on /tmp scratch only stays allowed
        v2 = self._decide("sed -i s/a/b/ /tmp/out.txt", h="claude", tool="Bash")
        self.assertEqual(v2.decision, "allow", v2.to_json())

    def test_unparseable_line_falls_back_to_legacy_sed_regex(self):
        from hallgoose.shell import analyze
        self.assertEqual(analyze._sed_in_place_checks("sed -i 'unclosed", ["sed -i 'unclosed"], []), [[]])
        self.assertEqual(analyze._sed_in_place_checks("sed -n 'unclosed", ["sed -n 'unclosed"], []), [])

    def test_h50_r2_quoted_ops_empty_quotes_substitutions_and_braces_denied(self):
        cases = [
            ("sed -e '' -i AGENTS.md", "guard-file"),
            ("sed -e '{' -e 's/a/b/' -e '}' -i AGENTS.md", "guard-file"),
            ("sed '{' -i AGENTS.md", "guard-file"),
            ("sed -e s/a/$(date)/ -i AGENTS.md", "guard-file"),
            ("sed $(echo -i) s/a/b/ AGENTS.md", "guard-file"),
            ("sed ${X:+-i} s/a/b/ AGENTS.md", "guard-file"),
            ("sed -e s/a/b/ {-i,AGENTS.md}", "sed-in-place"),
            ("sed $'-i' s/a/b/ AGENTS.md", "guard-file"),
            ("sed -e ';' -i AGENTS.md", "guard-file"),
            ('sed "$(echo -i)" s/a/b/ AGENTS.md', "guard-file"),
            ('sed "${X:+-i}" s/a/b/ AGENTS.md', "guard-file"),
            ('sed "`echo -i`" s/a/b/ AGENTS.md', "guard-file"),
            ("sed `printf -- -i` s/a/b/ AGENTS.md", "guard-file"),
        ]
        for cmd, want_rule in cases:
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual((v.decision, v.rule), ("deny", want_rule), f"{cmd!r} -> {v.to_json()}")

    def test_h50_r2_read_only_controls_with_braces_and_substitutions_allowed(self):
        controls = [
            "sed -e 's/{/}/' docs/x-in.md",
            "sed -n '/{/,/}/p' apps/sign-in.ts",
            'sed -n "${n}p" docs/x-in.md',
            'sed -n "/$(date)/p" docs/x-in.md',
            "x=$(sed -n 1p docs/x-in.md)",
            "sed -n 1p docs/x-in.md > /dev/null",
        ]
        for cmd in controls:
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "allow", f"{cmd!r} -> {v.to_json()}")

    def test_h50_r2_backslash_escaped_ops_and_options_denied(self):
        # Backslash-escaped ')' and backslash-escaped options must fail closed in both dialects;
        # quoted backslash-pipe read-only sed stays allowed.
        for cmd in (
            r"sed s/foo\)/bar/ -i AGENTS.md",
            r"sed s/a\)/b/ -i.bak AGENTS.md",
            r"sed \-i s/a/b/ AGENTS.md",
        ):
            for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
                with self.subTest(cmd=cmd, harness=h, tool=tool):
                    v = self._decide(cmd, h=h, tool=tool)
                    self.assertEqual(v.decision, "deny", f"{cmd!r} -> {v.to_json()}")

        for h, tool in (("claude", "Bash"), ("codex", "Bash"), ("antigravity", "run_command")):
            with self.subTest(ctrl="quoted-bs-pipe", harness=h, tool=tool):
                v = self._decide(r"sed -n '\|foo|p' docs/x-in.md", h=h, tool=tool)
                self.assertEqual(v.decision, "allow", f"{v.to_json()}")


@unittest.skipUnless(BASH, "bash is required to run the installed hook wrappers")
class InstalledHooksH50(unittest.TestCase):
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

    def test_installed_wrappers_enforce_h50(self):
        checks = [
            ("sed -n '1,40p' apps/api/src/sign-in.ts", "Bash", "allow", ""),
            ("sed -n 1,5p db/migrations/0001-init.sql", "Bash", "allow", ""),
            ("sed 's/a-i/b/' docs/a.md", "Bash", "allow", ""),
            ("sed -Ei s/a/b/ AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed -ni 1p docs/a.md", "Bash", "deny", "sed-in-place"),
            ("sed -zi s/a/b/ AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed -nEi.bak p AGENTS.md", "Bash", "deny", "guard-file"),
            ('sed -"i" s/a/b/ docs/a.md', "Bash", "deny", "sed-in-place"),
            ("sed --in-place=.bak s/a/b/ AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed s/a/b/ AGENTS.md -i", "Bash", "deny", "guard-file"),
            ("if true; then sed -Ei s/a/b/ AGENTS.md; fi", "Bash", "deny", "guard-file"),
            ("sed -e '' -i AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed -e '{' -e 's/a/b/' -e '}' -i AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed -e ';' -i AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed $(echo -i) s/a/b/ AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed $'-i' s/a/b/ AGENTS.md", "Bash", "deny", "guard-file"),
            ("sed -e 's/{/}/' docs/x-in.md", "Bash", "allow", ""),
            ('sed -n "/$(date)/p" docs/x-in.md', "Bash", "allow", ""),
            ("x=$(sed -n 1p docs/x-in.md)", "Bash", "allow", ""),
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
