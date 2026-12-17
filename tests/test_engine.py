"""Engine behaviour that the shared cases cannot express: fail-closed paths, audit logs, symlinks."""

import json
import os
import unittest
from pathlib import Path

from helpers import ProjectTest
from hallgoose import globs
from hallgoose.paths import Resolver


class FailClosed(ProjectTest):
    git_init = False

    @unittest.skipUnless(os.name == "nt", "Win32 file names")
    def test_local_settings_aliases_in_tooling(self):
        self.p.write(".hallgoose/scope-active.txt", "# hallgoose scope: tooling\n**\n")
        self.p.write(".claude/settings.local.json", "{}")
        for name in (".claude/settings.local.json.", ".agents/settings.local.json.",
                     ".claude/settings.local.json::$DATA", ".claude/settings.local.json:other",
                     ".agents./settings.local.json", ".env.", ".env::$DATA",
                     ".claude/SETTIN~1.JSO"):
            with self.subTest(name=name):
                self.assertEqual(self.p.guard({"kind": "write", "paths": [name]})["decision"], "deny")
        for path in ("docs/../docs/a.txt", str(Path(self.p.root) / "docs/a.txt")):
            self.assertEqual(self.p.guard({"kind": "write", "paths": [path]})["decision"], "allow")

    @unittest.skipUnless(os.name == "nt", "Win32 short names")
    def test_actual_local_settings_short_name_after_shared_settings(self):
        import ctypes
        self.p.write(".hallgoose/scope-active.txt", "# hallgoose scope: tooling\n**\n")
        self.p.write(".claude/settings.json", "{}")
        self.p.write(".claude/settings.local.json", "{}")
        target = Path(self.p.root) / ".claude/settings.local.json"
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetShortPathNameW(str(target), buf, len(buf))
        if not n or Path(buf.value).name.lower() == target.name:
            self.skipTest("8.3 aliases are disabled on this volume")
        self.assertTrue(target.samefile(buf.value))
        self.assertEqual(self.p.guard({"kind": "write", "paths": [buf.value]})["decision"], "deny")

    def test_invalid_json_is_denied(self):
        p = self.p.bin("guard", input="not json at all")
        v = json.loads(p.stdout)
        self.assertEqual((v["decision"], v["rule"]), ("deny", "bad-request"))
        self.assertTrue(v["reason"].startswith("HONK."))
        self.assertEqual(p.returncode, 0)

    def test_unknown_kind_and_missing_root_are_denied(self):
        self.assertEqual(self.p.guard({"kind": "teleport"})["rule"], "bad-request")
        v = self.p.guard({"kind": "write", "paths": ["a"], "project_root": os.path.join(self.p.tmp, "nope")})
        self.assertEqual(v["rule"], "bad-request")

    def test_watchdog_denies_a_hung_engine(self):
        p = self.p.bin("guard", "--timeout", "0.5", input=json.dumps({"kind": "shell", "command": "ls", "project_root": self.p.root}),
                       env={"HALLGOOSE_DEBUG_HANG": "5"})
        v = json.loads(p.stdout)
        self.assertEqual((v["decision"], v["rule"]), ("deny", "timeout"))

    def test_broken_policy_blocks_everything(self):
        (self.p.hg / "config.toml").write_text("[enforcement]\nmode = \"loose\"\n", encoding="utf-8")
        v = self.p.guard({"kind": "shell", "command": "ls"})
        self.assertEqual((v["decision"], v["rule"]), ("deny", "policy-error"))
        self.assertIn("enforcement.mode", v["reason"])

    def test_unknown_config_key_blocks_everything(self):
        cfg = self.p.hg / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8") + "\n[danger]\nallow_all = true\n", encoding="utf-8")
        self.assertEqual(self.p.guard({"kind": "shell", "command": "ls"})["rule"], "policy-error")

    def test_bad_deny_regex_blocks_everything(self):
        f = self.p.hg / "deny-commands.txt"
        f.write_text(f.read_text(encoding="utf-8") + "broken-rule (unclosed  => nope\n", encoding="utf-8")
        self.assertEqual(self.p.guard({"kind": "shell", "command": "ls"})["rule"], "policy-error")

    def test_missing_mcp_policy_blocks_everything(self):
        (self.p.hg / "mcp-policy.txt").unlink()
        self.assertEqual(self.p.guard({"kind": "mcp", "tool": "mcp__x__get_y"})["rule"], "policy-error")

    def test_invalid_active_scope_blocks(self):
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\n../escape/**\n", encoding="utf-8")
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/a.md"]})["rule"], "state-error")

    def test_unknown_role_file_blocks(self):
        (self.p.hg / "role-active.txt").write_text("overlord\n", encoding="utf-8")
        self.assertEqual(self.p.guard({"kind": "shell", "command": "ls"})["rule"], "state-error")

    def test_write_with_no_path_is_denied(self):
        self.assertEqual(self.p.guard({"kind": "write", "paths": []})["rule"], "missing-path")

    def test_human_commit_mode_denies_commits(self):
        cfg = self.p.hg / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace('mode = "agent"', 'mode = "human"'), encoding="utf-8")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")
        self.assertEqual(self.p.guard({"kind": "shell", "command": "git commit -m x"})["rule"], "commit-human-only")

    def test_attribution_rule_can_be_turned_off(self):
        cfg = self.p.hg / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace("forbid_attribution = true", "forbid_attribution = false"), encoding="utf-8")
        self.p.write(".git/HEAD", "ref: refs/heads/work/docs\n")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")
        v = self.p.guard({"kind": "shell", "command": 'git commit -m "x" -m "Co-Authored-By: a <b@c>"'})
        self.assertEqual(v["decision"], "allow")

    def test_config_can_add_protection(self):
        cfg = self.p.hg / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace("secrets = []", 'secrets = ["docs/private/**"]'), encoding="utf-8")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")
        v = self.p.guard({"kind": "write", "paths": ["docs/private/x.md"]})
        self.assertEqual((v["rule"], v["policy"]), ("secret-file", ".hallgoose/config.toml [paths]"))


class Symlinks(ProjectTest):
    git_init = False

    def setUp(self):
        super().setUp()
        (Path(self.p.root) / "apps").mkdir()
        try:
            os.symlink(os.path.join(self.p.root, "apps"), os.path.join(self.p.root, "docs", "link"), target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available here")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")

    def test_write_through_a_symlink_is_judged_by_its_target(self):
        v = self.p.guard({"kind": "write", "paths": ["docs/link/x.ts"]})
        self.assertEqual((v["decision"], v["rule"]), ("deny", "outside-scope"))
        self.assertEqual(v["paths"], ["apps/x.ts"])

    def test_shell_write_through_a_symlink_is_judged_by_its_target(self):
        v = self.p.guard({"kind": "shell", "command": "touch docs/link/x.ts"})
        self.assertEqual(v["rule"], "outside-scope")


class Audit(ProjectTest):
    git_init = False

    def test_audit_logs_would_be_denials_redacted_and_outside_the_repo(self):
        self.p.set_mode("audit")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")
        v = self.p.guard({"kind": "shell", "harness": "claude",
                          "command": "curl -s https://deploy:hunter2secret@example.com/x -o apps/x.txt"})
        self.assertEqual((v["decision"], v["audit"], v["rule"]), ("allow", "would-deny", "outside-scope"))
        v2 = self.p.guard({"kind": "shell", "command": "git push origin main"})
        self.assertEqual(v2["decision"], "deny")
        logs = list(Path(self.p.home, "logs").rglob("audit-*.jsonl"))
        self.assertEqual(len(logs), 1)
        entries = [json.loads(l) for l in logs[0].read_text(encoding="utf-8").splitlines()]
        self.assertEqual([e["effective"] for e in entries], ["allow", "deny"])
        self.assertEqual(entries[0]["rule"], "outside-scope")
        self.assertNotIn("hunter2secret", entries[0]["command"])
        self.assertIn("[REDACTED]", entries[0]["command"])
        self.assertFalse(any(Path(self.p.root).rglob("audit-*.jsonl")))

    def test_standard_mode_writes_no_log(self):
        self.p.guard({"kind": "shell", "command": "git push"})
        self.assertFalse(Path(self.p.home, "logs").exists())


class Roles(ProjectTest):
    def test_local_roles_may_only_set_models(self):
        (self.p.hg / "roles.local.toml").write_text('[models]\nimplementer = "codex:gpt-6.2"\n\n[enforcement]\nmode = "audit"\n', encoding="utf-8")
        p = self.p.bin("check", "config")
        self.assertEqual(p.returncode, 1)
        self.assertIn("roles.local.toml may only set [models]", p.stdout)

    def test_local_roles_never_change_git_status(self):
        (self.p.hg / "roles.local.toml").write_text('[models]\nimplementer = "antigravity:gemini-4-carbon"\n', encoding="utf-8")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")
        from helpers import git
        self.assertEqual(git(self.p.root, "status", "--porcelain").stdout, "")
        self.assertEqual(self.p.bin("check", "config").returncode, 0)

    def test_unknown_role_in_models_is_an_error(self):
        (self.p.hg / "roles.local.toml").write_text('[models]\noverlord = "claude:opus-5.5"\n', encoding="utf-8")
        self.assertIn("unknown role", self.p.bin("check", "config").stdout)


class Globs(unittest.TestCase):
    def test_semantics(self):
        yes = [("docs/**", "docs"), ("docs/**", "docs/a/b.md"), ("src/*.ts", "src/a.ts"), ("**/.env", ".env"),
               ("**/.env", "a/b/.env"), ("apps/", "apps/x/y"), ("a/**/b", "a/b"), ("a/**/b", "a/x/y/b"),
               ("file?.md", "file1.md"), ("[ab].md", "a.md"), ("./docs/*.md", "docs/x.md")]
        no = [("docs/**", "docsx"), ("src/*.ts", "src/a/b.ts"), ("file?.md", "file/.md"), ("[!a].md", "a.md"),
              ("README.md", "docs/README.md")]
        for p, s in yes:
            self.assertTrue(globs.match(p, s), (p, s))
        for p, s in no:
            self.assertFalse(globs.match(p, s), (p, s))

    def test_rejects_unsafe_patterns(self):
        for bad in ("../x/**", "a/./b", "!docs/**", "a**/b", "C:/x", "[abc"):
            with self.assertRaises(globs.GlobError, msg=bad):
                globs.compile_glob(bad)


class Paths(unittest.TestCase):
    def test_windows_stream_and_trimming_rules(self):
        from hallgoose.paths import _ambiguous_windows_path
        for name in ("x.", "x /y", "x./y", "x:y", "C:/dir/file::$DATA", "C:/dir/file:stream"):
            self.assertTrue(_ambiguous_windows_path(name), name)
        for name in ("C:/dir/x", "docs/../file.txt", "./.env.example"):
            self.assertFalse(_ambiguous_windows_path(name), name)

    def test_classification(self):
        import tempfile
        root = tempfile.mkdtemp(prefix="hallgoose-paths-")
        self.addCleanup(os.rmdir, root)
        r = Resolver(root)
        self.assertEqual(r.resolve("docs/a.md").rel, "docs/a.md")
        self.assertEqual(r.resolve("docs\\a.md").rel, "docs/a.md")
        self.assertEqual(r.resolve(".").rel, ".")
        self.assertEqual(r.resolve("/tmp/x").kind, "tmp")
        self.assertEqual(r.resolve("$null").kind, "tmp")
        self.assertEqual(r.resolve("NUL").kind, "tmp")
        self.assertEqual(r.resolve(os.path.join(root, "x")).rel, "x")
        deep = "../" * 30 + "hallgoose-nowhere/x"
        self.assertEqual(r.resolve(deep).kind, "outside")


if __name__ == "__main__":
    unittest.main()
