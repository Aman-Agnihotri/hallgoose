"""Phase 3: hallgoose doctor, run through the installed command line with a throwaway home
for every harness's user settings, so each check sees exactly the state the test sets up."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from helpers import BASH, KIT, InstalledProject, bash_first_env, git, rmtree, run
from hallgoose import doctor as D


class DoctorTest(unittest.TestCase):
    harnesses = ("claude", "codex", "antigravity")

    def setUp(self):
        self.p = InstalledProject(self.harnesses)
        self.addCleanup(self.p.close)
        self.homes = Path(self.p.tmp) / "homes"
        for d in ("claude", "codex", "managed", "user"):
            (self.homes / d).mkdir(parents=True)
        self.env = {"CLAUDE_CONFIG_DIR": str(self.homes / "claude"), "CODEX_HOME": str(self.homes / "codex"),
                    "HALLGOOSE_CLAUDE_MANAGED_DIR": str(self.homes / "managed"), "HOME": str(self.homes / "user"),
                    "USERPROFILE": str(self.homes / "user"), "GH_TOKEN": "", "GITHUB_TOKEN": "",
                    "HALLGOOSE_GITHUB_API": "http://127.0.0.1:9", **bash_first_env()}

    # ---- helpers

    def doctor(self, *args, env=None):
        e = dict(self.env, **(env or {}))
        p = self.p.bin("doctor", "--json", *args, env=e)
        try:
            return json.loads(p.stdout), p
        except ValueError:
            self.fail(f"doctor printed no JSON (exit {p.returncode}):\n{p.stdout}\n{p.stderr}")

    def row(self, report, harness, rid):
        rows = report["general"] if harness == "general" else report["remote"] if harness == "remote" else report["harnesses"][harness]
        for r in rows:
            if r["id"] == rid:
                return r
        self.fail(f"no row {rid} for {harness}: {[r['id'] for r in rows]}")

    def trust_claude(self):
        (self.homes / "claude" / ".claude.json").write_text(
            json.dumps({"projects": {self.p.root: {"hasTrustDialogAccepted": True}}}), encoding="utf-8")

    def trust_codex(self, hooks=True, extra=""):
        root = self.p.root.replace("\\", "/")
        lines = [extra, f'[projects."{root}"]', 'trust_level = "trusted"']
        if hooks:
            for i, ev in enumerate(("pre_tool_use", "stop", "subagent_stop", "session_start")):
                key = f"{root}/.codex/hooks.json:{ev}:0:0"
                lines += [f'[hooks.state."{key}"]', f'trusted_hash = "sha256:{i:064x}"']
        (self.homes / "codex" / "config.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")


class Matrix(DoctorTest):
    def test_fresh_install_needs_trust(self):
        report, p = self.doctor()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertEqual(list(report["harnesses"]), list(self.harnesses))
        self.assertEqual(self.row(report, "general", "install")["status"], D.OK)
        self.assertEqual(self.row(report, "general", "policy")["status"], D.OK)
        self.assertEqual(self.row(report, "general", "ignore")["status"], D.OK)
        self.assertEqual(self.row(report, "general", "pre-commit")["status"], D.OK)
        claude = self.row(report, "claude", "hooks")
        self.assertEqual((claude["status"], claude["attention"]), (D.GAP, True))
        self.assertIn("not trusted", claude["detail"])
        self.assertIn("so Claude Code may ignore the project's hooks", claude["detail"])
        codex = self.row(report, "codex", "hooks")
        self.assertEqual((codex["status"], codex["attention"]), (D.GAP, True))
        self.assertIn("not trusted", codex["detail"])
        # Findings that follow from one cause do not count twice.
        self.assertFalse(self.row(report, "codex", "shell")["attention"])

    def test_trusted_everything_needs_no_attention(self):
        self.trust_claude()
        self.trust_codex()
        report, p = self.doctor()
        self.assertEqual(p.returncode, 0, json.dumps(report, indent=1)[:3000])
        for h in self.harnesses:
            self.assertEqual(self.row(report, h, "installed")["status"], D.OK, h)
        self.assertEqual(self.row(report, "claude", "hooks")["status"], D.UNVERIFIED)
        self.assertEqual(self.row(report, "codex", "hooks")["status"], D.UNVERIFIED)
        self.assertEqual(self.row(report, "codex", "sandbox")["status"], D.UNVERIFIED)
        self.assertIn(":workspace", self.row(report, "codex", "sandbox")["detail"])
        self.assertEqual(self.row(report, "codex", "subagent")["status"], D.GAP)     # a known gap, no fix
        self.assertFalse(self.row(report, "codex", "subagent")["attention"])
        self.assertEqual(self.row(report, "codex", "failure")["status"], D.GAP)
        self.assertEqual(self.row(report, "antigravity", "sandbox")["status"], D.NA)
        self.assertEqual(report["attention"], 0)

    @unittest.skipUnless(BASH, "the hook commands need bash")
    def test_installed_hook_commands_run(self):
        report, _ = self.doctor()
        for h in self.harnesses:
            r = self.row(report, h, "wrapper")
            self.assertEqual(r["status"], D.OK, f"{h}: {r['detail']}")
        # doctor's own run leaves no receipt: only a real harness session counts.
        self.assertFalse((Path(self.p.home) / "canary").exists())

    @unittest.skipUnless(BASH, "the hook commands need bash")
    def test_a_broken_engine_shows_in_the_hook_run(self):
        (self.p.hg / "bin" / "hallgoose").rename(self.p.hg / "bin" / "hallgoose.off")
        self.addCleanup(lambda: (self.p.hg / "bin" / "hallgoose.off").rename(self.p.hg / "bin" / "hallgoose"))
        e = dict(os.environ, **self.env, HALLGOOSE_HOME=self.p.home)
        p = subprocess.run([sys.executable, "-I", str(KIT / "core" / "hallgoose" / "bin" / "hallgoose"), "doctor", "--json",
                            "--root", self.p.root], capture_output=True, text=True, env=e, timeout=300)
        report = json.loads(p.stdout)
        r = self.row(report, "claude", "wrapper")
        self.assertEqual((r["status"], r["attention"]), (D.GAP, True), r)
        self.assertIn("engine is missing", r["detail"])

    def test_text_output(self):
        p = self.p.bin("doctor", "--ascii", "--no-hook-run", env=self.env)
        self.assertEqual(p.returncode, 1)
        self.assertIn("HONK.", p.stdout)
        self.assertIn("Claude  Codex   Antigravity", p.stdout)
        self.assertIn("fix: start 'claude' in this folder once", p.stdout)
        p.stdout.encode("ascii")


class ClaudeChecks(DoctorTest):
    harnesses = ("claude",)

    def setUp(self):
        super().setUp()
        self.trust_claude()

    def test_disable_all_hooks_anywhere(self):
        for where in (self.homes / "claude" / "settings.json", Path(self.p.root) / ".claude" / "settings.local.json"):
            with self.subTest(where=where):
                where.write_text('{"disableAllHooks": true}', encoding="utf-8")
                r = self.row(self.doctor("--no-hook-run")[0], "claude", "hooks")
                self.assertEqual(r["status"], D.GAP)
                self.assertIn("disableAllHooks", r["detail"])
                where.unlink()

    def test_managed_only_hooks(self):
        (self.homes / "managed" / "managed-settings.d").mkdir()
        (self.homes / "managed" / "managed-settings.d" / "10-org.json").write_text('{"allowManagedHooksOnly": true}', encoding="utf-8")
        r = self.row(self.doctor("--no-hook-run")[0], "claude", "hooks")
        self.assertEqual(r["status"], D.GAP)
        self.assertIn("allowManagedHooksOnly", r["detail"])

    def test_parent_folder_trust_counts(self):
        (self.homes / "claude" / ".claude.json").write_text(
            json.dumps({"projects": {str(Path(self.p.root).parent): {"hasTrustDialogAccepted": True}}}), encoding="utf-8")
        self.assertEqual(self.row(self.doctor("--no-hook-run")[0], "claude", "hooks")["status"], D.UNVERIFIED)

    def test_linked_worktree_inherits_main_checkout_trust(self):
        self.p.commit_all()
        wt = os.path.join(self.p.tmp, "linked-wt")
        git(self.p.root, "worktree", "add", "-q", "-b", "linked-wt", wt)
        state = {"projects": {self.p.root: {"hasTrustDialogAccepted": True}}}
        self.assertTrue(D.claude_trusted(wt, state))
        self.assertFalse(D.claude_trusted(wt, {"projects": {}}))
        # doctor run inside the linked worktree sees main-checkout trust
        p = run([sys.executable, "-I", str(Path(wt) / ".hallgoose" / "bin" / "hallgoose"),
                 "doctor", "--json", "--no-hook-run"],
                wt, env=dict(self.env, HALLGOOSE_HOME=self.p.home))
        report = json.loads(p.stdout)
        row = next(r for r in report["harnesses"]["claude"] if r["id"] == "hooks")
        self.assertEqual((row["status"], row["attention"]), (D.UNVERIFIED, False), row)
        # Without main-checkout trust, the linked worktree reports the updated wording
        (self.homes / "claude" / ".claude.json").write_text(json.dumps({"projects": {}}), encoding="utf-8")
        p2 = run([sys.executable, "-I", str(Path(wt) / ".hallgoose" / "bin" / "hallgoose"),
                  "doctor", "--json", "--no-hook-run"],
                 wt, env=dict(self.env, HALLGOOSE_HOME=self.p.home))
        report2 = json.loads(p2.stdout)
        row2 = next(r for r in report2["harnesses"]["claude"] if r["id"] == "hooks")
        self.assertEqual((row2["status"], row2["attention"]), (D.GAP, True), row2)
        self.assertIn("so Claude Code may ignore the project's hooks", row2["detail"])

    def test_unrelated_clone_nested_and_forged_repos_do_not_inherit_trust(self):
        self.p.commit_all()
        wt = Path(self.p.tmp) / "linked-wt-neg"
        git(self.p.root, "worktree", "add", "-q", "-b", "linked-wt-neg", str(wt))
        state = {"projects": {self.p.root: {"hasTrustDialogAccepted": True}}}

        # Unrelated repository
        unrelated = Path(self.p.tmp) / "unrelated-repo"
        unrelated.mkdir()
        git(str(unrelated), "init", "-q")
        self.assertFalse(D.claude_trusted(str(unrelated), state))

        # Separate clone of the trusted repository (same repo history, own .git directory)
        clone = Path(self.p.tmp) / "separate-clone"
        shutil.copytree(self.p.root, clone)
        self.assertFalse(D.claude_trusted(str(clone), state))

        # Nested git repository inside the linked worktree
        nested = wt / "nested-repo"
        nested.mkdir()
        git(str(nested), "init", "-q")
        self.assertFalse(D.claude_trusted(str(nested), state))

        # Submodule-style .git file pointing into main/.git/modules/sub (not worktrees/)
        mod_dir = Path(self.p.root) / ".git" / "modules" / "sub"
        mod_dir.mkdir(parents=True)
        sub = Path(self.p.tmp) / "sub-checkout"
        sub.mkdir()
        (sub / ".git").write_text(f"gitdir: {mod_dir}\n", encoding="utf-8")
        self.assertFalse(D.claude_trusted(str(sub), state))

        # Forged .git file pointing at the real linked worktree's gitdir (reverse pointer mismatches)
        forged = Path(self.p.tmp) / "forged-wt"
        forged.mkdir()
        wt_gitdir = Path(self.p.root) / ".git" / "worktrees" / "linked-wt-neg"
        (forged / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
        self.assertFalse(D.claude_trusted(str(forged), state))

        # Bare repository: trusting the bare repo's parent dir must not trust a linked worktree
        bare_parent = Path(self.p.tmp) / "bare-host"
        bare_parent.mkdir()
        bare_repo = bare_parent / "origin.git"
        shutil.copytree(Path(self.p.root) / ".git", bare_repo)
        git(str(bare_repo), "config", "--bool", "core.bare", "true")
        bare_wt = Path(self.p.tmp) / "bare-wt"
        git(str(bare_repo), "worktree", "add", "-q", "--detach", str(bare_wt), "HEAD")
        bare_state = {"projects": {str(bare_parent): {"hasTrustDialogAccepted": True}}}
        self.assertFalse(D.claude_trusted(str(bare_wt), bare_state))

        # Bare-hub repository literally named .git (core.bare = true, no main working tree)
        hub_parent = Path(self.p.tmp) / "bare-hub"
        hub_parent.mkdir()
        hub_git = hub_parent / ".git"
        shutil.copytree(Path(self.p.root) / ".git", hub_git)
        git(str(hub_git), "config", "--bool", "core.bare", "true")
        hub_wt = Path(self.p.tmp) / "bare-hub-wt"
        git(str(hub_git), "worktree", "add", "-q", "--detach", str(hub_wt), "HEAD")
        hub_state = {"projects": {str(hub_parent): {"hasTrustDialogAccepted": True}}}
        self.assertFalse(D.claude_trusted(str(hub_wt), hub_state))

    def test_linked_worktree_relative_paths_parent_trust_and_explicit_false(self):
        self.p.commit_all()
        # Copy main into a nested parent dir so we can trust that parent while wt lives outside it
        outer = Path(self.p.tmp) / "trusted-parent"
        main_dir = outer / "My Repo"
        shutil.copytree(self.p.root, main_dir)
        wt = Path(self.p.tmp) / "outside space wt"
        git(str(main_dir), "worktree", "add", "-q", "--detach", str(wt))
        # Rewrite forward and reverse pointers as relative paths (portable across Git < 2.48)
        wt_gitdir = Path((wt / ".git").read_text(encoding="utf-8").split(":", 1)[1].strip())
        (wt / ".git").unlink()
        (wt / ".git").write_text(f"gitdir: {os.path.relpath(wt_gitdir, wt)}\n", encoding="utf-8")
        (wt_gitdir / "gitdir").write_text(f"{os.path.relpath(wt / '.git', wt_gitdir)}\n", encoding="utf-8")

        # 1. Explicit wt=False with main=True (real-world .claude.json shape)
        main_key = str(main_dir).swapcase() if os.name == "nt" else str(main_dir)
        state = {"projects": {
            str(wt): {"hasTrustDialogAccepted": False},
            main_key: {"hasTrustDialogAccepted": True},
        }}
        self.assertTrue(D.claude_trusted(str(wt), state))

        # 2. Main checkout trusted via its parent folder while linked worktree is outside that parent
        parent_state = {"projects": {str(outer): {"hasTrustDialogAccepted": True}}}
        self.assertTrue(D.claude_trusted(str(wt), parent_state))

        # 3. Missing config in main/.git fails closed
        cfg = main_dir / ".git" / "config"
        saved = cfg.read_bytes()
        cfg.unlink()
        try:
            self.assertFalse(D.claude_trusted(str(wt), state))
        finally:
            cfg.write_bytes(saved)

        # 4. Valid non-bare Git config forms (continued value, split quotes, 0k) still inherit trust
        for bare_line in ("bare = \\\n\tfalse", 'bare = "fa"lse', "bare = 0k"):
            with self.subTest(bare_line=bare_line):
                cfg.write_text(saved.decode("utf-8").replace("bare = false", bare_line), encoding="utf-8")
                self.assertTrue(D.claude_trusted(str(wt), state))
        cfg.write_bytes(saved)

    def test_bare_config_syntax_includes_and_separate_git_dir_rejected(self):
        self.p.commit_all()
        # 1. Bare-hub .git with tricky valid Git config syntax must stay rejected
        hub = Path(self.p.tmp) / "hub-syntax"
        hub.mkdir()
        shutil.copytree(Path(self.p.root) / ".git", hub / ".git")
        cfg = hub / ".git" / "config"
        base_cfg = cfg.read_text(encoding="utf-8")
        wt = Path(self.p.tmp) / "hub-syntax-wt"
        git(str(hub / ".git"), "config", "--bool", "core.bare", "true")
        git(str(hub / ".git"), "worktree", "add", "-q", "--detach", str(wt), "HEAD")
        hub_state = {"projects": {str(hub): {"hasTrustDialogAccepted": True}}}

        tricky_configs = [
            # Line continuation hiding bare = false in comment value
            base_cfg.replace("bare = false", "bare = true\n\tcomment = hi\\\nbare = false"),
            # Line continuation hiding [other] so subsequent bare = true stays in [core]
            base_cfg.replace("bare = false", "foo = bar \\\n\t[other]\n\tbare = true"),
            # Line continuation in [other] hiding [core] before bare = false
            base_cfg.replace("bare = false", "bare = true\n[other]\n\tfoo = bar\\\n[core]\n\tbare = false"),
            # Multiple section headers on one line
            "[other] [core]\n\tbare = true\n",
            "[other] [core] bare = true\n",
            '[core ""] [core]\n\tbare = true\n',
            '[other "a]"] [core]\n\tbare = true\n',
            # Non-Git vertical-tab separator inside comment
            "[core]\n\tbare = true\n\t# comment\x0bbare = false\n",
            # [include] / [includeIf] fail closed
            base_cfg + "\n[include]\n\tpath = bare.inc\n",
            base_cfg + '\n[includeIf "gitdir:./"]\n\tpath = bare.inc\n',
        ]
        for idx, text in enumerate(tricky_configs):
            with self.subTest(case=idx):
                cfg.write_text(text, encoding="utf-8")
                self.assertFalse(D.claude_trusted(str(wt), hub_state))

        # 2. core.worktree (--separate-git-dir with core.worktree set): trusting the .git holder dir must NOT trust wt
        holder = Path(self.p.tmp) / "sep-holder"
        holder.mkdir()
        sep_main = Path(self.p.tmp) / "sep-main"
        sep_main.mkdir()
        git(str(sep_main), "init", "-q", "--separate-git-dir", str(holder / ".git"))
        git(str(sep_main), "config", "core.worktree", str(sep_main))
        git(str(sep_main), "config", "user.email", "t@example.com")
        git(str(sep_main), "config", "user.name", "Test")
        (sep_main / "f.txt").write_text("hi\n", encoding="utf-8")
        git(str(sep_main), "add", "f.txt")
        git(str(sep_main), "commit", "-q", "-m", "init")
        sep_wt = Path(self.p.tmp) / "sep-wt"
        git(str(sep_main), "worktree", "add", "-q", "--detach", str(sep_wt), "HEAD")
        self.assertFalse(D.claude_trusted(str(sep_wt), {"projects": {str(holder): {"hasTrustDialogAccepted": True}}}))

    def test_custom_agent_with_a_builtin_name(self):
        agents = Path(self.p.root) / ".claude" / "agents"
        agents.mkdir()
        (agents / "explorer.md").write_text("---\nname: Explore\ntools: Bash, Write\n---\nI explore.\n", encoding="utf-8")
        r = self.row(self.doctor("--no-hook-run")[0], "claude", "subagent")
        self.assertEqual(r["status"], D.UNVERIFIED)
        self.assertIn("custom agents taking built-in names (denied): Explore", r["detail"])
        cfg = self.p.hg / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace(
            'allowed = []        # opt-in examples', 'allowed = ["Explore"]        # opt-in examples'), encoding="utf-8")
        r = self.row(self.doctor("--no-hook-run")[0], "claude", "subagent")
        self.assertEqual((r["status"], r["attention"]), (D.GAP, True), r)
        self.assertIn("built-in name Explore", r["detail"])

    def test_builtin_opt_in_is_unverified(self):
        cfg = self.p.hg / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8").replace(
            'allowed = []        # opt-in examples', 'allowed = ["Plan"]        # opt-in examples'), encoding="utf-8")
        r = self.row(self.doctor("--no-hook-run")[0], "claude", "subagent")
        self.assertEqual(r["status"], D.UNVERIFIED)
        self.assertIn("built-in Plan allowed", r["detail"])

    @unittest.skipUnless(BASH, "the hook commands need bash")
    def test_canary_receipt_from_the_shipped_hook_command(self):
        from test_adapters import run_shipped, shipped_hook
        env = {"HALLGOOSE_HOME": self.p.home, "CLAUDE_PROJECT_DIR": self.p.root, "HALLGOOSE_NO_RECEIPT": ""}
        root = self.p.root.replace("\\", "/")
        for tool, tin in (("Write", {"file_path": f"{root}/.hallgoose/.canary", "content": "honk"}),
                          ("Bash", {"command": "echo honk > .hallgoose/.canary"})):
            pl = {"session_id": "s", "cwd": self.p.root, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tin}
            rc, out, text = run_shipped([BASH, "-c", shipped_hook("claude", "pre-tool")], self.p.root, env, json.dumps(pl).encode())
            self.assertEqual(rc, 0, text)
            self.assertIn("[canary]", text)
        report, _ = self.doctor("--no-hook-run")
        self.assertEqual(self.row(report, "claude", "canary")["status"], D.OK)
        self.assertEqual(self.row(report, "claude", "shell")["status"], D.OK)
        self.assertEqual(self.row(report, "claude", "write")["status"], D.OK)
        self.assertEqual(self.row(report, "claude", "hooks")["status"], D.OK)
        # A changed hook makes the receipt stale.
        settings = Path(self.p.root) / ".claude" / "settings.json"
        data = json.loads(settings.read_text(encoding="utf-8"))
        data["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 29
        settings.write_text(json.dumps(data), encoding="utf-8")
        report, _ = self.doctor("--no-hook-run")
        self.assertEqual(self.row(report, "claude", "canary")["status"], D.UNVERIFIED)
        self.assertIn("changed since", self.row(report, "claude", "canary")["detail"])
        self.assertNotEqual(self.row(report, "claude", "shell")["status"], D.OK)

    def test_canary_prompt(self):
        p = self.p.bin("doctor", "--canary", env=self.env)
        self.assertEqual(p.returncode, 0)
        self.assertIn(".hallgoose/.canary", p.stdout)
        self.assertIn("write: not run", p.stdout)
        p = self.p.bin("doctor", "--cockpit", "t3code", env=self.env)
        self.assertEqual(p.returncode, 0)
        self.assertIn("echo honk > .hallgoose/.canary.t3code ", p.stdout)
        self.assertEqual(self.p.bin("doctor", "--cockpit", "T3 Code", env=self.env).returncode, 2)

    def canary_calls(self, root, target, kinds=("write", "shell")):
        from test_adapters import run_shipped, shipped_hook
        env = {"HALLGOOSE_HOME": self.p.home, "CLAUDE_PROJECT_DIR": root, "HALLGOOSE_NO_RECEIPT": ""}
        texts = []
        for kind in kinds:
            tool, tin = (("Write", {"file_path": f"{root.replace(chr(92), '/')}/{target}", "content": "honk"}) if kind == "write"
                         else ("Bash", {"command": f"echo honk > {target}"}))
            pl = {"session_id": "s", "cwd": root, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tin}
            rc, out, text = run_shipped([BASH, "-c", shipped_hook("claude", "pre-tool")], root, env, json.dumps(pl).encode())
            self.assertEqual(rc, 0, text)
            texts.append(text)
        return texts

    @unittest.skipUnless(BASH, "the hook commands need bash")
    def test_a_deny_for_another_reason_is_no_receipt(self):
        cfg = self.p.hg / "config.toml"
        good = cfg.read_bytes()
        cfg.write_bytes(good + b"\n[broken\n")               # every call is denied now, the canary too
        for text in self.canary_calls(self.p.root, ".hallgoose/.canary"):
            self.assertNotIn("[canary]", text)
        cfg.write_bytes(good)
        report, _ = self.doctor("--no-hook-run")
        self.assertEqual(self.row(report, "claude", "canary")["status"], D.UNVERIFIED)
        self.assertNotEqual(self.row(report, "claude", "shell")["status"], D.OK)

    @unittest.skipUnless(BASH, "the hook commands need bash")
    def test_receipts_belong_to_their_worktree_and_cockpit(self):
        self.p.commit_all()
        wt = os.path.join(self.p.tmp, "second")
        git(self.p.root, "worktree", "add", "-q", "-b", "other", wt)
        for text in self.canary_calls(self.p.root, ".hallgoose/.canary.t3code"):
            self.assertIn("[canary]", text)
        self.canary_calls(self.p.root, ".hallgoose/.canary.terminal", kinds=("write",))
        report, _ = self.doctor("--no-hook-run")
        row = self.row(report, "claude", "canary")
        self.assertEqual(row["status"], D.OK)
        self.assertIn("t3code (", row["detail"])
        self.assertIn("partly: terminal (write only)", row["detail"])
        # The other worktree has its own hooks and trust: nothing is verified there.
        e = dict(self.env)
        p = run([sys.executable, "-I", str(Path(wt) / ".hallgoose" / "bin" / "hallgoose"), "doctor", "--json", "--no-hook-run"],
                wt, env=dict(e, HALLGOOSE_HOME=self.p.home))
        other = json.loads(p.stdout)
        row = next(r for r in other["harnesses"]["claude"] if r["id"] == "canary")
        self.assertEqual(row["status"], D.UNVERIFIED)
        self.assertIn("not run in this worktree", row["detail"])


class CodexChecks(DoctorTest):
    harnesses = ("codex",)

    def test_trust_states(self):
        self.trust_codex(hooks=False)
        r = self.row(self.doctor("--no-hook-run")[0], "codex", "hooks")
        self.assertEqual((r["status"], r["attention"]), (D.GAP, True))
        self.assertIn("4 of 4 hallgoose hooks have no recorded trust", r["detail"])
        self.trust_codex()
        self.assertEqual(self.row(self.doctor("--no-hook-run")[0], "codex", "hooks")["status"], D.UNVERIFIED)
        cfg = self.homes / "codex" / "config.toml"
        cfg.write_text(cfg.read_text(encoding="utf-8") + "enabled = false\n", encoding="utf-8")
        r = self.row(self.doctor("--no-hook-run")[0], "codex", "hooks")
        self.assertIn("disabled in /hooks", r["detail"])

    def test_codex_linked_worktree_does_not_inherit_main_trust(self):
        self.p.commit_all()
        wt = Path(self.p.tmp) / "codex-linked-wt"
        git(self.p.root, "worktree", "add", "-q", "-b", "codex-linked-wt", str(wt))
        self.trust_codex()
        user_cfg, _ = D._toml(self.homes / "codex" / "config.toml")
        self.assertTrue(D.codex_trusted(self.p.root, user_cfg))
        self.assertFalse(D.codex_trusted(str(wt), user_cfg))

    def test_hooks_feature_off(self):
        self.trust_codex(extra="[features]\nhooks = false\n")
        r = self.row(self.doctor("--no-hook-run")[0], "codex", "hooks")
        self.assertEqual(r["status"], D.GAP)
        self.assertIn("turns hooks off in your config", r["detail"])

    def test_effective_permissions(self):
        self.trust_codex(extra='default_permissions = ":danger-full-access"\n')
        r = self.row(self.doctor("--no-hook-run")[0], "codex", "sandbox")
        self.assertEqual(r["status"], D.UNVERIFIED)          # the trusted project layer wins
        self.assertIn(":workspace", r["detail"])
        self.trust_codex(extra='sandbox_mode = "danger-full-access"\n')
        r = self.row(self.doctor("--no-hook-run")[0], "codex", "sandbox")
        self.assertEqual((r["status"], r["attention"]), (D.GAP, True))
        self.assertIn("ignores default_permissions", r["detail"])

    def test_strict_mode_is_refused_and_says_why(self):
        self.trust_codex()
        self.p.set_mode("strict")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/*.md\n", encoding="utf-8")
        report, p = self.doctor("--no-hook-run")
        self.assertEqual(p.returncode, 1)
        r = self.row(report, "codex", "strict")
        self.assertEqual(r["status"], D.GAP)
        self.assertIn("cannot be represented exactly (docs/*.md)", r["detail"])
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\nREADME.md\n", encoding="utf-8")
        r = self.row(self.doctor("--no-hook-run")[0], "codex", "strict")
        self.assertIn("no scope-compiled profile exists yet", r["detail"])

    def test_exact_for_codex(self):
        for g, want in (("docs/**", True), ("docs/", True), ("README.md", True), ("apps/api/src/payments/*.ts", False),
                        ("src/**/test", False), ("**", False), ("a/[bc]", False)):
            self.assertEqual(D.exact_for_codex(g), want, g)


class GeneralChecks(DoctorTest):
    harnesses = ("antigravity",)

    def test_state_files_must_be_ignored(self):
        (self.p.hg / ".gitignore").unlink()
        r = self.row(self.doctor("--no-hook-run")[0], "general", "ignore")
        self.assertEqual((r["status"], r["attention"]), (D.GAP, True))

    def test_pre_commit_not_wired(self):
        git(self.p.root, "config", "--unset", "core.hooksPath")
        r = self.row(self.doctor("--no-hook-run")[0], "general", "pre-commit")
        self.assertEqual(r["status"], D.GAP)
        self.assertIn("core.hooksPath", r["fix"])

    def test_edited_file_and_branch(self):
        f = Path(self.p.root) / "scripts" / "checks" / "run.sh"
        f.write_bytes(f.read_bytes() + b"\n# mine\n")
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")
        report, _ = self.doctor("--no-hook-run")
        self.assertIn("scripts/checks/run.sh was edited", self.row(report, "general", "install")["detail"])
        self.assertEqual(self.row(report, "general", "branch")["status"], D.GAP)

    def test_roles_local_may_only_set_models(self):
        (self.p.hg / "roles.local.toml").write_text('[enforcement]\nmode = "audit"\n', encoding="utf-8")
        r = self.row(self.doctor("--no-hook-run")[0], "general", "policy")
        self.assertEqual(r["status"], D.GAP)
        self.assertIn("may only set [models]", r["detail"])

    def test_not_installed(self):
        d = tempfile.mkdtemp(prefix="hallgoose-empty-")
        self.addCleanup(rmtree, d)
        p = run([sys.executable, "-I", str(self.p.hg / "bin" / "hallgoose"), "doctor", "--root", d], d)
        self.assertEqual(p.returncode, 1)
        self.assertIn("not installed", p.stdout)


def contents(text: str):
    import base64
    return (200, {"encoding": "base64", "content": base64.b64encode(text.encode("utf-8")).decode()})


class FakeGitHub(BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self):  # noqa: N802
        code, body = self.routes.get(self.path, (404, {"message": "Not Found"}))
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class RemoteChecks(DoctorTest):
    harnesses = ("claude",)

    def setUp(self):
        super().setUp()
        self.server = HTTPServer(("127.0.0.1", 0), FakeGitHub)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.env.update(HALLGOOSE_GITHUB_API=f"http://127.0.0.1:{self.server.server_port}", GH_TOKEN="test-token",
                        NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
        git(self.p.root, "remote", "add", "origin", "https://github.com/acme/app.git")
        FakeGitHub.routes = {"/repos/acme/app": (200, {"default_branch": "main"})}

    def test_nothing_required(self):
        report, p = self.doctor("--remote", "--no-hook-run")
        self.assertEqual(self.row(report, "remote", "required-check")["status"], D.GAP)
        self.assertEqual(self.row(report, "remote", "code-owner")["status"], D.GAP)
        self.assertEqual(self.row(report, "remote", "codeowners")["status"], D.GAP)

    def test_ruleset_requires_both(self):
        FakeGitHub.routes["/repos/acme/app/rules/branches/main"] = (200, [
            {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "guardrails"}]}},
            {"type": "pull_request", "parameters": {"require_code_owner_review": True}}])
        template = (KIT / "core" / "templates" / "CODEOWNERS").read_text(encoding="utf-8")
        FakeGitHub.routes["/repos/acme/app/contents/.github%2FCODEOWNERS?ref=main"] = contents(template)
        FakeGitHub.routes["/repos/acme/app/contents/.github/CODEOWNERS?ref=main"] = contents(template)
        report, _ = self.doctor("--remote", "--no-hook-run")
        self.assertEqual(self.row(report, "remote", "required-check")["status"], D.OK)
        self.assertEqual(self.row(report, "remote", "code-owner")["status"], D.OK)
        self.assertIn("@your-handle", self.row(report, "remote", "codeowners")["detail"])
        self.serve_codeowners(template.replace("@your-handle", "@aman"))
        self.assertEqual(self.row(self.doctor("--remote", "--no-hook-run")[0], "remote", "codeowners")["status"], D.OK)

    def serve_codeowners(self, text, place=".github/CODEOWNERS", errors=()):
        for k in [k for k in FakeGitHub.routes if "/contents/" in k or "/codeowners/" in k]:
            del FakeGitHub.routes[k]
        FakeGitHub.routes[f"/repos/acme/app/contents/{place}?ref=main"] = contents(text)
        FakeGitHub.routes["/repos/acme/app/codeowners/errors?ref=main"] = (200, {"errors": list(errors)})

    def codeowners(self):
        return self.row(self.doctor("--remote", "--no-hook-run")[0], "remote", "codeowners")

    def test_codeowners_is_judged_as_github_applies_it(self):
        owned = (KIT / "core" / "templates" / "CODEOWNERS").read_text(encoding="utf-8").replace("@your-handle", "@aman")
        # A later ownerless rule takes .hallgoose/ away again (the last match wins).
        self.serve_codeowners(owned + "/.hallgoose/\n")
        r = self.codeowners()
        self.assertEqual((r["status"], r["attention"]), (D.GAP, True))
        self.assertIn("has no owners", r["detail"])
        # An ownerless .hallgoose/ rule on its own, as in the review.
        self.serve_codeowners("/.hallgoose/\n")
        self.assertEqual(self.codeowners()["status"], D.GAP)
        # Partial coverage is not coverage.
        self.serve_codeowners("/.hallgoose/config.toml @aman\n")
        r = self.codeowners()
        self.assertEqual(r["status"], D.GAP)
        self.assertIn(".hallgoose/roles.toml (no rule)", r["detail"])
        # .github/CODEOWNERS wins over the root file, which GitHub never reads when both exist.
        self.serve_codeowners("* @aman\n")
        FakeGitHub.routes["/repos/acme/app/contents/CODEOWNERS?ref=main"] = contents("/.hallgoose/\n")
        self.assertEqual(self.codeowners()["status"], D.OK)
        # A root CODEOWNERS is used only when .github/ has none; the local copy does not count.
        self.serve_codeowners("* @aman\n", place="CODEOWNERS")
        (Path(self.p.root) / ".github").mkdir(exist_ok=True)
        (Path(self.p.root) / ".github" / "CODEOWNERS").write_text("/.hallgoose/\n", encoding="utf-8")
        r = self.codeowners()
        self.assertEqual(r["status"], D.OK)
        self.assertIn("CODEOWNERS gives every policy path a real owner (on main)", r["detail"])
        # Owners GitHub reports as invalid do not count, and unsupported syntax is unverified.
        self.serve_codeowners("* @ghost\n", errors=[{"line": 1, "kind": "Unknown owner", "message": "Unknown owner on line 1"}])
        self.assertEqual(self.codeowners()["status"], D.GAP)
        self.serve_codeowners("* @aman\n!/docs/\n")
        self.assertEqual(self.codeowners()["status"], D.UNVERIFIED)
        # An ownerless exception for one real scope file (GitHub supports these) is not coverage,
        # whichever scope it names: doctor checks every scope file on the branch.
        owned_all = (KIT / "core" / "templates" / "CODEOWNERS").read_text(encoding="utf-8").replace("@your-handle", "@aman")
        self.serve_codeowners(owned_all + "/.hallgoose/scopes/example.txt\n")
        FakeGitHub.routes["/repos/acme/app/contents/.hallgoose/scopes?ref=main"] = (200, [
            {"name": "example.txt", "type": "file"}, {"name": "tooling.txt", "type": "file"}])
        r = self.codeowners()
        self.assertEqual(r["status"], D.GAP)
        self.assertIn(".hallgoose/scopes/example.txt (line", r["detail"])
        self.serve_codeowners(owned_all)
        FakeGitHub.routes["/repos/acme/app/contents/.hallgoose/scopes?ref=main"] = (200, [{"name": "example.txt", "type": "file"}])
        self.assertEqual(self.codeowners()["status"], D.OK)
        FakeGitHub.routes["/repos/acme/app/contents/.hallgoose/scopes?ref=main"] = (500, {"message": "boom"})
        self.assertEqual(self.codeowners()["status"], D.UNVERIFIED)
        del FakeGitHub.routes["/repos/acme/app/contents/.hallgoose/scopes?ref=main"]
        # The local check (no --remote) sees the project's own scope files the same way.
        (Path(self.p.root) / ".github" / "CODEOWNERS").write_text(owned_all + "/.hallgoose/scopes/example.txt\n", encoding="utf-8")
        from hallgoose import remote as R
        row = R.codeowners_row(self.p.root)
        self.assertEqual(row.status, D.GAP)
        self.assertIn("example.txt", row.detail)
        # When GitHub's owner check cannot be read, coverage is only unverified.
        self.serve_codeowners("* @aman\n")
        del FakeGitHub.routes["/repos/acme/app/codeowners/errors?ref=main"]
        FakeGitHub.routes["/repos/acme/app/codeowners/errors?ref=main"] = (403, {"message": "nope"})
        self.assertEqual(self.codeowners()["status"], D.UNVERIFIED)

    def test_classic_protection(self):
        FakeGitHub.routes["/repos/acme/app/rules/branches/main"] = (200, [])
        FakeGitHub.routes["/repos/acme/app/branches/main/protection"] = (200, {
            "required_status_checks": {"contexts": [], "checks": [{"context": "guardrails"}]},
            "required_pull_request_reviews": {"require_code_owner_reviews": True}})
        report, _ = self.doctor("--remote", "--no-hook-run")
        self.assertEqual(self.row(report, "remote", "required-check")["status"], D.OK)
        self.assertEqual(self.row(report, "remote", "code-owner")["status"], D.OK)

    def test_unreadable_is_unverified(self):
        FakeGitHub.routes["/repos/acme/app/rules/branches/main"] = (403, {"message": "Resource not accessible"})
        report, _ = self.doctor("--remote", "--no-hook-run")
        self.assertEqual(self.row(report, "remote", "required-check")["status"], D.UNVERIFIED)

    def test_not_github(self):
        git(self.p.root, "remote", "set-url", "origin", "https://gitlab.com/acme/app.git")
        report, _ = self.doctor("--remote", "--no-hook-run")
        self.assertEqual(self.row(report, "remote", "remote")["status"], D.NA)


if __name__ == "__main__":
    unittest.main()
