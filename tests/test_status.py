"""Status from installed copies, with real Git registrations and synthetic canaries."""

import json
import os
from pathlib import Path
import subprocess
import unittest
from contextlib import chdir
from unittest.mock import patch

from helpers import HARNESSES, InstalledProject, git, tree
from hallgoose import canary, cli, dashboard, exchange


class Status(unittest.TestCase):
    def setUp(self):
        self.p = InstalledProject(HARNESSES)
        self.addCleanup(self.p.close)
        self.root = Path(self.p.root).resolve()
        claude = self.root.parent / "claude"
        claude.mkdir()
        (claude / ".claude.json").write_text(json.dumps({"projects": {
            self.p.root: {"hasTrustDialogAccepted": True}
        }}), encoding="utf-8")
        self.env = self.p.env({"CODEX_HOME": str(self.root.parent / "codex"),
                               "CLAUDE_CONFIG_DIR": str(claude),
                               "HALLGOOSE_CLAUDE_MANAGED_DIR": str(self.root.parent / "managed")})
        self.enterContext(patch.dict(os.environ, self.env))

    def command(self, *args, code=0):
        p = self.p.bin("status", *args, "--json", env=self.env)
        self.assertEqual(p.returncode, code, (args, p.stdout, p.stderr))
        self.assertEqual(p.stderr, "")
        self.assertEqual(len(p.stdout.splitlines()), 1)
        result = json.loads(p.stdout)
        self.assertEqual(result["schema_version"], 1)
        self.assertFalse(result["changed"])
        return result

    def enable(self):
        result = self.p.bin("orchestration", "enable", env=self.env)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.p.commit_all()

    def linked(self, name):
        other = self.root.parent / name
        git(self.root, "worktree", "add", "-q", "--detach", str(other))
        (other / ".hallgoose/role-active.txt").write_text("reviewer\n")
        return other

    def receipt(self, root, harness, contents):
        f = canary.receipt_file(root, harness)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(contents), encoding="utf-8")
        return f

    def record(self, root, harness="claude"):
        return {"root": str(root), "time": "2026-12-18T00:00:00Z",
                "fingerprint": canary.fingerprint(root, harness)}

    def test_unassigned_and_invalid_selectors(self):
        row = self.command()["worktrees"][0]
        self.assertIsNone(row["role"])
        self.assertEqual(row["next"], "select_harness")
        self.assertEqual(row["project_access"], "locked")
        for args, error in [
            (("--cockpit",), "INVALID_ARGUMENTS"),
            (("--root", "elsewhere", "--root", self.p.root), "INVALID_ARGUMENTS"),
            (("--cockpit", "t3code", "--cockpit", "terminal"), "INVALID_ARGUMENTS"),
            (("--unknown",), "INVALID_ARGUMENTS"),
            (("--cockpit", "T3 Code"), "INVALID_COCKPIT"),
            (("--role", "reviewer"), "ROLE_NOT_FOUND"),
            (("--role", "unknown"), "INVALID_ROLE"),
            (("--all", "--role", "reviewer"), "INVALID_SELECTION"),
            (("--all", "--harness", "claude"), "INVALID_SELECTION"),
            (("--all", "--cockpit", "terminal", "--require", "canary"), "INVALID_SELECTION"),
            (("--require", "canary"), "INVALID_REQUIREMENT"),
            (("--cockpit", "terminal", "--require", "canary"), "HARNESS_REQUIRED"),
            (("--root", str(self.root / "docs")), "INVALID_ROOT"),
        ]:
            self.assertEqual(self.command(*args, code=2)["error"]["code"], error)
        (self.p.hg / "manifest.json").unlink()
        self.assertEqual(self.command(code=3)["error"]["code"], "NOT_INSTALLED")

    def test_single_adapter_without_orchestration(self):
        project = InstalledProject(("antigravity",))
        self.addCleanup(project.close)
        result = project.bin("status", "--cockpit", "vscode", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)["worktrees"][0]
        self.assertIsNone(row["role"])
        self.assertEqual(row["model"]["harness"], "antigravity")
        self.assertEqual(row["next"], "verify_write")
        self.assertFalse(Path(project.home, "exchange").exists())
        self.assertFalse(Path(project.home, "canary").exists())

    def test_canary_prompt_escapes_root(self):
        root = str(self.root / "folder\nmore\r\x1b[31m\u2028end")
        for kind in canary.KINDS:
            prompt = canary.operation_prompt(kind, "terminal", root)
            self.assertIn(r"folder\nmore\r\x1b[31m\u2028end", prompt)
            self.assertNotIn(root, prompt)

    def test_mixed_cockpits_then_complete_then_stale(self):
        args = ("--harness", "claude", "--cockpit", "t3code", "--require", "canary")
        def read(code):
            data = self.command(*args, code=code)
            self.assertEqual(data["requirement"]["satisfied"], code == 0)
            return data["worktrees"][0]
        row = read(1)
        self.assertEqual(row["next"], "verify_write")
        self.assertIn(str(self.root), row["prompt"])
        self.assertIn("stop and report", row["prompt"].lower())
        self.assertIn("native file-writing tool", row["prompt"])
        self.assertNotIn("echo honk", row["prompt"])
        r = self.record(self.root)
        data = {"terminal": {"shell": r}, "t3code": {"write": r}}
        self.receipt(self.root, "claude", data)
        row = read(1)
        self.assertEqual(row["next"], "verify_shell")
        self.assertIn(str(self.root), row["prompt"])
        self.assertIn("stop and report", row["prompt"].lower())
        self.assertIn("echo honk > .hallgoose/.canary.t3code\n", row["prompt"])
        self.assertNotIn("file-writing", row["prompt"])
        self.assertEqual(self.command(*args[:-2])["worktrees"][0]["checks"][1]["evidence"], "missing")
        data["t3code"]["shell"] = r
        self.receipt(self.root, "claude", data)
        row = read(0)
        self.assertIsNone(row["prompt"])
        self.assertEqual([c["evidence"] for c in row["checks"]], ["observed", "observed"])
        hook = self.root / canary.HOOK_FILES["claude"]["wrappers"][0]
        hook.write_bytes(hook.read_bytes() + b"\n# changed\n")
        self.assertEqual([c["evidence"] for c in read(1)["checks"]], ["stale", "stale"])
        hook.unlink()
        self.assertIsNone(read(1)["prompt"])
        self.assertEqual(read(1)["checks"][0]["reason"], "hook_unavailable")

    def test_installed_hook_round_trip(self):
        env = dict(self.env, CLAUDE_PROJECT_DIR=self.p.root, HALLGOOSE_NO_RECEIPT="")
        args = ("--harness", "claude", "--cockpit", "terminal", "--require", "canary")
        target = ".hallgoose/.canary.terminal"
        for tool, data, code in [
            ("Write", {"file_path": (self.root / target).as_posix(), "content": "honk"}, 1),
            ("Bash", {"command": f"echo honk > {target}"}, 0),
        ]:
            payload = {"cwd": self.p.root, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": data}
            hook = self.p.bin("hook", "claude", "pre-tool", env=env, input=json.dumps(payload))
            self.assertIn("[canary]", hook.stdout)
            row = self.command(*args, code=code)["worktrees"][0]
            self.assertEqual(row["next"], "verify_shell" if code else None)
        self.assertFalse((self.root / target).exists())

    def test_corrupt_old_and_wrong_root_receipts(self):
        args = ("--harness", "claude", "--cockpit", "terminal", "--require", "canary")
        r = self.record(self.root)
        def checks():
            return self.command(*args, code=1)["worktrees"][0]["checks"]
        f = self.receipt(self.root, "claude", {"terminal": {
            "write": dict(r, root=str(self.root.parent)), "shell": {"time": r["time"]}}})
        self.assertEqual([c["reason"] for c in checks()], ["root_mismatch", "root_mismatch"])
        f.write_text("malformed")
        self.assertEqual(checks()[1]["reason"], "receipt_unreadable")
        self.receipt(self.root, "claude", {"terminal": {"write": r, "shell": dict(r, time=7)}})
        self.assertEqual([c["evidence"] for c in checks()], ["observed", "unknown"])

    def test_disabled_hooks_and_unsupported_sandbox(self):
        self.p.write(".claude/settings.local.json", '{"disableAllHooks":true}')
        row = self.command("--harness", "claude", "--cockpit", "terminal")["worktrees"][0]
        self.assertEqual(row["next"], "review_trust")
        self.assertIsNone(row["prompt"])
        row = self.command("--harness", "antigravity", "--cockpit", "t3code")["worktrees"][0]
        self.assertIn("NO_SANDBOX", [i["code"] for i in row["issues"]])
        self.assertEqual(row["next"], "verify_write")

    def test_linked_reviewer_and_local_override(self):
        self.enable()
        target = self.linked("review space")
        args = ("--role", "reviewer", "--cockpit", "t3code")
        row = self.command(*args)["worktrees"][0]
        self.assertTrue(row["detached"] and row["lock_expected"])
        self.assertEqual(row["model"]["source"], "project")
        self.assertEqual(row["root"], str(target))
        self.assertEqual(row["revision"], git(target, "rev-parse", "HEAD").stdout.strip())
        self.assertEqual(self.command(*args, "--root", self.p.root, code=2)["error"]["code"], "ROLE_MISMATCH")
        override = target / ".hallgoose/roles.local.toml"
        override.write_text('[models]\nreviewer = "codex:test"\n')
        r = self.record(target, "codex")
        self.receipt(target, "codex", {"t3code": {"write": r, "shell": r}})
        row = self.command(*args, "--require", "canary")["worktrees"][0]
        self.assertEqual(row["model"], {"harness": "codex", "source": "worktree_local",
                                        "requested": "test", "observed": None})
        self.assertIn("CODEX_PROFILE", [i["code"] for i in row["issues"]])
        override.write_text('[models]\nreviewer = ""\n')
        self.assertEqual(self.command(*args, "--require", "canary", code=1)["worktrees"][0]["next"], "review_model")
        override.write_text('[models]\nreviewer = "codex:test"\n')
        manifest = target / ".hallgoose/manifest.json"
        data = json.loads(manifest.read_bytes())
        data["packages"].remove("codex")
        manifest.write_text(json.dumps(data))
        self.assertEqual(self.command(*args)["worktrees"][0]["next"], "review_install")

    def test_linked_worktree_inherits_main_checkout_claude_trust(self):
        self.enable()
        target = self.root.parent / "impl-linked"
        git(self.root, "worktree", "add", "-q", "--detach", str(target))
        (target / ".hallgoose/role-active.txt").write_text("implementer\n")
        row = self.command("--root", str(target), "--cockpit", "t3code")["worktrees"][0]
        self.assertEqual(row["model"]["harness"], "claude")
        self.assertNotIn("CLAUDE_HOOKS", [i["code"] for i in row["issues"]], row)
        self.assertNotEqual(row["next"], "review_trust")
        # Also verified via project-wide status --all (used by dashboard)
        project = self.command("--all", "--cockpit", "t3code")
        linked_row = next(r for r in project["worktrees"] if r["root"] == str(target))
        self.assertNotIn("CLAUDE_HOOKS", [i["code"] for i in linked_row["issues"]], linked_row)

    def test_ambiguous_and_prunable(self):
        self.enable()
        target = self.linked("review-1")
        other = self.linked("review-2")
        args = ("--role", "reviewer")
        self.assertEqual(self.command(*args, code=2)["error"]["code"], "AMBIGUOUS_ROLE")
        self.assertEqual(self.command(*args, "--root", str(target))["worktrees"][0]["root"], str(target))
        other.rename(other.with_name("disconnected"))
        row = self.command(*args)["worktrees"][0]
        self.assertEqual(row["root"], str(target))
        self.assertIn("PRUNABLE", [i["code"] for i in row["issues"]])

    def test_implementer_packet_header(self):
        self.enable()
        git(self.root, "switch", "-qc", "work/tooling")
        result = self.p.bin("worktree", "adopt", "--packet", "p1", env=self.env)
        self.assertEqual(result.returncode, 0, result.stdout)
        row = self.command()["worktrees"][0]
        self.assertEqual(row["next"], "review_assignment")
        self.assertFalse(row["report_assigned"])
        packet = exchange.directory(self.root) / "packets/p1.md"
        packet.write_text("id: p1\nscope: tooling\nimplementer: work/tooling\n\nprivate body")
        row = self.command()["worktrees"][0]
        self.assertTrue(row["report_assigned"])
        self.assertNotIn("private body", str(row))
        self.assertFalse((packet.parent.parent / "reports/p1").exists())
        self.assertEqual(row["exchange_areas"], ["reports/p1"])
        packet.write_text("id: p1\nscope: tooling\nimplementer: private-value\nprivate body")
        project = self.command("--all")
        row = project["worktrees"][0]
        self.assertEqual(row["packet_header"], {"status": "mismatch", "line": 3})
        self.assertEqual(row["exchange_areas"], [])
        self.assertEqual(row["project_access"], "scoped")
        self.assertFalse(row["report_assigned"])
        self.assertNotIn("private", str(row))
        self.assertIn("line 3", dashboard.overview(project, 80))

    def test_dashboard_from_linked_root(self):
        self.enable()
        target = self.linked("review space")
        git(self.root, "worktree", "lock", "--reason", "private reason", str(target))
        (target / ".hallgoose/roles.local.toml").write_text('[models]\nreviewer = "antigravity:neon"\n')
        r = self.record(target, "antigravity")
        self.receipt(target, "antigravity", {"t3code": {"write": r}, "terminal": {"shell": r}})
        git(self.root, "switch", "-qc", "work/tooling")
        self.assertEqual(self.p.bin("worktree", "adopt", env=self.env).returncode, 0)
        result = self.command("--all", "--root", str(target), "--cockpit", "t3code")
        self.assertEqual(result["selection"]["root"], str(target))
        self.assertEqual(result["summary"], {"registered": 2, "installed": 2, "checks": 4, "observed": 1})
        self.assertNotIn("private reason", str(result))
        impl, review = result["worktrees"]
        self.assertEqual(impl["scope"], "tooling")
        self.assertEqual(review["revision_comparison"], "same")
        self.assertTrue(review["git_locked"])
        self.assertEqual(review["exchange_areas"], ["reviews"])
        self.assertEqual(review["model"]["source"], "worktree_local")
        self.assertEqual([c["evidence"] for c in review["checks"]], ["observed", "missing"])
        self.assertEqual(review["next"], "verify_shell")
        for width in (42, 80, 120):
            text = dashboard.overview(result, width)
            self.assertIn("antigravity:neon", text)
            self.assertIn("review space", text)
            self.assertIn("Git administrative lock", text)
        git(self.root, "commit", "--allow-empty", "--no-verify", "-qm", "new implementation")
        result = self.p.bin("dashboard", "--json", cwd=target, env=self.env)
        self.assertEqual(result.returncode, 0, result.stdout)
        project = json.loads(result.stdout)
        self.assertEqual(project["selection"]["root"], str(target))
        impl, review = project["worktrees"]
        self.assertEqual(review["revision_comparison"], "different")
        self.assertEqual(review["implementation_tip"], impl["revision"])
        self.assertEqual(review["checks"], [])
        self.assertIn("REVIEW_TARGET", [i["code"] for i in review["issues"]])

    def test_project_keeps_broken_and_stale_registrations(self):
        self.enable()
        stale = self.linked("stale")
        stale.rename(stale.with_name("offline"))
        broken = self.linked("broken")
        manifest = broken / ".hallgoose/manifest.json"
        m = json.loads(manifest.read_bytes())
        manifest.write_text("{invalid")
        other = self.linked("other")
        (other / ".hallgoose/roles.local.toml").write_text("[invalid")
        result = self.command("--all", code=3)
        self.assertEqual(result["inspection"], "partial")
        self.assertEqual(sorted(r["status"] for r in result["worktrees"]),
                         ["installed", "invalid", "invalid", "prunable"])
        manifest.write_text(json.dumps(dict(m, hallgoose_version="99.0.0")))
        (other / ".hallgoose/roles.local.toml").unlink()
        result = self.command("--all", code=3)
        self.assertIn("incompatible", [r["status"] for r in result["worktrees"]])
        self.assertIn("Mixed kit versions", dashboard.overview(result, 80))
        manifest.unlink()
        (broken / ".hallgoose/bin/hallgoose").unlink()
        result = self.command("--all")
        self.assertIn("uninstalled", [r["status"] for r in result["worktrees"]])
        self.assertIn("prunable", [r["status"] for r in result["worktrees"]])

    def test_no_implicit_review_target_or_replaced_worktree(self):
        self.enable()
        review = self.linked("review")
        first, second = self.linked("first"), self.linked("second")
        for root in (first, second):
            (root / ".hallgoose/role-active.txt").write_text("implementer\n")
        result = self.command("--all")
        row = next(r for r in result["worktrees"] if r["root"] == str(review))
        self.assertEqual(row["revision_comparison"], "unknown")
        self.assertIsNone(row["implementation_tip"])
        self.assertEqual(sum(r.get("role") == "implementer" for r in result["worktrees"]), 2)
        # Keep Git's worktree registrations intact but replace one checkout's forward pointer.
        # Git for Windows marks the pointer hidden. Open it without creating a new file.
        with (second / ".git").open("r+b") as pointer:
            pointer.write((first / ".git").read_bytes())
            pointer.truncate()
        result = self.command("--all", code=3)
        row = next(r for r in result["worktrees"] if r["root"] == str(second))
        self.assertEqual(row["status"], "external")
        self.assertNotIn("role", row)
        self.assertNotIn("model", row)

    def test_dashboard_control_characters_and_cancellation(self):
        result = self.command("--all")
        result["worktrees"][0]["root"] += "test\x1b[2J\nfake\u202e"
        text = dashboard.overview(result, 40)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\nfake", text)
        self.assertNotIn("\u202e", text)
        with (chdir(self.root), patch("sys.stdin.isatty", return_value=True),
              patch("sys.stdout.isatty", return_value=True), patch("builtins.print"),
              patch("builtins.input", side_effect=[KeyboardInterrupt, EOFError]) as pressed):
            self.assertEqual(cli.main(["dashboard", "--once"]), 0)
            pressed.assert_not_called()
            self.assertEqual(cli.main(["dashboard", "--plain"]), 0)
            self.assertEqual(cli.main(["ui", "--plain"]), 0)
            self.assertEqual(pressed.call_count, 2)

    def test_interactive_navigation_is_read_only(self):
        self.enable()
        a, b = self.linked("review-1"), self.linked("review-2")
        for root in (a, b):
            (root / ".hallgoose/roles.local.toml").write_text('[models]\nreviewer = "antigravity:neon"\n')
        before = tree(self.root.parent)
        with (chdir(self.root), patch.object(subprocess, "run", wraps=subprocess.run) as calls,
              patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True),
              patch("builtins.input", side_effect=["invalid", "c", "t3code", "2", "", "r", "q"]),
              patch("builtins.print") as output):
            self.assertEqual(cli.main(["dashboard", "--plain"]), 0)
        self.assertEqual(calls.call_count, 4)
        for call in calls.call_args_list:
            self.assertEqual(call.args[0], ["git", "-C", str(self.root), "worktree", "list", "--porcelain", "-z"])
        self.assertIn("native file-writing tool", str(output.call_args_list))
        self.assertIn("  Root          " + str(b), [c.args[0] for c in output.call_args_list if c.args])
        self.assertEqual(tree(self.root.parent), before)
        for cmd in (["ui"], ["dashboard", "--once"], ["status", "--all"]):
            p = self.p.bin(*cmd, input="2\nq\n", env=self.env)
            self.assertEqual(p.returncode, 0, p.stdout)
            self.assertNotIn("Number for details", p.stdout)
            self.assertIn("review-1", p.stdout)
            self.assertIn("review-2", p.stdout)
        bad = self.p.bin("dashboard", "--json", "--role", "reviewer", env=self.env)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(json.loads(bad.stdout)["error"]["code"], "INVALID_ARGUMENTS")

    def test_only_git_inventory_and_no_writes(self):
        self.enable()
        target = self.linked("reviewer")
        (target / ".hallgoose/roles.local.toml").write_text('[models]\nreviewer = "codex:test"\n')
        self.receipt(target, "codex", {"terminal": {"shell": self.record(target, "codex")}})
        before = tree(self.root.parent)
        with chdir(self.root), patch.object(subprocess, "run", wraps=subprocess.run) as calls, patch("builtins.print") as output:
            self.assertEqual(cli.main(["status", "--role", "reviewer", "--cockpit", "terminal"]), 0)
        calls.assert_called_once()
        self.assertEqual(calls.call_args.args[0], ["git", "-C", str(self.root), "worktree", "list", "--porcelain", "-z"])
        self.assertIn("locked (expected)", str(output.call_args_list))
        self.assertEqual(tree(self.root.parent), before)
