"""Repository protection: pre-commit, commit-msg, CI with base-branch trust, and the stop step."""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from helpers import BASH, ProjectTest, git, rmtree, run

KEY_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"


class PreCommit(ProjectTest):
    def scope(self, name="docs", branch=True):
        p = self.p.bin("set-scope", name, *(["--branch"] if branch else []))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def precommit(self):
        return self.p.bin("check", "pre-commit")

    @unittest.skipUnless(os.name == "nt" and BASH, "needs Git Bash on Windows")
    def test_project_rules_with_wsl_bash_first(self):
        self.scope()
        aliases = Path(self.p.tmp, "WindowsApps")
        aliases.mkdir()
        (aliases / "bash.exe").touch()
        script = "scripts/checks/project-rules.sh"
        with patch.dict(os.environ, {"PATH": str(aliases) + os.pathsep + os.environ["PATH"]}):
            self.p.write(script, '[[ "$1" == --staged ]]\n')
            result = self.precommit()
            self.assertEqual(result.returncode, 0, result.stdout)
            self.p.write(script, "exit 1\n")
            self.assertIn("project rules failed", self.precommit().stdout)

    def test_locked_worktree_blocks_commits(self):
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        p = self.precommit()
        self.assertEqual(p.returncode, 1)
        self.assertIn("no active write scope", p.stdout)

    def test_in_scope_commit_passes(self):
        self.scope()
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        p = self.precommit()
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_out_of_scope_and_protected_paths_block(self):
        self.scope()
        self.p.write("apps/x.ts", "x\n")
        self.p.write(".hallgoose/scopes/docs.txt", "**\n")
        git(self.p.root, "add", "-A")
        p = self.precommit()
        self.assertEqual(p.returncode, 1)
        self.assertIn("'apps/x.ts' is outside the write scope", p.stdout)
        self.assertIn("project policy", p.stdout)

    def test_secret_file_and_secret_material_block_even_in_audit_mode(self):
        self.scope()
        self.p.set_mode("audit")
        git(self.p.root, "add", ".hallgoose/config.toml")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "audit mode")
        self.p.write("docs/.env", "TOKEN=x\n")
        self.p.write("docs/key.md", KEY_HEADER + "\n")
        git(self.p.root, "add", "-f", "docs/.env", "docs/key.md")
        p = self.precommit()
        self.assertEqual(p.returncode, 1)
        self.assertIn("secret file", p.stdout)
        self.assertIn("secret-looking material", p.stdout)

    def test_audit_mode_only_warns_on_scope(self):
        self.scope()
        self.p.set_mode("audit")
        self.p.write("apps/x.ts", "x\n")
        git(self.p.root, "add", "apps/x.ts")
        p = self.precommit()
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("audit mode, not blocking", p.stdout)

    def test_scope_must_match_the_work_branch(self):
        self.scope()
        git(self.p.root, "switch", "-q", "-c", "work/other")
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        p = self.precommit()
        self.assertEqual(p.returncode, 1)
        self.assertIn("commits only on work/docs", p.stdout)
        self.assertIn("this worktree is on work/other", p.stdout)

    @unittest.skipUnless(BASH, "bash is needed for the git hooks")
    def test_real_git_commit_runs_the_hooks(self):
        git(self.p.root, "config", "core.hooksPath", ".githooks")
        self.scope()
        self.p.write("apps/x.ts", "x\n")
        git(self.p.root, "add", "apps/x.ts")
        p = git(self.p.root, "commit", "-m", "out of scope", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("outside the write scope", p.stdout + p.stderr)
        git(self.p.root, "reset", "-q")
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        p = git(self.p.root, "commit", "-m", "docs: add b\n\nCo-Authored-By: Someone <a@b.c>", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("attribution", p.stdout + p.stderr)
        p = git(self.p.root, "commit", "-m", "docs: add b", check=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


class CommitMsg(ProjectTest):
    def test_attribution(self):
        f = Path(self.p.tmp) / "msg"
        f.write_text("feat: x\n\nGenerated with Claude Code\n", encoding="utf-8")
        self.assertEqual(self.p.bin("check", "commit-msg", str(f)).returncode, 1)
        f.write_text("feat: x\n\n# Co-Authored-By: only in a comment\n", encoding="utf-8")
        self.assertEqual(self.p.bin("check", "commit-msg", str(f)).returncode, 0)


def extract_trusted(root: str, ref: str, dest: str) -> str:
    """What the guardrails workflow does: the base branch's .hallgoose, from git."""
    data = subprocess.run(["git", "-C", root, "archive", ref, ".hallgoose"], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=BytesIO(data)) as t:
        t.extractall(dest, filter="data") if sys.version_info >= (3, 12) else t.extractall(dest)
    return os.path.join(dest, ".hallgoose")


class CI(ProjectTest):
    def setUp(self):
        super().setUp()
        self.base = git(self.p.root, "rev-parse", "HEAD").stdout.strip()
        git(self.p.root, "switch", "-q", "-c", "work/docs")
        self.trusted = extract_trusted(self.p.root, self.base, tempfile.mkdtemp(prefix="hallgoose-trusted-"))
        self.addCleanup(shutil.rmtree, os.path.dirname(self.trusted), True)

    def commit(self, msg="change"):
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", msg)
        return git(self.p.root, "rev-parse", "HEAD").stdout.strip()

    def ci(self, head, branch="work/docs", trusted=True):
        args = ["check", "ci", "--base", self.base, "--head", head, "--branch", branch]
        if trusted:
            args += ["--policy-dir", self.trusted]
            return run([sys.executable, "-I", os.path.join(self.trusted, "bin", "hallgoose"), *args], self.p.root)
        return self.p.bin(*args)

    def test_in_scope_pull_request_passes(self):
        self.p.write("docs/b.md", "x\n")
        p = self.ci(self.commit())
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_out_of_scope_pull_request_fails(self):
        self.p.write("apps/x.ts", "x\n")
        p = self.ci(self.commit())
        self.assertEqual(p.returncode, 1)
        self.assertIn("apps/x.ts", p.stdout)

    def test_pull_request_cannot_widen_its_own_scope(self):
        self.p.write(".hallgoose/scopes/docs.txt", "docs/**\napps/**\n")
        self.p.write("apps/x.ts", "x\n")
        p = self.ci(self.commit())
        self.assertEqual(p.returncode, 1)
        self.assertIn("apps/x.ts", p.stdout)
        self.assertIn(".hallgoose/scopes/docs.txt", p.stdout)

    def test_pull_request_cannot_weaken_the_checker(self):
        eng = Path(self.p.root, ".hallgoose", "engine", "hallgoose", "checks.py")
        eng.write_text("def ci(*a, **k):\n    return 0\n", encoding="utf-8")
        self.p.write("apps/x.ts", "x\n")
        head = self.commit()
        self.assertEqual(self.ci(head, trusted=False).returncode, 0, "the weakened checker passes itself")
        p = self.ci(head)
        self.assertEqual(p.returncode, 1, "the base branch's checker still judges it")

    def test_scope_missing_at_base_fails(self):
        git(self.p.root, "switch", "-q", "-c", "work/newscope")
        self.p.write(".hallgoose/scopes/newscope.txt", "src/**\n")
        self.p.write("src/a.ts", "x\n")
        p = self.ci(self.commit(), branch="work/newscope")
        self.assertEqual(p.returncode, 1)
        self.assertIn("Merge the scope file to the base branch first", p.stdout)

    def test_non_work_branch_skips_scope_but_flags_protected_paths(self):
        self.p.write(".hallgoose/config.toml", (self.p.hg / "config.toml").read_text(encoding="utf-8") + "\n")
        self.p.write("apps/x.ts", "x\n")
        p = self.ci(self.commit(), branch="feature/x")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("scope check skipped", p.stdout)
        self.assertIn("project policy", p.stdout)

    def test_secret_and_attribution_fail(self):
        self.p.write("docs/k.md", KEY_HEADER + "\n")
        p = self.ci(self.commit("docs: k\n\nCo-Authored-By: x <y@z>"))
        self.assertEqual(p.returncode, 1)
        self.assertIn("secret-looking material", p.stdout)
        self.assertIn("attribution", p.stdout)

    def test_audit_mode_at_base_reports_scope_without_failing(self):
        cfg = Path(self.trusted, "config.toml")
        cfg.write_text(cfg.read_text(encoding="utf-8").replace('mode = "standard"', 'mode = "audit"'), encoding="utf-8")
        self.p.write("apps/x.ts", "x\n")
        p = self.ci(self.commit())
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("audit mode, not blocking", p.stdout)


class StopStep(ProjectTest):
    def stop(self, attempt=1, root=None):
        return self.p.guard({"kind": "stop", "attempt": attempt, "project_root": root or self.p.root})

    @unittest.skipUnless(BASH, "needs bash")
    def test_project_stop_opt_in(self):
        with patch.dict(os.environ, {"PATH": os.path.dirname(BASH) + os.pathsep + os.environ["PATH"]}):
            script = "scripts/checks/project-rules.sh"
            self.p.write(script, "exit 1\n")
            self.assertEqual(self.stop()["decision"], "allow")
            config = self.p.hg / "config.toml"
            original = config.read_text(encoding="utf-8")
            def configure(value):
                config.write_text(original.replace("[enforcement]", "[enforcement]\nproject_stop = " + value),
                                  encoding="utf-8")
            configure('"yes"')
            self.assertNotEqual(self.p.bin("check", "config").returncode, 0)
            configure("true")
            self.assertIn("Project checks failed", self.stop()["reason"])
            self.assertEqual(self.stop(attempt=6)["decision"], "allow")
            self.p.write(script, '[[ "$1" == --worktree && -n "$2" ]]\n')
            self.assertEqual(self.stop()["decision"], "allow")
            (Path(self.p.root) / script).unlink()
            self.assertIn("Project verification requires", self.stop()["reason"])

    def test_project_stop_start_failures(self):
        from hallgoose import verify, policy
        root = self.p.root
        pol = policy.load_policy(self.p.hg)
        pol.project_stop = True
        self.p.write("scripts/checks/project-rules.sh", "exit 0\n")
        with patch.object(verify.project, "bash_executable", return_value=None):
            self.assertIn("requires bash", verify.run({"project_root": root}, pol).reason)
        with patch.object(verify.project, "bash_executable", return_value=BASH or "bash"), \
                patch.object(verify.project, "run", side_effect=OSError):
            self.assertIn("could not finish", verify.run({"project_root": root}, pol).reason)

    def test_no_compatible_bash_cannot_skip_shell_syntax_check(self):
        from hallgoose import verify, policy
        self.p.write("docs/check.sh", "exit 0\n")
        with patch.object(verify.project, "bash_executable", return_value=None):
            result = verify.run({"project_root": self.p.root}, policy.load_policy(self.p.hg))
        self.assertIn("docs/check.sh requires bash", result.reason)

    @unittest.skipUnless(BASH, "needs bash")
    def test_project_stop_terminates_background_children(self):
        from hallgoose import verify, policy
        root = self.p.root
        pol = policy.load_policy(self.p.hg)
        pol.project_stop = True
        self.p.write("scripts/checks/project-rules.sh",
                     "echo ready > started\n(sleep 3; echo orphan > leaked) &\nsleep 10\n")
        with patch.object(verify, "PROJECT_TIMEOUT", 1), patch.object(verify.project, "bash_executable", return_value=BASH):
            start = time.monotonic()
            result = verify.run({"project_root": root}, pol)
            self.assertLess(time.monotonic() - start, 8)
        self.assertIn("could not finish (TimeoutExpired)", result.reason)
        marker = Path(root) / "started"
        self.assertTrue(marker.exists())
        time.sleep(max(0, marker.stat().st_mtime + 3.5 - time.time()))
        self.assertFalse((Path(root) / "leaked").exists())

    def test_hook_watchdog_budget(self):
        from hallgoose import cli
        with patch.dict(os.environ, {"HALLGOOSE_TIMEOUT": ""}), patch.object(cli, "hook") as hook:
            for event in ("stop", "subagent-stop", "pre-tool"):
                cli.main(["hook", "claude", event])
                self.assertEqual(hook.call_args.args[-1], 8 if event == "pre-tool" else 50)
            cli.main(["hook", "claude", "stop", "--timeout", "2"])
            self.assertEqual(hook.call_args.args[-1], 2)

    def test_tool_timeout_override_leaves_stop_budget_intact(self):
        from hallgoose import cli
        with patch.dict(os.environ, {"HALLGOOSE_TIMEOUT": "2"}), patch.object(cli, "hook") as hook:
            for event, want in (("stop", 50), ("subagent-stop", 50), ("pre-tool", 2)):
                cli.main(["hook", "claude", event])
                self.assertEqual(hook.call_args.args[-1], want)

    def test_project_check_reserves_time_for_cleanup(self):
        from hallgoose import project
        # A fixed clock: two real readings in one tick can differ from the budget by a rounding error.
        with patch.object(project.subprocess, "Popen") as popen, \
                patch.object(project.time, "monotonic", return_value=100.0):
            with project.stop_budget(5), self.assertRaises(subprocess.TimeoutExpired):
                project.run(".", "bash", "script", [], timeout=30)
            popen.assert_not_called()
            with project.stop_budget(20):
                project.run(".", "bash", "script", [], timeout=30)
            self.assertEqual(popen.return_value.wait.call_args.kwargs["timeout"], 14)
            project.run(".", "bash", "script", [], timeout=30)
            popen.return_value.wait.assert_called_with(timeout=30)

    def test_clean_branch_passes(self):
        git(self.p.root, "switch", "-q", "-c", "work/docs")
        self.p.write("docs/b.md", "x\n")
        self.assertEqual(self.stop()["decision"], "allow")

    def test_committed_secret_is_caught(self):
        git(self.p.root, "switch", "-q", "-c", "work/docs")
        self.p.write("docs/k.txt", KEY_HEADER + "\n")
        git(self.p.root, "add", "docs/k.txt")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "k")
        v = self.stop()
        self.assertEqual(v["decision"], "deny")
        self.assertIn("Secret-looking material", v["reason"])

    def test_untracked_broken_json_is_caught(self):
        self.p.write("docs/x.json", "{nope")
        v = self.stop()
        self.assertIn("JSON parse failed: docs/x.json", v["reason"])

    def test_attribution_in_unpushed_commit_is_caught(self):
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "b\n\nCo-Authored-By: x <y@z>")
        self.assertIn("attribution trailer", self.stop()["reason"])

    def test_no_git_fails_closed_and_attempts_are_capped(self):
        rmtree(os.path.join(self.p.root, ".git"))
        self.assertEqual(self.stop()["rule"], "stop-no-git")
        self.assertEqual(self.stop(attempt=6)["decision"], "allow")


class SetScopeAndExplain(ProjectTest):
    def test_set_scope_writes_untracked_state_and_locks_again(self):
        p = self.p.bin("set-scope", "docs")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("path self-test passed", p.stdout)
        text = (self.p.hg / "scope-active.txt").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# hallgoose scope: docs\n"))
        self.assertEqual(git(self.p.root, "status", "--porcelain").stdout, "")
        self.assertEqual(self.p.bin("set-scope", "--clear").returncode, 0)
        self.assertFalse((self.p.hg / "scope-active.txt").exists())

    def test_unknown_scope(self):
        p = self.p.bin("set-scope", "nope")
        self.assertEqual(p.returncode, 2)
        self.assertIn("has no file", p.stdout)

    def test_set_scope_branch(self):
        self.assertEqual(self.p.bin("set-scope", "docs", "--branch").returncode, 0)
        self.assertEqual(git(self.p.root, "branch", "--show-current").stdout.strip(), "work/docs")

    def test_explain_write(self):
        self.p.bin("set-scope", "docs")
        p = self.p.bin("explain", "--write", "apps/api/src/auth.ts")
        self.assertEqual(p.returncode, 1)
        out = p.stdout
        self.assertTrue(out.startswith("HONK. Write denied."), out)
        self.assertIn("Active scope    docs", out)
        self.assertIn("Requested       apps/api/src/auth.ts", out)
        self.assertIn("Rule            outside-scope", out)
        self.assertIn("Policy          .hallgoose/scopes/docs.txt", out)

    def test_explain_command(self):
        p = self.p.bin("explain", "--command", "git push origin main")
        self.assertTrue(p.stdout.startswith("HONK. Human-only action."), p.stdout)
        self.assertIn("Rule            git-push", p.stdout)
        self.assertIn("Policy          .hallgoose/deny-commands.txt", p.stdout)

    def test_explain_allowed_and_json(self):
        self.p.bin("set-scope", "docs")
        p = self.p.bin("explain", "--write", "docs/new.md")
        self.assertEqual(p.returncode, 0)
        self.assertTrue(p.stdout.startswith("Allowed."))
        v = json.loads(self.p.bin("explain", "--json", "--mcp", "mcp__github__merge_pull_request").stdout)
        self.assertEqual((v["decision"], v["rule"]), ("deny", "mcp-human-only"))

    def test_selftest_command(self):
        p = self.p.bin("selftest", "--quiet")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("Hallgoose selftest passed", p.stdout)

    def test_check_config(self):
        p = self.p.bin("check", "config")
        self.assertEqual(p.returncode, 0, p.stdout)


if __name__ == "__main__":
    unittest.main()
