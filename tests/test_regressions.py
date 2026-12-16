"""Phase 1.1 regressions: one class per review finding, each run through the real guard CLI.

P1a  human-only actions win across every request type and mode
P1b  audit mode never relaxes a protected target, whatever the order of the targets
P1c  CI takes its checker and policy from the base branch tip, not the merge base
P1d  scope activation is transactional, and agents commit only on work/<scope>
P2   strict mode refuses instead of falling back to standard

Phase 1.2 (second review):
P1   human-only MCP actions are recognised across integrations' naming (T3 Code, GitHub, ...)
P1   set-scope reads the scope and policy from the destination branch, after the switch
P2   branch restrictions on commits hold in audit mode
     tests run Git Bash on Windows, never WSL's bash

Phase 1.2, second round (PR 4 review):
P1   one rollback covers every failure after the branch switch
P1   pre-commit in a locked worktree blocks in every mode
P2   a bare 'vercel' deploys, so it is human-only
P2   GitLab's noun 'merge request' is not a merge (save_merge_request_review)

Phase 1.2, third round:
P1   a git switch that fails after changing branches (post-checkout hook) is rolled back
P2   leading whitespace never hides a human-only command
"""

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from helpers import BASH, KIT, ProjectTest, git, run
from hallgoose import mcp_actions, scope_cmd


def scoped(project, name="docs", branch=True):
    p = project.bin("set-scope", name, *(["--branch"] if branch else []))
    if p.returncode != 0:
        raise AssertionError(p.stdout + p.stderr)


class HumanOnlyAlwaysWins(ProjectTest):
    def setUp(self):
        super().setUp()
        scoped(self.p)

    def shell(self, command):
        return self.p.guard({"kind": "shell", "command": command})

    def mcp(self, tool, arguments=None):
        return self.p.guard({"kind": "mcp", "tool": tool, "arguments": arguments or {}})

    def test_git_merge_and_pull_are_denied_in_a_scoped_worktree(self):
        for cmd in ("git merge main", "git merge --no-ff work/other", "git pull", "git pull --rebase origin main",
                    "ls && git merge main", "git -c x=y merge main"):
            with self.subTest(cmd=cmd):
                v = self.shell(cmd)
                self.assertEqual(v["decision"], "deny", json.dumps(v))
                self.assertIn(v["rule"], ("git-merge", "git-global-option"))
                self.assertEqual(v["category"], "human-only" if v["rule"] == "git-merge" else v["category"])

    def test_git_merge_abort_stays_allowed(self):
        self.assertEqual(self.shell("git merge --abort")["decision"], "allow")

    def test_human_only_shell_wins_in_audit_mode(self):
        self.p.set_mode("audit")
        for cmd in ("git merge main", "git pull", "git push origin work/docs"):
            with self.subTest(cmd=cmd):
                v = self.shell(cmd)
                self.assertEqual(v["decision"], "deny", json.dumps(v))
                self.assertEqual(v["category"], "human-only")

    def test_human_only_shell_wins_even_after_a_relaxable_write(self):
        self.p.set_mode("audit")
        v = self.shell("echo x > apps/a.txt; git merge main")
        self.assertEqual((v["decision"], v["rule"]), ("deny", "git-merge"), json.dumps(v))

    def test_mcp_merge_is_denied_in_audit_mode(self):
        self.p.set_mode("audit")
        for tool in ("mcp__github__merge_pull_request", "mcp__gitlab__merge_merge_request", "mcp__github__create_release"):
            with self.subTest(tool=tool):
                v = self.mcp(tool)
                self.assertEqual((v["decision"], v["rule"], v["category"]), ("deny", "mcp-human-only", "human-only"), json.dumps(v))
                self.assertNotIn("audit", v)

    def test_mcp_merge_is_denied_for_a_locked_worktree_in_audit_mode(self):
        self.p.bin("set-scope", "--clear")
        self.p.set_mode("audit")
        v = self.mcp("mcp__github__merge_pull_request")
        self.assertEqual((v["decision"], v["rule"]), ("deny", "mcp-human-only"))

    def test_unlisted_mcp_tool_is_denied_for_the_implementer(self):
        for tool in ("mcp__chrome__navigate_page", "mcp__github__create_pull_request", "mcp__shell__run_command"):
            with self.subTest(tool=tool):
                v = self.mcp(tool)
                self.assertEqual((v["decision"], v["rule"]), ("deny", "mcp-unlisted"), json.dumps(v))

    def test_read_shaped_mcp_tool_is_allowed_for_the_implementer(self):
        self.assertEqual(self.mcp("mcp__github__get_pull_request")["decision"], "allow")

    def test_project_allow_rule_grants_a_tool_explicitly(self):
        pol = self.p.hg / "mcp-policy.txt"
        pol.write_text("implementer allow mcp__chrome__navigate_page\n" + pol.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertEqual(self.mcp("mcp__chrome__navigate_page")["decision"], "allow")
        self.assertEqual(self.mcp("mcp__chrome__click")["rule"], "mcp-unlisted")

    def test_a_broad_allow_above_the_human_only_line_cannot_unlock_a_merge(self):
        pol = self.p.hg / "mcp-policy.txt"
        pol.write_text(".* allow mcp__github__.*\n" + pol.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertEqual(self.mcp("mcp__github__create_issue")["decision"], "allow")
        v = self.mcp("mcp__github__merge_pull_request")
        self.assertEqual((v["decision"], v["rule"]), ("deny", "mcp-human-only"), json.dumps(v))

    def test_shipped_policy_has_no_blanket_allow(self):
        text = (KIT / "core" / "hallgoose" / "mcp-policy.txt").read_text(encoding="utf-8")
        live = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        for l in live:
            self.assertNotRegex(l, r"\sallow\s+mcp__\.\*\s*$", l)
            self.assertNotRegex(l, r"\sallow\s+mcp__\[[^\]]*\]\+__\.\*\s*$", l)


class AuditNeverRelaxesProtection(ProjectTest):
    def setUp(self):
        super().setUp()
        scoped(self.p)
        self.p.set_mode("audit")

    def write(self, *paths):
        return self.p.guard({"kind": "write", "paths": list(paths)})

    def test_multi_path_write_is_order_independent(self):
        for paths in (["docs/a.md", "apps/b.ts", ".hallgoose/config.toml"],
                      [".hallgoose/config.toml", "apps/b.ts", "docs/a.md"],
                      ["apps/b.ts", ".hallgoose/config.toml"]):
            with self.subTest(paths=paths):
                v = self.write(*paths)
                self.assertEqual((v["decision"], v["rule"]), ("deny", "policy-file"), json.dumps(v))

    def test_every_protected_category_survives_a_relaxable_neighbour(self):
        for target, rule in ((".env", "secret-file"), (".claude/settings.json", "guard-file"),
                             (".hallgoose/scope-active.txt", "hallgoose-state"), (".git/config", "git-internals")):
            with self.subTest(target=target):
                self.assertEqual(self.write("apps/x.ts", target)["rule"], rule)

    def test_scope_only_write_is_relaxed_and_logged(self):
        v = self.write("apps/b.ts", "apps/c.ts")
        self.assertEqual((v["decision"], v.get("audit")), ("allow", "would-deny"), json.dumps(v))

    def test_shell_redirect_to_policy_keeps_the_policy_rule(self):
        for cmd in ("echo x > .hallgoose/config.toml", "echo x >> .hallgoose/mcp-policy.txt",
                    "echo a > apps/x.txt; echo b > .hallgoose/config.toml", "printf x 2>/dev/null > .hallgoose/roles.toml"):
            with self.subTest(cmd=cmd):
                v = self.p.guard({"kind": "shell", "command": cmd})
                self.assertEqual((v["decision"], v["rule"], v["category"]), ("deny", "policy-file", "policy"), json.dumps(v))

    def test_shell_redirect_to_policy_keeps_the_policy_rule_in_standard_mode(self):
        self.p.set_mode("standard")
        v = self.p.guard({"kind": "shell", "command": "echo x > .hallgoose/config.toml"})
        self.assertEqual(v["rule"], "policy-file")

    def test_tee_and_sed_check_every_file(self):
        for cmd, rule in (("echo x | tee apps/a.txt .env", "secret-file"),
                          ("echo x | tee -a apps/a.txt .hallgoose/config.toml", "policy-file"),
                          ("sed -i s/a/b/ apps/a.txt .claude/settings.json", "guard-file")):
            with self.subTest(cmd=cmd):
                v = self.p.guard({"kind": "shell", "command": cmd})
                self.assertEqual((v["decision"], v["rule"]), ("deny", rule), json.dumps(v))

    def test_scope_relaxation_does_not_hide_a_later_mandatory_deny(self):
        for cmd in ("mkdir apps/x && rm -rf .git", "touch apps/x; rm -rf .git", "echo > apps/y; bash -c 'id'"):
            with self.subTest(cmd=cmd):
                v = self.p.guard({"kind": "shell", "command": cmd})
                self.assertEqual(v["decision"], "deny", json.dumps(v))
                self.assertNotIn(v["category"], ("scope", "mcp"))


def _workflow_steps(path: Path) -> dict:
    """The 'run' of each step of the guardrails job, by step name (enough YAML for this one file)."""
    lines = path.read_text(encoding="utf-8").splitlines()
    steps, name, i = {}, None, 0
    in_job = False
    while i < len(lines):
        l = lines[i]
        if re.match(r"^  guardrails:\s*$", l):
            in_job = True
        elif re.match(r"^  \S", l):
            in_job = False
        if in_job:
            m = re.match(r"^\s+- name: (.+)$", l)
            if m:
                name = m.group(1).strip()
            m = re.match(r"^(\s+)run: \|\s*$", l)
            if m and name:
                indent = len(m.group(1)) + 2
                body = []
                i += 1
                while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) >= indent):
                    body.append(lines[i][indent:])
                    i += 1
                steps[name] = "\n".join(body) + "\n"
                continue
            m = re.match(r"^\s+run: (.+)$", l)
            if m and name:
                steps[name] = m.group(1) + "\n"
        i += 1
    return steps


@unittest.skipUnless(BASH, "bash is required to run the workflow steps")
class CITrustsTheBaseTip(ProjectTest):
    """Runs the real guardrails.yml steps in bash, with GitHub's variables set by hand."""

    def setUp(self):
        super().setUp()
        self.steps = _workflow_steps(KIT / "core" / "ci" / "guardrails.yml")
        self.assertIn("Checker and policy from the base branch", self.steps)
        self.assertIn("hallgoose check ci", self.steps)
        # The merge base: a loose docs scope that also covers apps/.
        self.p.write(".hallgoose/scopes/docs.txt", "docs/**\napps/**\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "loose scope")
        git(self.p.root, "switch", "-q", "-c", "work/docs")
        self.bin_dir = tempfile.mkdtemp(prefix="hallgoose-bin-")
        self.addCleanup(shutil.rmtree, self.bin_dir, True)
        shim = Path(self.bin_dir, "python")
        shim.write_text(f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "$@"\n', encoding="utf-8")
        shim.chmod(0o755)

    def pr(self, rel):
        self.p.write(rel, "x\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "pr change")
        return git(self.p.root, "rev-parse", "HEAD").stdout.strip()

    def narrow_main(self):
        git(self.p.root, "switch", "-q", "main")
        self.p.write(".hallgoose/scopes/docs.txt", "docs/**\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "narrow scope")
        base = git(self.p.root, "rev-parse", "HEAD").stdout.strip()
        git(self.p.root, "switch", "-q", "work/docs")
        return base

    def workflow(self, base, head):
        tmp = tempfile.mkdtemp(prefix="hallgoose-runner-")
        self.addCleanup(shutil.rmtree, tmp, True)
        out = Path(tmp, "output")
        out.write_text("", encoding="utf-8")
        env = {"BASE_SHA": base, "HEAD_SHA": head, "HEAD_REF": "work/docs",
               "GITHUB_OUTPUT": out.as_posix(), "RUNNER_TEMP": Path(tmp).as_posix(),
               "GITHUB_WORKSPACE": Path(self.p.root).as_posix(),
               "PATH": self.bin_dir + os.pathsep + os.environ.get("PATH", "")}
        p = run([BASH, "-c", self.steps["Checker and policy from the base branch"]], self.p.root, env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        outputs = dict(l.split("=", 1) for l in out.read_text(encoding="utf-8").splitlines() if "=" in l)
        env.update(HG=outputs["hg"], DIFF_BASE=outputs["diff_base"])
        return outputs, run([BASH, "-c", self.steps["hallgoose check ci"]], self.p.root, env=env)

    def test_policy_comes_from_the_base_tip_not_the_merge_base(self):
        head = self.pr("apps/x.ts")
        merge_base = git(self.p.root, "rev-parse", "main").stdout.strip()
        base = self.narrow_main()
        outputs, p = self.workflow(base, head)
        self.assertEqual(outputs["diff_base"], merge_base)
        self.assertEqual(Path(outputs["hg"], "scopes", "docs.txt").read_text(encoding="utf-8"), "docs/**\n")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("apps/x.ts", p.stdout)

    def test_only_the_pull_requests_own_changes_are_judged(self):
        head = self.pr("docs/b.md")
        base = self.narrow_main()
        _, p = self.workflow(base, head)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("scopes/docs.txt", p.stdout)

    def test_the_old_merge_base_trust_would_have_passed(self):
        """Documents the bug: the merge base's loose policy lets apps/ through."""
        head = self.pr("apps/x.ts")
        merge_base = git(self.p.root, "rev-parse", "main").stdout.strip()
        self.narrow_main()
        _, p = self.workflow(merge_base, head)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


class TransactionalScope(ProjectTest):
    def setUp(self):
        super().setUp()
        self.p.write(".hallgoose/scopes/notes.txt", "notes/**\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "notes scope")

    def branch(self):
        return git(self.p.root, "branch", "--show-current").stdout.strip()

    def active(self):
        f = self.p.hg / "scope-active.txt"
        return f.read_text(encoding="utf-8") if f.is_file() else None

    def block_switch_to(self, branch):
        """Makes 'git switch <branch>' fail: a local change it would overwrite."""
        here = self.branch()
        git(self.p.root, "switch", "-q", "-c", branch)
        self.p.write("README.md", "on the target branch\n")
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "target")
        git(self.p.root, "switch", "-q", here)
        self.p.write("README.md", "a local change\n")

    def test_failed_branch_switch_keeps_the_previous_scope(self):
        scoped(self.p, "docs")
        before = self.active()
        self.block_switch_to("work/notes")
        p = self.p.bin("set-scope", "notes", "--branch")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("Scope not changed", p.stdout)
        self.assertEqual(self.active(), before)
        self.assertEqual(self.branch(), "work/docs")
        self.assertIn("could not switch to work/notes", p.stdout)
        v = self.p.guard({"kind": "write", "paths": ["notes/a.md"]})
        self.assertEqual(v["rule"], "outside-scope")

    def test_failed_branch_switch_leaves_a_locked_worktree_locked(self):
        self.block_switch_to("work/docs")
        p = self.p.bin("set-scope", "docs", "--branch")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIsNone(self.active())
        self.assertEqual(self.branch(), "main")
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/a.md"]})["rule"], "locked-worktree")

    def test_no_temp_file_is_left_behind(self):
        scoped(self.p, "docs")
        self.assertEqual(sorted(p.name for p in self.p.hg.glob("scope-active*")), ["scope-active.txt"])

    def test_scope_without_branch_warns_and_commits_are_denied_off_the_work_branch(self):
        p = self.p.bin("set-scope", "docs")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("can only commit on work/docs", p.stdout)
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/b.md"]})["decision"], "allow")
        v = self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})
        self.assertEqual((v["decision"], v["rule"]), ("deny", "commit-wrong-branch"), json.dumps(v))
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        pc = self.p.bin("check", "pre-commit")
        self.assertEqual(pc.returncode, 1, pc.stdout)
        self.assertIn("this worktree is on main", pc.stdout)

    def test_commit_is_denied_on_a_detached_head(self):
        scoped(self.p, "docs")
        git(self.p.root, "switch", "-q", "--detach")
        v = self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})
        self.assertEqual(v["rule"], "commit-wrong-branch")
        self.assertIn("detached HEAD", v["reason"])
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        self.assertEqual(self.p.bin("check", "pre-commit").returncode, 1)

    def test_commit_is_denied_on_another_scopes_branch(self):
        scoped(self.p, "docs")
        git(self.p.root, "switch", "-q", "-c", "work/notes")
        v = self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})
        self.assertEqual(v["rule"], "commit-wrong-branch")

    def test_commit_is_allowed_on_the_matching_work_branch(self):
        scoped(self.p, "docs")
        self.assertEqual(self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})["decision"], "allow")


class StrictRefuses(ProjectTest):
    def setUp(self):
        super().setUp()
        scoped(self.p)
        self.p.set_mode("strict")

    def test_guard_refuses_every_kind(self):
        for req in ({"kind": "write", "paths": ["docs/a.md"]}, {"kind": "shell", "command": "ls"},
                    {"kind": "mcp", "tool": "mcp__github__get_issue"},
                    {"kind": "subagent", "action": "invoke", "types": ["implementer"]}):
            with self.subTest(kind=req["kind"]):
                v = self.p.guard(req)
                self.assertEqual((v["decision"], v["rule"]), ("deny", "strict-unavailable"), json.dumps(v))

    def test_set_scope_refuses_and_changes_nothing(self):
        before = (self.p.hg / "scope-active.txt").read_text(encoding="utf-8")
        p = self.p.bin("set-scope", "tooling", "--branch")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("strict", p.stdout)
        self.assertEqual((self.p.hg / "scope-active.txt").read_text(encoding="utf-8"), before)
        self.assertEqual(git(self.p.root, "branch", "--show-current").stdout.strip(), "work/docs")

    def test_explain_reports_the_refusal(self):
        p = self.p.bin("explain", "--write", "docs/a.md")
        self.assertEqual(p.returncode, 1)
        self.assertIn("strict-unavailable", p.stdout)


class ExplainCoverage(ProjectTest):
    def test_explain_subagent(self):
        p = self.p.bin("explain", "--subagent", '{"action": "invoke", "types": ["self"]}')
        self.assertEqual(p.returncode, 1)
        self.assertTrue(p.stdout.startswith("HONK. Subagent denied."), p.stdout)
        self.assertIn("Rule            subagent-type", p.stdout)

    def test_explain_mcp_with_arguments(self):
        scoped(self.p)
        pol = self.p.hg / "mcp-policy.txt"
        pol.write_text("implementer allow mcp__github__create_pull_request\n" + pol.read_text(encoding="utf-8"), encoding="utf-8")
        ok = self.p.bin("explain", "--json", "--mcp", "mcp__github__create_pull_request", "--arguments", '{"body": "Adds login."}')
        self.assertEqual(json.loads(ok.stdout)["decision"], "allow")
        bad = self.p.bin("explain", "--mcp", "mcp__github__create_pull_request", "--arguments", '{"body": "Co-Authored-By: x"}')
        self.assertEqual(bad.returncode, 1)
        self.assertIn("Rule            attribution", bad.stdout)
        self.assertIn("Arguments", bad.stdout)

    def test_explain_several_paths(self):
        scoped(self.p)
        self.p.set_mode("audit")
        p = self.p.bin("explain", "--json", "--write", "apps/a.ts", ".hallgoose/config.toml")
        self.assertEqual(json.loads(p.stdout)["rule"], "policy-file")

    def test_explain_rejects_bad_json(self):
        p = self.p.bin("explain", "--subagent", "{nope")
        self.assertEqual(p.returncode, 2)


class HumanOnlyMcpAcrossIntegrations(ProjectTest):
    MERGES = ("mcp__github__merge_pull_request", "mcp__t3code__pull_request_merge", "mcp__t3__pull_request_merge",
              "mcp__gitlab__mergeMergeRequest", "mcp__gitlab__merge_request_merge", "mcp__github__enable_pr_auto_merge",
              "mcp__bitbucket__pr-merge", "mcp__Supabase__merge_branch")
    PUSHES = ("mcp__github__push_files", "mcp__github__create_or_update_file", "mcp__github__delete_file",
              "mcp__git__git_push", "mcp__gitea__commit_files", "mcp__github__update_pull_request_branch")
    DEPLOYS = ("mcp__vercel__deploy_to_vercel", "mcp__Vercel__create_deployment", "mcp__Netlify__netlify-deploy-services-updater",
               "mcp__Lovable__deploy_project", "mcp__Supabase__deploy_edge_function", "mcp__github__create_release",
               "mcp__github__release_publish", "mcp__cloudflare__workers_deploy")
    OTHERS = ("mcp__github__delete_repository", "mcp__github__repo_transfer", "mcp__github__update_branch_protection")

    def every(self):
        return self.MERGES + self.PUSHES + self.DEPLOYS + self.OTHERS

    def test_denied_in_every_mode_and_worktree(self):
        for mode in ("standard", "audit"):
            for scope in ("docs", None):
                self.p.set_mode(mode)
                if scope:
                    self.p.bin("set-scope", scope)
                else:
                    self.p.bin("set-scope", "--clear")
                for tool in self.every():
                    with self.subTest(mode=mode, scope=scope, tool=tool):
                        v = self.p.guard({"kind": "mcp", "tool": tool})
                        self.assertEqual((v["decision"], v["rule"], v["category"]), ("deny", "mcp-human-only", "human-only"), json.dumps(v))
                        self.assertNotIn("audit", v)

    def test_a_project_allow_line_cannot_unlock_them(self):
        pol = self.p.hg / "mcp-policy.txt"
        pol.write_text(".* allow mcp__.*\n" + pol.read_text(encoding="utf-8"), encoding="utf-8")
        self.p.bin("set-scope", "docs")
        for tool in self.every():
            with self.subTest(tool=tool):
                self.assertEqual(self.p.guard({"kind": "mcp", "tool": tool})["rule"], "mcp-human-only")
        self.assertEqual(self.p.guard({"kind": "mcp", "tool": "mcp__github__create_issue"})["decision"], "allow")

    def test_reads_and_local_tools_are_not_human_only(self):
        for tool in ("mcp__github__get_merge_status", "mcp__t3code__pull_request_read", "mcp__Vercel__list_deployments",
                     "mcp__github__list_releases", "mcp__Netlify__netlify-deploy-services-reader", "mcp__fs__write_file",
                     "mcp__github__create_pull_request", "mcp__github__create_branch", "mcp__digitalocean__list_droplets"):
            with self.subTest(tool=tool):
                self.assertIsNone(mcp_actions.human_only(tool))

    def test_word_splitting(self):
        self.assertEqual(mcp_actions.words("mergePullRequest"), ["merge", "pull", "request"])
        self.assertEqual(mcp_actions.words("pull_request-merge"), ["pull", "request", "merge"])
        self.assertEqual(mcp_actions.words("createPRReview"), ["create", "pr", "review"])

    def test_explain_names_the_action(self):
        p = self.p.bin("explain", "--mcp", "mcp__t3code__pull_request_merge")
        self.assertTrue(p.stdout.startswith("HONK. Human-only action."), p.stdout)
        self.assertIn("(merge)", p.stdout)


class ScopeFromTheDestinationBranch(ProjectTest):
    """The source and destination branches define the same scope differently."""

    def setUp(self):
        super().setUp()
        git(self.p.root, "switch", "-q", "-c", "work/docs")
        self.p.write(".hallgoose/scopes/docs.txt", "docs/**\n")
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "docs scope on its branch")
        git(self.p.root, "switch", "-q", "main")
        self.p.write(".hallgoose/scopes/docs.txt", "notes/**\n")
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "a different docs scope on main")

    def branch(self):
        return git(self.p.root, "branch", "--show-current").stdout.strip()

    def test_activation_uses_the_destination_definition(self):
        p = self.p.bin("set-scope", "docs", "--branch")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertEqual(self.branch(), "work/docs")
        active = (self.p.hg / "scope-active.txt").read_text(encoding="utf-8")
        self.assertIn("\ndocs/**\n", active)
        self.assertNotIn("notes/**", active)
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/b.md"]})["decision"], "allow")
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["notes/b.md"]})["rule"], "outside-scope")

    def test_destination_strict_mode_refuses_and_switches_back(self):
        git(self.p.root, "switch", "-q", "work/docs")
        self.p.set_mode("strict")
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "strict on the work branch")
        git(self.p.root, "switch", "-q", "main")
        p = self.p.bin("set-scope", "docs", "--branch")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("strict", p.stdout)
        self.assertIn("back to its previous state on main", p.stdout)
        self.assertEqual(self.branch(), "main")
        self.assertFalse((self.p.hg / "scope-active.txt").exists())

    def test_scope_missing_on_destination_refuses_and_removes_the_new_branch(self):
        self.p.write(".hallgoose/scopes/notes.txt", "notes/**\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "notes scope on main")
        git(self.p.root, "switch", "-q", "-c", "work/notes", "HEAD~1")
        git(self.p.root, "switch", "-q", "main")
        p = self.p.bin("set-scope", "notes", "--branch")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("has no file", p.stdout)
        self.assertEqual(self.branch(), "main")

    def test_new_branch_is_removed_when_activation_fails(self):
        self.p.set_mode("strict")
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "strict on main")
        p = self.p.bin("set-scope", "fresh", "--branch")
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertEqual(self.branch(), "main")
        self.assertFalse(git(self.p.root, "branch", "--list", "work/fresh").stdout.strip())

    def test_destination_protected_paths_apply(self):
        git(self.p.root, "switch", "-q", "work/docs")
        cfg = (self.p.hg / "config.toml").read_text(encoding="utf-8").replace("secrets = []", 'secrets = ["docs/private/**"]')
        self.p.write(".hallgoose/config.toml", cfg)
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "more secrets on the work branch")
        git(self.p.root, "switch", "-q", "main")
        self.assertEqual(self.p.bin("set-scope", "docs", "--branch").returncode, 0)
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/private/k.md"]})["rule"], "secret-file")

    def test_invalid_name_never_touches_git(self):
        p = self.p.bin("set-scope", "-bad", "--branch")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.branch(), "main")


class BranchRulesHoldInAudit(ProjectTest):
    def setUp(self):
        super().setUp()
        self.p.set_mode("audit")

    def test_guard_denies_a_commit_off_the_work_branch(self):
        scoped(self.p, "docs", branch=False)
        v = self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})
        self.assertEqual((v["decision"], v["rule"], v["category"]), ("deny", "commit-wrong-branch", "branch"), json.dumps(v))
        self.assertNotIn("audit", v)

    def test_guard_denies_a_commit_on_a_detached_head(self):
        scoped(self.p, "docs")
        git(self.p.root, "switch", "-q", "--detach")
        self.assertEqual(self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})["rule"], "commit-wrong-branch")

    def test_guard_denies_a_commit_in_a_locked_worktree(self):
        v = self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})
        self.assertEqual((v["decision"], v["rule"]), ("deny", "commit-locked"), json.dumps(v))

    def test_pre_commit_blocks_off_the_work_branch(self):
        scoped(self.p, "docs", branch=False)
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        p = self.p.bin("check", "pre-commit")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("audit included", p.stdout)

    def test_matching_work_branch_still_commits(self):
        scoped(self.p, "docs")
        self.assertEqual(self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})["decision"], "allow")
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        self.assertEqual(self.p.bin("check", "pre-commit").returncode, 0)


class GitBashOnWindows(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_tests_use_git_bash_not_wsl(self):
        self.assertIsNotNone(BASH, "Git Bash was not found; install Git for Windows")
        system32 = Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32").resolve()
        self.assertNotIn(system32, Path(BASH).resolve().parents)
        p = run([BASH, "-c", 'echo "$HALLGOOSE_PROBE"'], ".", env={"HALLGOOSE_PROBE": "seen"})
        self.assertEqual(p.stdout.strip(), "seen")

    def test_bash_is_found_where_ci_runs(self):
        if os.environ.get("CI"):
            self.assertIsNotNone(BASH)


class OneRollbackForEveryFailure(ProjectTest):
    """work/docs grants docs/**; every failed activation of 'notes' must leave exactly that."""

    def setUp(self):
        super().setUp()
        self.p.write(".hallgoose/scopes/notes.txt", "notes/**\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "notes scope")
        scoped(self.p, "docs")
        self.before = (self.p.hg / "scope-active.txt").read_bytes()

    def branch(self):
        return git(self.p.root, "branch", "--show-current").stdout.strip()

    def assert_unchanged(self, out, created=None):
        self.assertEqual(self.branch(), "work/docs", out)
        self.assertEqual((self.p.hg / "scope-active.txt").read_bytes(), self.before, out)
        self.assertEqual(sorted(f.name for f in self.p.hg.glob("scope-active*")), ["scope-active.txt"])
        if created:
            self.assertFalse(git(self.p.root, "branch", "--list", created).stdout.strip(), out)
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/b.md"]})["decision"], "allow")
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["notes/b.md"]})["rule"], "outside-scope")
        self.assertIn("back to its previous state", out)

    def in_process(self, *patches):
        buf = StringIO()
        with redirect_stdout(buf):
            for p in patches:
                p.start()
            try:
                code = scope_cmd.set_scope("notes", root=self.p.root, branch=True)
            finally:
                for p in patches:
                    p.stop()
        return code, buf.getvalue()

    def test_utf16_scope_on_an_existing_destination_branch(self):
        git(self.p.root, "switch", "-q", "-c", "work/notes")
        Path(self.p.root, ".hallgoose", "scopes", "notes.txt").write_bytes("notes/**\n".encode("utf-16"))
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "utf-16 scope")
        git(self.p.root, "switch", "-q", "work/docs")
        p = self.p.bin("set-scope", "notes", "--branch")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("UTF-8", p.stdout)
        self.assert_unchanged(p.stdout)

    def test_utf16_policy_file_on_the_destination(self):
        git(self.p.root, "switch", "-q", "-c", "work/notes")
        pol = Path(self.p.root, ".hallgoose", "mcp-policy.txt")
        pol.write_bytes(pol.read_text(encoding="utf-8").encode("utf-16"))
        git(self.p.root, "commit", "-q", "--no-verify", "-am", "utf-16 policy")
        git(self.p.root, "switch", "-q", "work/docs")
        p = self.p.bin("set-scope", "notes", "--branch")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assert_unchanged(p.stdout)

    def test_self_test_failure_on_a_new_branch(self):
        code, out = self.in_process(mock.patch.object(scope_cmd, "_self_test", return_value=["simulated"]))
        self.assertEqual(code, 1, out)
        self.assertIn("SELF-TEST FAILED: simulated", out)
        self.assert_unchanged(out, created="work/notes")

    def test_failed_atomic_write(self):
        real_replace = os.replace
        calls = []

        def fail_first(src, dst):
            calls.append(dst)
            if len(calls) == 1:
                raise OSError("disk full")
            return real_replace(src, dst)

        code, out = self.in_process(mock.patch.object(scope_cmd.os, "replace", side_effect=fail_first))
        self.assertEqual(code, 1, out)
        self.assertIn("disk full", out)
        self.assert_unchanged(out, created="work/notes")

    def test_unexpected_exception_while_loading(self):
        code, out = self.in_process(mock.patch.object(scope_cmd, "load_policy", side_effect=RuntimeError("boom")))
        self.assertEqual(code, 1, out)
        self.assertIn("failed unexpectedly", out)
        self.assert_unchanged(out, created="work/notes")

    def test_interrupt_rolls_back_and_is_raised(self):
        with self.assertRaises(KeyboardInterrupt):
            self.in_process(mock.patch.object(scope_cmd, "_self_test", side_effect=KeyboardInterrupt))
        self.assertEqual(self.branch(), "work/docs")
        self.assertEqual((self.p.hg / "scope-active.txt").read_bytes(), self.before)

    def test_without_a_switch_the_previous_scope_comes_back(self):
        buf = StringIO()
        with redirect_stdout(buf), mock.patch.object(scope_cmd, "_self_test", return_value=["simulated"]):
            code = scope_cmd.set_scope("notes", root=self.p.root, branch=False)
        self.assertEqual(code, 1)
        self.assert_unchanged(buf.getvalue())

    def test_failed_switch_back_locks_the_worktree(self):
        real_git = scope_cmd.G.git

        def git_fails_going_back(root, *args, **kw):
            if args[:2] == ("switch", "work/docs"):
                raise scope_cmd.G.GitError("simulated")
            return real_git(root, *args, **kw)

        code, out = self.in_process(mock.patch.object(scope_cmd, "_self_test", return_value=["simulated"]),
                                    mock.patch.object(scope_cmd.G, "git", side_effect=git_fails_going_back))
        self.assertEqual(code, 1, out)
        self.assertIn("worktree is locked", out)
        self.assertFalse((self.p.hg / "scope-active.txt").exists())


class LockedPreCommitInEveryMode(ProjectTest):
    def test_locked_worktree_blocks_in_every_mode(self):
        self.p.write("docs/b.md", "x\n")
        git(self.p.root, "add", "docs/b.md")
        for mode in ("standard", "audit"):
            with self.subTest(mode=mode):
                self.p.set_mode(mode)
                p = self.p.bin("check", "pre-commit")
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("locked", p.stdout)
                self.assertIn("audit included", p.stdout)
                v = self.p.guard({"kind": "shell", "command": 'git commit -m "docs: b"'})
                self.assertEqual(v["rule"], "commit-locked")


class VercelDefaultDeploys(ProjectTest):
    def setUp(self):
        super().setUp()
        scoped(self.p)

    def test_bare_and_path_invocations_are_human_only_in_every_mode(self):
        for mode in ("standard", "audit"):
            self.p.set_mode(mode)
            for cmd in ("vercel", "vercel .", "vercel apps/web --yes", "npx vercel", "pnpm dlx vercel", "vc",
                        "cd apps/web && vercel", "vercel --prod", "vercel deploy", "vercel promote x"):
                with self.subTest(mode=mode, cmd=cmd):
                    v = self.p.guard({"kind": "shell", "command": cmd})
                    self.assertEqual((v["decision"], v["category"]), ("deny", "human-only"), json.dumps(v))

    def test_read_and_local_subcommands_stay_allowed(self):
        for cmd in ("vercel logs web", "vercel env ls", "vercel inspect x", "vercel ls", "vercel --version",
                    "vercel build", "cat vercel.json", "ls vercel", "echo vercel"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.p.guard({"kind": "shell", "command": cmd})["decision"], "allow")


class MergeRequestIsANoun(ProjectTest):
    def test_an_allowed_gitlab_review_tool_is_not_a_merge(self):
        scoped(self.p)
        pol = self.p.hg / "mcp-policy.txt"
        pol.write_text("implementer allow mcp__gitlab__save_merge_request_review\n" + pol.read_text(encoding="utf-8"), encoding="utf-8")
        for mode in ("standard", "audit"):
            self.p.set_mode(mode)
            with self.subTest(mode=mode):
                v = self.p.guard({"kind": "mcp", "tool": "mcp__gitlab__save_merge_request_review"})
                self.assertEqual((v["decision"], v["rule"]), ("allow", "mcp-policy"), json.dumps(v))

    def test_merging_a_merge_request_is_still_human_only(self):
        for tool in ("mcp__gitlab__merge_merge_request", "mcp__gitlab__mergeMergeRequest", "mcp__gitlab__merge_request_merge",
                     "mcp__gitlab__accept_merge_request", "mcp__gitlab__set_merge_request_auto_merge"):
            with self.subTest(tool=tool):
                self.assertEqual(mcp_actions.human_only(tool), "merge")

    def test_other_merge_request_nouns(self):
        for tool in ("mcp__gitlab__create_merge_request", "mcp__gitlab__update_merge_request",
                     "mcp__gitlab__create_merge_request_note", "mcp__gitlab__get_merge_request_diffs"):
            with self.subTest(tool=tool):
                self.assertIsNone(mcp_actions.human_only(tool))
        self.assertEqual(mcp_actions.action_words("save_merge_request_review"), ["save", "mr", "review"])


def _post_checkout_hook(project, body):
    """Installs a post-checkout hook in a hooks folder of the test's own, set in the repository's local config.

    Never resolve the hooks folder through git: a developer's global core.hooksPath would win,
    and the test would overwrite their real hook.
    """
    hooks = Path(project.tmp) / "test-hooks"
    hooks.mkdir(exist_ok=True)
    hook = hooks / "post-checkout"
    hook.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
    hook.chmod(0o755)
    git(project.root, "config", "--local", "core.hooksPath", hooks.as_posix())
    return hook


class SwitchThatFailsAfterMoving(ProjectTest):
    """Git switches branches, then a failing post-checkout hook makes it exit non-zero."""

    def setUp(self):
        super().setUp()
        self.p.write(".hallgoose/scopes/notes.txt", "notes/**\n")
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "notes scope")
        scoped(self.p, "docs")
        self.before = (self.p.hg / "scope-active.txt").read_bytes()

    def branch(self):
        return git(self.p.root, "branch", "--show-current").stdout.strip()

    def assert_back_on_docs(self, p):
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(self.branch(), "work/docs", p.stdout)
        self.assertEqual((self.p.hg / "scope-active.txt").read_bytes(), self.before)
        self.assertIn("back to its previous state on work/docs", p.stdout)
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/b.md"]})["decision"], "allow")

    def test_hook_fails_on_the_way_in_only(self):
        _post_checkout_hook(self.p, 'test "$(git branch --show-current)" = work/notes && exit 1\nexit 0\n')
        p = self.p.bin("set-scope", "notes", "--branch")
        self.assertIn("could not switch to work/notes", p.stdout)
        self.assert_back_on_docs(p)
        self.assertFalse(git(self.p.root, "branch", "--list", "work/notes").stdout.strip())

    def test_hook_fails_both_ways(self):
        _post_checkout_hook(self.p, "exit 1\n")
        git(self.p.root, "branch", "work/notes")
        p = self.p.bin("set-scope", "notes", "--branch")
        self.assert_back_on_docs(p)

    def test_hook_that_fails_and_strands_the_worktree_locks_it(self):
        # The hook detaches HEAD whenever it runs, so going back can never be confirmed. It uses
        # update-ref, not git switch, so it does not run itself again.
        _post_checkout_hook(self.p, 'git update-ref --no-deref HEAD "$(git rev-parse HEAD)"\nexit 1\n')
        p = self.p.bin("set-scope", "notes", "--branch")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("worktree is locked", p.stdout)
        self.assertFalse((self.p.hg / "scope-active.txt").exists())
        self.assertEqual(self.p.guard({"kind": "write", "paths": ["docs/b.md"]})["rule"], "locked-worktree")

    def test_hook_helper_never_touches_hooks_outside_the_test(self):
        outside = Path(tempfile.mkdtemp(prefix="hallgoose-global-hooks-"))
        self.addCleanup(shutil.rmtree, outside, True)
        (outside / "post-checkout").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cfg = Path(self.p.tmp) / "global.gitconfig"
        cfg.write_text(f"[core]\n\thooksPath = {outside.as_posix()}\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(cfg)}):
            hook = _post_checkout_hook(self.p, "exit 1\n")
        self.assertEqual((outside / "post-checkout").read_text(encoding="utf-8"), "#!/bin/sh\nexit 0\n")
        self.assertTrue(Path(self.p.tmp) in hook.parents)
        local = git(self.p.root, "config", "--local", "core.hooksPath").stdout.strip()
        self.assertEqual(local, hook.parent.as_posix())

    def test_success_is_checked_against_the_real_head(self):
        real_git = scope_cmd.G.git

        def switch_does_nothing(root, *args, **kw):
            if args[:1] == ("switch",) and args[-1] == "work/notes":
                return ""
            return real_git(root, *args, **kw)

        buf = StringIO()
        with redirect_stdout(buf), mock.patch.object(scope_cmd.G, "git", side_effect=switch_does_nothing):
            code = scope_cmd.set_scope("notes", root=self.p.root, branch=True)
        self.assertEqual(code, 1, buf.getvalue())
        self.assertIn("git reported success", buf.getvalue())
        self.assertEqual(self.branch(), "work/docs")
        self.assertEqual((self.p.hg / "scope-active.txt").read_bytes(), self.before)


class LeadingWhitespace(ProjectTest):
    def setUp(self):
        super().setUp()
        scoped(self.p)

    def test_indented_human_only_commands_are_denied_in_every_mode(self):
        cmds = ("vercel", "vercel --yes", "npx vercel", "netlify deploy --prod", "fly deploy", "firebase deploy",
                "gcloud run deploy web", "git push origin work/docs", "git merge main", "terraform apply")
        for mode in ("standard", "audit"):
            self.p.set_mode(mode)
            for cmd in cmds:
                for pad in ("  ", "\t", " \t  ", "\u00a0"):
                    with self.subTest(mode=mode, cmd=cmd, pad=repr(pad)):
                        v = self.p.guard({"kind": "shell", "command": pad + cmd})
                        self.assertEqual((v["decision"], v["category"]), ("deny", "human-only"), json.dumps(v))
                        v = self.p.guard({"kind": "shell", "command": "ls docs\n" + pad + cmd})
                        self.assertEqual(v["decision"], "deny", json.dumps(v))

    def test_indented_harmless_commands_stay_allowed(self):
        for cmd in ("  vercel logs web", "\tls docs", "   git status"):
            with self.subTest(cmd=repr(cmd)):
                self.assertEqual(self.p.guard({"kind": "shell", "command": cmd})["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
