"""Offline evidence checks with real repositories and no provider sessions."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from helpers import BASH, ProjectTest, git
from hallgoose import checks, evidence as E, selftest
from hallgoose.engine import decide


class EvidenceEnvironment(unittest.TestCase):
    def test_invalid_graft_bytes_never_mean_absence(self):
        raw = os.fsencode(Path.cwd()) + b"/bad-\xff/info/grafts\n"

        def reply(root, *args, text=True):
            if "--is-shallow-repository" in args:
                return "false\n"
            return raw.decode("utf-8", "replace") if text else raw

        with patch.object(E.G, "git", reply), self.assertRaisesRegex(E.EvidenceUnavailable, "info/grafts"):
            E._history(".")

    def test_unsupported_git_fails_closed(self):
        unsupported = subprocess.CompletedProcess(["git"], 129, b"", b"unknown option: --no-lazy-fetch")
        with patch.object(subprocess, "run", return_value=unsupported) as run, \
                patch.object(checks, "ci") as ci, patch.object(E, "_directory") as directory:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(E.record("main", "HEAD", "work/docs"), 2)
            self.assertIn("Git 2.45 or newer", out.getvalue())
            for as_json in (True, False):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(E.show("latest", "main", "HEAD", "work/docs", as_json), 1)
                self.assertIn("unverified", out.getvalue())
                self.assertIn("Git 2.45 or newer", out.getvalue())
                if as_json:
                    self.assertEqual(json.loads(out.getvalue())["verdict"], "unverified")
            self.assertEqual(run.call_count, 3)
            for call in run.call_args_list:
                self.assertIn("--no-lazy-fetch", call.args[0])
            ci.assert_not_called()
            directory.assert_not_called()

    def test_override_rejection_includes_empty_values_and_project_env(self):
        for key in ("GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE"):
            with self.subTest(key=key), patch.dict(os.environ, {key: ""}):
                self.assertIn(key, E.G.git_env())
                with E.G.evidence_git():
                    for helper in (E.G.git_env, E.G.project_env):
                        with self.assertRaisesRegex(E.G.GitError, key):
                            helper()
                self.assertIsNone(E.G.project_env())


class Evidence(ProjectTest):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if subprocess.run(["git", "--no-lazy-fetch", "version"], capture_output=True).returncode:
            raise unittest.SkipTest("evidence integration requires Git 2.45 or newer with --no-lazy-fetch")

    def setUp(self):
        super().setUp()
        self.env = patch.dict(os.environ, {"HALLGOOSE_HOME": self.p.home})
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("HALLGOOSE_CI_BASE_SHA", None)
        self.root = self.p.root
        self.directory = E._directory(self.root)
        self.base = git(self.root, "rev-parse", "HEAD").stdout.strip()
        git(self.root, "switch", "-c", "work/docs")
        git(self.root, "commit", "--allow-empty", "-m", "candidate")
        self.head = git(self.root, "rev-parse", "HEAD").stdout.strip()
        self.args = ["--base", "main", "--head", "HEAD", "--branch", "work/docs"]

    def record(self, **kwargs):
        return self.p.bin("check", "ci", "--record", *self.args, **kwargs)

    def show(self, run="latest", **kwargs):
        out = self.p.bin("evidence", "show", run, *self.args, "--json", **kwargs)
        self.assertIn(out.returncode, (0, 1), out.stderr)
        v = json.loads(out.stdout)
        self.assertTrue(v["local_advisory"])
        self.assertEqual(out.returncode == 0, v["verdict"] == "current local pass")
        return v

    def call(self):
        with contextlib.chdir(self.root), contextlib.redirect_stdout(io.StringIO()):
            return E.record("main", "HEAD", "work/docs")

    def test_opt_in_and_pinning(self):
        plain = self.p.bin("check", "ci", *self.args)
        self.assertEqual(plain.returncode, 0, plain.stdout)
        self.assertFalse(self.directory.exists())
        for extra in [("--repo", self.root), ("--policy-dir", str(self.p.hg)),
                      ("--branch", "work/wrong"), ("--head", "main")]:
            result = self.p.bin("check", "ci", "--record", *self.args, *extra)
            self.assertEqual(result.returncode, 2)
        self.assertFalse(self.directory.exists())
        with patch.object(checks, "ci", wraps=checks.ci) as ci:
            self.assertEqual(self.call(), 0)
            self.assertEqual(ci.call_args.args[:3], (self.base, self.head, "work/docs"))
        with patch.object(checks.G, "git", return_value=self.base), self.assertRaises(ValueError):
            checks.ci(self.base, self.head, "work/docs", repo=self.root,
                      policy_dir=str(self.p.hg), observation={})
        item = self.show()
        self.assertEqual(item["before"], item["after"])
        self.assertEqual(item["project"], "absent")
        self.assertEqual(item["verdict"], "current local pass")
        self.assertEqual(item["before"]["policy_source"], "candidate-worktree")
        git(self.root, "switch", "--detach", self.head)
        self.assertEqual(self.record().returncode, 2)
        self.assertEqual(self.show()["verdict"], "stale")
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_remote_movement_even_with_original_sha(self):
        ref = "refs/remotes/origin/main"
        git(self.root, "update-ref", ref, self.base)
        self.args[1] = "origin/main"
        out = self.record()
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("Local advisory", out.stdout)
        self.args[1] = self.base
        self.assertEqual(self.show()["remote"], ref)
        git(self.root, "update-ref", ref, self.head)
        stale = self.show()
        self.assertEqual(stale["verdict"], "stale")
        self.assertIn("fetch", str(stale["reasons"]))
        git(self.root, "update-ref", "-d", ref)
        self.assertEqual(self.show()["verdict"], "unverified")

    def test_symbolic_remote_base(self):
        prefix = "refs/remotes/origin/"
        git(self.root, "update-ref", prefix + "main", self.base)
        git(self.root, "update-ref", prefix + "next", self.head)
        git(self.root, "symbolic-ref", prefix + "HEAD", prefix + "main")
        for name in ("origin/HEAD", prefix + "HEAD", "remotes/origin/HEAD", "origin"):
            self.args[1] = name
            out = self.record()
            self.assertEqual(out.returncode, 2, out.stdout)
            self.assertIn("direct", out.stdout)
        self.assertFalse(self.directory.exists())
        git(self.root, "symbolic-ref", prefix + "HEAD", prefix + "next")
        self.args[1] = self.base
        self.assertEqual(self.show()["verdict"], "unverified")
        git(self.root, "symbolic-ref", "--delete", prefix + "HEAD")
        self.assertEqual(self.show()["verdict"], "unverified")

    def test_remote_alias_spelling_and_conversion(self):
        prefix = "refs/remotes/origin/"
        git(self.root, "update-ref", prefix + "main", self.base)
        git(self.root, "update-ref", prefix + "next", self.base)
        git(self.root, "symbolic-ref", prefix + "HEAD", prefix + "main")
        # Exercise the filesystem's actual lookup rules, including Windows loose refs.
        for name in ("origin/head", "remotes/origin/Head", prefix + "hEAD"):
            with self.subTest(name=name):
                self.args[1] = name
                out = self.record()
                self.assertEqual(out.returncode, 2, out.stdout)
                self.assertFalse(self.directory.exists())
        self.args[1] = "origin/main"
        self.assertEqual(self.record().returncode, 0)
        item = self.show()
        self.assertEqual(item["verdict"], "current local pass")
        # Convert an accepted direct ref to an alias with the same commit.
        git(self.root, "symbolic-ref", prefix + "main", prefix + "next")
        self.args[1] = self.base
        for run in ("latest", item["run"]):
            self.assertEqual(self.show(run)["verdict"], "unverified")

    def test_ambiguous_remote_base(self):
        ref = "refs/remotes/origin/main"
        git(self.root, "update-ref", ref, self.base)
        git(self.root, "tag", "origin/main", self.head)
        git(self.root, "config", "core.warnAmbiguousRefs", "false")
        self.args[1] = "origin/main"
        self.assertEqual(self.record().returncode, 2)
        self.assertFalse(self.directory.exists())
        self.args[1] = ref
        self.assertEqual(self.record().returncode, 0)
        self.assertEqual(self.show()["remote"], ref)

    def test_ambiguous_inspection_of_pinned_base(self):
        self.args[1] = self.base
        self.assertEqual(self.record().returncode, 0)
        pinned = self.show()
        self.assertIsNone(pinned["remote"])
        ref = "refs/remotes/origin/main"
        git(self.root, "tag", "origin/main", self.base)
        git(self.root, "update-ref", ref, self.head)
        git(self.root, "config", "core.warnAmbiguousRefs", "false")
        for run in ("latest", pinned["run"]):
            for base, verdict in (("origin/main", "unverified"), (ref, "stale"),
                                  (self.base, "current local pass")):
                with self.subTest(run=run, base=base):
                    self.args[1] = base
                    self.assertEqual(self.show(run)["verdict"], verdict)

    @unittest.skipUnless(BASH, "needs bash")
    def test_failed_check_survives_unverifiable_base(self):
        ref = "refs/remotes/origin/main"
        git(self.root, "update-ref", ref, self.base)
        git(self.root, "switch", "-c", "feature")
        script = "scripts/checks/project-rules.sh"
        self.p.write(script, "exit 17\n")
        git(self.root, "add", script)
        git(self.root, "commit", "-m", "failing project check")
        self.args[1], self.args[-1] = "origin/main", "feature"
        self.assertEqual(self.record().returncode, 1)
        item = self.show()
        self.assertEqual((item["remote"], item["exit"], item["project_exit"]), (ref, 1, 17))

        git(self.root, "config", "core.warnAmbiguousRefs", "false")
        git(self.root, "tag", "origin/main", self.head)
        for condition in ("ambiguous", "missing"):
            if condition == "missing":
                git(self.root, "tag", "-d", "origin/main")
                git(self.root, "update-ref", "-d", ref)
            for run in ("latest", item["run"]):
                with self.subTest(condition=condition, run=run, output="json"):
                    data = self.show(run)
                    self.assertEqual(data["verdict"], "failed")
                    self.assertEqual((data["run"], data["exit"], data["project"], data["project_exit"]),
                                     (item["run"], 1, "exited", 17))
                    self.assertIn("unambiguous base", " ".join(data["reasons"]))
                    if condition == "missing":
                        self.assertIn("remote-tracking ref unavailable", " ".join(data["reasons"]))
                with self.subTest(condition=condition, run=run, output="text"):
                    out = self.p.bin("evidence", "show", run, *self.args)
                    self.assertEqual(out.returncode, 1)
                    self.assertIn(f"{item['run']} | failed | check exit 1", out.stdout)
                    self.assertIn("project rules: exited (exit 17)", out.stdout)
                    self.assertIn("unambiguous base", out.stdout)
                    if condition == "missing":
                        self.assertIn("remote-tracking ref unavailable", out.stdout)

    @unittest.skipUnless(BASH, "needs bash")
    def test_exact_recorded_worktree(self):
        # Windows trims ordinary spaces from filenames but supports a no-break space.
        candidate = self.root + ("\u00a0" if os.name == "nt" else " ")
        git(self.root, "worktree", "add", "-b", "feature", candidate, "HEAD")
        script = "scripts/checks/project-rules.sh"
        Path(candidate, script).write_bytes(b"exit 17\n")
        git(candidate, "add", script)
        git(candidate, "commit", "-m", "failing project check")
        self.args[-1] = "feature"
        out = self.record(cwd=candidate)
        item = self.show(cwd=candidate)
        self.assertEqual((out.returncode, item["verdict"], item["project_exit"]),
                         (1, "failed", 17), out.stdout)

    def test_replacement_clone_at_same_path(self):
        self.assertEqual(self.call(), 0)
        old = self.show()["run"]
        original = Path(self.p.tmp, "original")
        Path(self.root).rename(original)
        git(original, "clone", "--no-hardlinks", "-c", "core.autocrlf=false", str(original), self.root)
        git(self.root, "branch", "main", self.base)
        self.assertEqual(git(self.root, "rev-parse", "HEAD").stdout.strip(), self.head)
        self.assertFalse(git(self.root, "status", "--porcelain").stdout)
        self.assertNotEqual(self.show()["verdict"], "current local pass")
        self.assertNotEqual(self.show(old)["verdict"], "current local pass")
        self.assertEqual(self.call(), 0)
        self.assertEqual(self.show()["verdict"], "current local pass")

    def _overtaken(self, interrupt):
        mkdir = Path.mkdir
        overtaken = []

        def delayed(path, *args, **kwargs):
            if path.parent == self.directory and not overtaken:
                overtaken.append(path)
                for _ in range(2):
                    self.assertEqual(self.record().returncode, 0)
                self.assertEqual(self.show()["verdict"], "current local pass")
            return mkdir(path, *args, **kwargs)

        with patch.object(Path, "mkdir", delayed), patch.object(checks, "ci", return_value=1,
                side_effect=KeyboardInterrupt if interrupt else None), \
                patch.object(E, "_utc", return_value="2000-01-01T00:00:00.000000+00:00"):
            if interrupt:
                with self.assertRaises(KeyboardInterrupt):
                    self.call()
            else:
                self.assertEqual(self.call(), 1)
        self.assertTrue(overtaken)
        item = self.show()
        self.assertEqual(item["verdict"], "unverified" if interrupt else "failed")
        self.assertEqual(item["sequence"], 3)

    def test_delayed_writer_failure(self):
        self._overtaken(False)

    def test_delayed_writer_interrupt(self):
        self._overtaken(True)

    def test_other_clone_cannot_supply_remote_refs(self):
        ref = "refs/remotes/origin/main"
        git(self.root, "update-ref", ref, self.base)
        self.args[1] = "origin/main"
        self.assertEqual(self.record().returncode, 0)
        other = Path(self.p.tmp, "other")
        git(self.root, "clone", "--no-hardlinks", self.root, str(other))
        self.assertEqual(git(other, "rev-parse", ref).stdout.strip(), self.base)
        self.assertEqual(git(other, "rev-parse", "HEAD").stdout.strip(), self.head)
        git(self.root, "update-ref", ref, self.head)
        self.assertEqual(self.show()["verdict"], "stale")
        env = {"GIT_COMMON_DIR": str(other / ".git")}
        report = self.show(env=env)
        self.assertEqual(report["verdict"], "unverified")
        self.assertIn("GIT_COMMON_DIR", str(report["reasons"]))
        out = self.record(env=env)
        self.assertEqual(out.returncode, 2, out.stdout)
        self.assertIn("GIT_COMMON_DIR", out.stdout)
        self.assertEqual(len(list(self.directory.iterdir())), 1)
        self.assertEqual(self.show()["verdict"], "stale")

    def _hidden_attribution(self, boundary):
        trailer = "Co-Authored-By: Example <author@example.invalid>"
        git(self.root, "commit", "--allow-empty", "-m", "middle", "-m", trailer)
        git(self.root, "commit", "--allow-empty", "-m", "tip")
        tip = git(self.root, "rev-parse", "HEAD").stdout.strip()

        def messages():
            return git(self.root, "--no-replace-objects", "log", "--format=%B", self.base + ".." + tip).stdout

        self.assertIn(trailer, messages())
        self.assertEqual(self.record().returncode, 1)
        # A legitimate green record for the shorter range must also become unverified.
        middle = git(self.root, "rev-parse", "HEAD^").stdout.strip()
        self.args[1] = middle
        self.assertEqual(self.record().returncode, 0)
        self.assertEqual(self.show()["verdict"], "current local pass")
        self.args[1] = "main"
        path = git(self.root, "rev-parse", "--git-path", boundary).stdout.strip()
        self.p.write(path, tip + (" " + self.base if boundary == "info/grafts" else "") + "\n")
        self.assertEqual(messages().strip(), "tip")
        out = self.record()
        self.assertEqual(out.returncode, 2, out.stdout)
        self.assertIn(boundary, out.stdout)
        self.assertEqual(len(list(self.directory.iterdir())), 2)
        self.args[1] = middle
        report = self.show()
        self.assertEqual(report["verdict"], "unverified")
        self.assertIn(boundary, str(report["reasons"]))

    def test_grafts_hide_attribution(self):
        self._hidden_attribution("info/grafts")

    def test_shallow_hide_attribution(self):
        self._hidden_attribution("shallow")

    def test_shared_graft_file_and_history_change_during_check(self):
        linked = Path(self.p.tmp, "linked")
        git(self.root, "worktree", "add", "--detach", str(linked), "HEAD")

        def change_history(*args, observation, **kwargs):
            observation.update(project="absent")
            self.p.write(".git/info/grafts", "")
            return 0

        with patch.object(checks, "ci", change_history):
            self.assertEqual(self.call(), 0)
        self.assertIn("info/grafts", str(self.show(cwd=linked)["reasons"]))
        Path(self.root, ".git/info/grafts").unlink()
        item = self.show()
        self.assertIsNone(item["after"])
        self.assertEqual(item["verdict"], "unverified")

    def test_rollback_before_failed_attempt(self):
        with patch.object(E, "_utc", return_value="2026-12-22T10:00:00.000000+00:00"):
            self.assertEqual(self.call(), 0)
        first = self.show()["run"]
        with patch.object(E, "_utc", return_value="2026-12-22T09:51:00.000000+00:00"), \
                patch.object(checks, "ci", return_value=1):
            self.assertEqual(self.call(), 1)
        item = self.show()
        self.assertEqual(item["verdict"], "failed")
        self.assertEqual(item["exit"], 1)
        self.assertNotEqual(item["run"], first)
        self.assertEqual(self.show(first)["verdict"], "current local pass")

    def test_in_process_restores_environment(self):
        for outcome in (0, RuntimeError(), KeyboardInterrupt()):
            def check(*args, observation, **kwargs):
                self.assertEqual(E.G.project_env()["GIT_NO_LAZY_FETCH"], "1")
                if outcome:
                    raise outcome
                observation.update(project="absent")
                return 0

            with self.subTest(outcome=outcome), patch.object(checks, "ci", check):
                if isinstance(outcome, KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        self.call()
                else:
                    self.assertEqual(self.call(), 2 if outcome else 0)
                self.assertIsNone(E.G.project_env())
                with contextlib.chdir(self.root), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(E.show("latest", "main", "HEAD", "work/docs", True), 1 if outcome else 0)
                self.assertIsNone(E.G.project_env())

    def test_rollback_before_interrupted_attempt(self):
        with patch.object(E, "_utc", return_value="2026-12-22T10:00:00.000000+00:00"):
            self.assertEqual(self.call(), 0)
        with patch.object(E, "_utc", return_value="2026-12-22T09:51:00.000000+00:00"), \
                patch.object(checks, "ci", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.call()
        item = self.show()
        self.assertEqual(item["verdict"], "unverified")
        self.assertIn("incomplete attempt", item["reasons"])
        with patch.object(E, "_utc", return_value="2026-12-22T09:52:00.000000+00:00"):
            self.assertEqual(self.call(), 0)
        self.assertIn("09:52", self.show()["started"])

    def test_raw_base_sha_and_missing_policy_tree(self):
        self.args[1] = self.base
        self.assertEqual(self.record().returncode, 0)
        self.assertEqual(self.show()["verdict"], "current local pass")
        tree = git(self.root, "rev-parse", "HEAD:docs").stdout.strip()
        tip = git(self.root, "commit-tree", tree, "-m", "no policy").stdout.strip()
        git(self.root, "switch", "-c", "feature")
        self.args[1], self.args[-1] = tip, "feature"
        self.assertEqual(self.record().returncode, 0)
        self.assertEqual(self.show()["verdict"], "unverified")

    def test_tip_source_and_mismatched_preflight(self):
        tree = git(self.root, "rev-parse", "HEAD^{tree}").stdout.strip()
        sibling = git(self.root, "commit-tree", tree, "-p", self.base, "-m", "sibling").stdout.strip()
        denied = self.record(env={"HALLGOOSE_CI_BASE_SHA": sibling})
        self.assertEqual(denied.returncode, 2)
        self.assertIn("HALLGOOSE_CI_BASE_SHA", denied.stdout)
        self.assertFalse(self.directory.exists())
        with patch.dict(os.environ, {"HALLGOOSE_CI_BASE_SHA": ""}), patch.object(checks, "ci") as ci:
            self.assertEqual(self.call(), 2)
            ci.assert_not_called()
        self.assertFalse(self.directory.exists())

        for source, env in (("base", {}), ("environment", {"HALLGOOSE_CI_BASE_SHA": self.base})):
            with self.subTest(source=source):
                out = self.record(env=env)
                self.assertEqual(out.returncode, 0, out.stdout)
                self.assertIn("tip_source=" + source, out.stdout)
                item = self.show(env=env)
                self.assertEqual(item["verdict"], "current local pass")
                self.assertEqual(item["tip_source"], source)
                folder = self.directory / item["run"][:16]
                start = json.loads((folder / "start.json").read_bytes())
                result = json.loads((folder / "result.json").read_bytes())
                for snapshot in (start["before"], result["before"], result["after"]):
                    self.assertEqual(snapshot["tip"], self.base)
                    self.assertEqual(snapshot["tip_source"], source)
                text = self.p.bin("evidence", "show", item["run"], *self.args, env=env)
                self.assertEqual(text.returncode, 0, text.stdout)
                self.assertIn("tip_source=" + source, text.stdout)
        self.assertEqual(self.show()["verdict"], "stale")

    def test_check_input_changes_even_when_ignored(self):
        self.p.write(".git/info/exclude", "/scripts/checks/extra.py\n")
        self.assertEqual(self.call(), 0)
        self.p.write("scripts/checks/extra.py", "# ignored check input\n")
        self.assertEqual(self.show()["verdict"], "stale")

    def test_alternate_index_cannot_hide_staging(self):
        self.assertEqual(self.call(), 0)
        alt = shutil.copyfile(Path(self.root, ".git/index"), Path(self.p.tmp, "alternate"))
        self.p.write("docs/a.md", "staged only\n")
        git(self.root, "add", "docs/a.md")
        self.p.write("docs/a.md", "hello\n")
        env = {"GIT_INDEX_FILE": str(alt)}
        self.assertTrue(self.show()["reasons"])
        self.assertEqual(self.show(env=env)["verdict"], "unverified")
        self.assertEqual(self.record(env=env).returncode, 2)
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_hidden_index_entries(self):
        self.assertEqual(self.call(), 0)
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                git(self.root, "update-index", "--" + flag, "docs/a.md")
                self.p.write("docs/a.md", "hidden change\n")
                try:
                    self.assertEqual(self.show()["verdict"], "unverified")
                    self.assertEqual(self.record().returncode, 2)
                finally:
                    self.p.write("docs/a.md", "hello\n")
                    git(self.root, "update-index", "--no-" + flag, "docs/a.md")

    def test_replaced_base_cannot_hide_scope_failure(self):
        self.p.write("apps/private.txt", "outside scope\n")
        git(self.root, "add", "apps")
        git(self.root, "commit", "-m", "app")
        tree = git(self.root, "rev-parse", "HEAD^{tree}").stdout.strip()
        substitute = git(self.root, "commit-tree", tree, "-m", "replacement").stdout.strip()
        git(self.root, "replace", self.base, substitute)
        self.assertFalse(git(self.root, "diff", "--name-only", self.base, "HEAD").stdout)
        out = self.record()
        git(self.root, "replace", "-d", self.base)
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertEqual(self.show()["verdict"], "failed")

    def test_branch_with_same_named_tag(self):
        git(self.root, "tag", "work/docs", self.base)
        self.args[-1] = "heads/work/docs"
        self.assertEqual(self.record().returncode, 2)
        self.assertFalse(self.directory.exists())
        self.args[-1] = "work/docs"
        self.assertEqual(self.record().returncode, 0)
        self.assertEqual(self.show()["verdict"], "current local pass")
        self.p.write("apps/private.txt", "outside scope\n")
        git(self.root, "add", "apps")
        git(self.root, "commit", "-m", "app")
        self.assertEqual(self.record().returncode, 1)
        self.assertEqual(self.show()["verdict"], "failed")

    def test_missing_promised_tree_stays_offline(self):
        # Keep the candidate complete. Only the base tree needs the local promisor.
        self.p.write("docs/a.md", "candidate\n")
        git(self.root, "commit", "-am", "edit docs")
        self.assertEqual(self.record().returncode, 0)
        remote = Path(self.p.tmp, "source.git")
        git(self.root, "clone", "--bare", "--no-hardlinks", ".", str(remote))
        git(remote, "config", "uploadpack.allowFilter", "true")
        git(self.root, "remote", "add", "origin", remote.as_uri())
        git(self.root, "config", "remote.origin.promisor", "true")
        git(self.root, "config", "remote.origin.partialclonefilter", "tree:0")
        oid = git(self.root, "rev-parse", "main^{tree}").stdout.strip()
        obj = Path(self.root, ".git/objects", oid[:2], oid[2:])
        obj.rename(Path(self.p.tmp, "withheld-tree"))
        trace = Path(self.p.tmp, "trace.json")
        result = self.show(env={"GIT_TRACE2_EVENT": trace.as_posix(), "GIT_NO_LAZY_FETCH": "0"})
        children = [e["argv"] for e in map(json.loads, trace.read_bytes().splitlines())
                    if e["event"] == "child_start"]
        self.assertFalse(any("fetch" in c for c in children), children)
        self.assertEqual(result["verdict"], "unverified")
        probe = git(self.root, "--no-lazy-fetch", "cat-file", "-e", oid, check=False)
        self.assertNotEqual(probe.returncode, 0)

    def test_invalid_chronology_and_equal_clock_readings(self):
        self.assertEqual(self.call(), 0)
        folder, = self.directory.iterdir()
        path = folder / "result.json"
        data = json.loads(path.read_bytes())
        for stamp in ("2000-01-01T00:00:00.000000+00:00", data["finished"].replace("+00:00", "Z")):
            with self.subTest(stamp=stamp):
                path.write_text(json.dumps(dict(data, finished=stamp)))
                self.assertEqual(self.show()["verdict"], "unverified")
        path.write_text(json.dumps(data))
        with patch.object(E, "_utc", return_value=data["started"]), patch.object(checks, "ci", return_value=1):
            self.assertEqual(self.call(), 1)
        self.assertEqual(self.show()["verdict"], "failed")
        self.assertEqual(self.show(data["run"])["verdict"], "current local pass")

    def test_collision_and_invalid_sequence(self):
        self.assertEqual(self.call(), 0)
        first = self.show()["run"]
        # Simulate two writers scanning the same predecessor before either mkdir.
        reserve = E._reserve

        def simultaneous(directory):
            with patch.object(Path, "iterdir", return_value=iter(())):
                return reserve(directory)

        with patch.object(E, "_reserve", simultaneous):
            self.assertEqual(self.call(), 0)
        self.assertEqual(self.show(first)["verdict"], "current local pass")
        wrong_id = first[:-1] + ("1" if first[-1] == "0" else "0")
        self.assertEqual(self.show(wrong_id)["verdict"], "unverified")
        latest = self.show()
        self.assertEqual((latest["sequence"], latest["verdict"]), (2, "current local pass"))
        path = self.directory / latest["run"][:16] / "start.json"
        data = json.loads(path.read_bytes())
        for value in (True, 0, 3, 2.0):
            path.write_text(json.dumps(dict(data, sequence=value)))
            self.assertEqual(self.show()["verdict"], "unverified")

    def _overlapping_read(self, interrupt):
        # Pause A just before publication, then pause latest after selecting A.
        publish, iterdir = E._publish, Path.iterdir
        pending = []

        def defer(folder, name, data):
            if name == "result.json":
                pending.append((folder, name, data))
            else:
                publish(folder, name, data)

        with patch.object(E, "_publish", defer):
            self.assertEqual(self.call(), 0)
        first, = pending

        def resume(folder):
            if pending and folder == first[0]:
                pending.pop()
                with patch.object(checks, "ci", return_value=1,
                                  side_effect=KeyboardInterrupt if interrupt else None):
                    if interrupt:
                        with self.assertRaises(KeyboardInterrupt):
                            self.call()
                    else:
                        self.assertEqual(self.call(), 1)
                publish(*first)
            return iterdir(folder)

        out = io.StringIO()
        with patch.object(Path, "iterdir", resume), contextlib.chdir(self.root), contextlib.redirect_stdout(out):
            code = E.show("latest", "main", "HEAD", "work/docs", True)
        self.assertFalse(pending)
        self.assertEqual((code, json.loads(out.getvalue())["verdict"]), (1, "unverified"))
        self.assertEqual(self.show(first[2]["run"])["verdict"], "current local pass")
        self.assertEqual(self.show()["verdict"], "unverified" if interrupt else "failed")

    def test_overlapping_read_failure(self):
        self._overlapping_read(False)

    def test_overlapping_read_interruption(self):
        self._overlapping_read(True)

    def test_reverse_completion_and_sequence_exhaustion(self):
        def late_pass(*args, observation, **kwargs):
            with patch.object(checks, "ci", return_value=1):
                self.assertEqual(self.call(), 1)
            observation.update(project="absent")
            return 0

        with patch.object(checks, "ci", late_pass):
            self.assertEqual(self.call(), 0)
        item = self.show()
        self.assertEqual((item["sequence"], item["verdict"]), (2, "failed"))
        (self.directory / ("f" * 16)).mkdir()
        with patch.object(checks, "ci") as ci:
            self.assertEqual(self.call(), 2)
            ci.assert_not_called()
        self.assertEqual(self.show()["verdict"], "unverified")

    def test_success_dirtying_checkout_stays_unverified(self):
        def dirty(*args, observation, **kwargs):
            observation.update(project="absent")
            self.p.write("untracked", "left by check")
            return 0

        with patch.object(checks, "ci", dirty):
            self.assertEqual(self.call(), 0)
        item = self.show()
        self.assertTrue(item["after"]["untracked"])
        self.assertEqual((item["exit"], item["verdict"]), (0, "unverified"))

    def test_clock_rollback_leaves_only_start(self):
        with patch.object(E, "_utc", side_effect=[E._utc(), "2000-01-01T00:00:00.000000+00:00"]):
            self.assertEqual(self.call(), 3)
        item = self.show()
        self.assertEqual(item["verdict"], "unverified")
        self.assertNotIn("finished", item)

    def test_real_linked_evidence_directory(self):
        self.assertEqual(self.call(), 0)
        target = Path(self.p.tmp, "redirect")
        self.directory.rename(target)
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(target), str(self.directory))
        else:
            self.directory.symlink_to(target, target_is_directory=True)
        self.assertEqual(self.show()["verdict"], "unverified")
        self.assertEqual(self.record().returncode, 2)
        self.assertEqual(len(list(target.iterdir())), 1)

    @unittest.skipUnless(BASH, "needs bash")
    def test_git_environment_is_scoped_to_evidence(self):
        script = "scripts/checks/project-rules.sh"
        self.p.write(script, 'test "$GIT_NO_REPLACE_OBJECTS" = 1 && test "$GIT_NO_LAZY_FETCH" = 1\n')
        git(self.root, "switch", "-c", "feature")
        git(self.root, "add", script)
        git(self.root, "commit", "-m", "project rule")
        self.args[-1] = "feature"
        env = {"GIT_NO_REPLACE_OBJECTS": "0", "GIT_NO_LAZY_FETCH": "0"}
        self.assertEqual(self.record(env=env).returncode, 0)
        self.assertEqual(self.show()["project_exit"], 0)
        self.assertEqual(self.p.bin("check", "ci", *self.args, env=env).returncode, 1)
        self.assertIsNone(E.G.project_env())

    def test_same_tree_new_commit_and_policy_tip(self):
        self.p.write(".hallgoose/scopes/docs.txt", "docs/**\n")
        git(self.root, "switch", "-c", "feature")
        git(self.root, "commit", "-am", "policy")
        self.args[-1] = "feature"
        self.assertIn("WARNING: candidate policy tree differs", self.record().stdout)
        item = self.show()
        self.assertEqual(item["before"]["policy_comparison"], "different")
        self.assertEqual(item["verdict"], "current local pass")
        self.assertEqual(self.show(env={"HALLGOOSE_CI_BASE_SHA": self.head})["verdict"], "stale")
        self.assertEqual(self.show(env={"HALLGOOSE_CI_BASE_SHA": "f"*40})["verdict"], "unverified")
        git(self.root, "commit", "--allow-empty", "-m", "same tree")
        self.assertEqual(self.show()["verdict"], "stale")
        self.args[3] = item["before"]["head"]
        self.assertEqual(self.show()["verdict"], "stale")

    def test_dirty_before_during_and_unknown(self):
        self.assertEqual(self.call(), 0)
        self.p.write("docs/a.md", "a")
        git(self.root, "add", "docs/a.md")
        self.p.write("docs/a.md", "b")
        self.p.write("sensitive-name", "sentinel")
        self.assertEqual(self.show()["verdict"], "unverified")
        self.assertEqual(self.call(), 0)
        item = self.show()
        self.assertEqual(item["verdict"], "unverified")
        self.assertTrue(all(item["before"][k] for k in ("staged", "unstaged", "untracked")))
        self.assertNotIn("sensitive-name", str(item))
        with patch.object(E, "_status", side_effect=E.G.GitError("unknown")):
            self.assertEqual(self.call(), 2)

    @unittest.skipUnless(BASH, "needs bash")
    def test_real_script_exit_dirty_completion_and_no_replay(self):
        script = "scripts/checks/project-rules.sh"
        self.p.write(script, "echo PRIVATE_SENTINEL\necho x >> ran\nexit 27\n")
        git(self.root, "add", script)
        git(self.root, "commit", "-m", "project rule")
        out = self.record()
        self.assertEqual(out.returncode, 1, out.stdout)
        result = self.show()
        self.assertEqual((result["exit"], result["project_exit"], result["verdict"]), (1, 27, "failed"))
        self.assertFalse(result["before"]["untracked"])
        self.assertTrue(result["after"]["untracked"])
        self.assertEqual(Path(self.root, "ran").read_text(), "x\n")
        for path in self.directory.rglob("*.json"):
            self.assertNotIn("PRIVATE_SENTINEL", path.read_text())

    def test_project_timeout_and_launch_error(self):
        self.p.write("scripts/checks/project-rules.sh", "exit 0")
        with patch.object(checks.project, "bash_executable", return_value="bash"):
            for failure, state in [(OSError(), "launch-error"), (subprocess.TimeoutExpired("x", 1), "timeout")]:
                with patch.object(checks.project, "run", side_effect=failure):
                    self.assertEqual(self.call(), 1)
                self.assertEqual(self.show()["project"], state)

    def test_newest_includes_failed_interrupted_and_raised(self):
        self.assertEqual(self.call(), 0)
        with patch.object(checks, "ci", return_value=2):
            self.assertEqual(self.call(), 2)
        self.assertEqual(self.show()["exit"], 2)
        with patch.object(checks, "ci", side_effect=RuntimeError("not an exit")):
            self.assertEqual(self.call(), 2)
        self.assertIsNone(self.show()["exit"])
        with patch.object(checks, "ci", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.call()
        item = self.show()
        self.assertEqual(item["verdict"], "unverified")
        self.assertNotIn("finished", item)

    def test_publication_failures(self):
        with patch.object(E, "_publish", side_effect=PermissionError()), patch.object(checks, "ci") as ci:
            self.assertEqual(self.call(), 2)
            ci.assert_not_called()
        publish = E._publish

        def incomplete(folder, name, obj):
            if name == "result.json":
                raise PermissionError()
            publish(folder, name, obj)

        with patch.object(E, "_publish", incomplete):
            for status, expected in [(0, 3), (1, 1), (2, 2)]:
                with patch.object(checks, "ci", return_value=status):
                    self.assertEqual(self.call(), expected)
            output = io.StringIO()
            with contextlib.chdir(self.root), contextlib.redirect_stdout(output), \
                    patch.object(checks, "ci", side_effect=RuntimeError()):
                self.assertEqual(E.record("main", "HEAD", "work/docs"), 2)
            self.assertIn("Local check exit unknown. Completion not saved", output.getvalue())

    def test_concurrent_and_corrupt_records(self):
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual([p.returncode for p in pool.map(lambda _: self.record(), range(2))], [0, 0])
        dirs = list(self.directory.iterdir())
        self.assertEqual(len(dirs), 2)
        runs = [E._start(d)["run"] for d in dirs]
        self.assertEqual(self.show()["sequence"], 2)
        for run in runs:
            self.assertEqual(self.show(run)["verdict"], "current local pass")
        d = dirs[0]
        with self.assertRaises(FileExistsError):
            E._publish(d, "result.json", {})
        self.assertEqual(self.show(runs[0])["verdict"], "unverified")
        self.assertEqual(self.show("../invalid")["verdict"], "unverified")
        path = dirs[1] / "result.json"
        data = json.loads(path.read_bytes())
        for invalid in [dict(data, run=runs[0]), dict(data, schema=100), dict(data, exit=False),
                        dict(data, project_exit=1), dict(data, before={})]:
            path.write_text(json.dumps(invalid))
            self.assertEqual(self.show(runs[1])["verdict"], "unverified")
        path.write_text("{")
        self.assertEqual(self.show(runs[1])["verdict"], "unverified")

    def test_linked_worktree_cannot_claim_original(self):
        self.assertEqual(self.call(), 0)
        other = Path(self.p.tmp, "linked")
        git(self.root, "worktree", "add", "--detach", str(other), "HEAD")
        self.assertEqual(self.show(cwd=other)["verdict"], "unverified")
        self.assertFalse(E._directory(str(other)).exists())
        with patch.object(E, "_is_link", side_effect=lambda path: path == self.directory):
            with self.assertRaises(ValueError):
                E._directory(self.root)


class EvidencePolicy(ProjectTest):
    def test_separate_git_directory_graft(self):
        # Run the real POSIX byte-path fixture even on Git without --no-lazy-fetch.
        root = self.p.root
        name = os.fsdecode(b"git-\xff") if os.name == "posix" else "git-unicode-\u00e9"
        metadata = Path(self.p.tmp, name)
        subprocess.run(["git", "init", "-q", "--separate-git-dir", str(metadata)],
                       cwd=root, capture_output=True, check=True)
        base = git(root, "rev-parse", "HEAD").stdout.strip()
        trailer = "Co-Authored-By: Example <author@example.invalid>"
        git(root, "commit", "--allow-empty", "-m", "middle", "-m", trailer)
        git(root, "commit", "--allow-empty", "-m", "tip")
        tip = git(root, "rev-parse", "HEAD").stdout.strip()
        log = ["--no-replace-objects", "log", "--format=%B", base + ".." + tip]
        self.assertIn(trailer, git(root, *log).stdout)
        (metadata / "info").mkdir(exist_ok=True)
        (metadata / "info/grafts").write_text(f"{tip} {base}\n")
        self.assertEqual(git(root, *log).stdout.strip(), "tip")
        with self.assertRaisesRegex(E.EvidenceUnavailable, "info/grafts"):
            E._history(root)
        if subprocess.run(["git", "--no-lazy-fetch", "version"], capture_output=True).returncode == 0:
            args = ["--base", base, "--head", tip, "--branch", "main"]
            out = self.p.bin("check", "ci", "--record", *args)
            self.assertEqual(out.returncode, 2)
            self.assertIn("info/grafts", out.stdout)
            self.assertFalse((Path(self.p.home) / "evidence").exists())
            read = self.p.bin("evidence", "show", "latest", *args)
            self.assertEqual(read.returncode, 1)
            self.assertIn("info/grafts", read.stdout)

    def test_tmp_evidence_denied_in_both_installations(self):
        for enabled in (False, True):
            with patch.dict(os.environ, {"HALLGOOSE_HOME": self.p.home}), \
                    patch("hallgoose.exchange.enabled", return_value=enabled):
                for case in selftest.load_cases(self.p.hg / "tests/policy-cases.tsv"):
                    if case.id.startswith("evidence-"):
                        self.p.set_mode(case.mode)
                        v = decide(selftest.make_request(case, self.p.root))
                        self.assertEqual((v.decision, v.rule), ("deny", "outside-repo"), case.id)
