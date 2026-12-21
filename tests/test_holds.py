"""Exercise release decisions through the hook, index and PR checks."""

import unittest

from helpers import ProjectTest, git
from hallgoose import holds

REGISTER = "docs/work/holds.md"
NAME = "0042_mvp_test.sql"
NEW = "db/migrations/" + NAME
OLD = "db/migrations/0001_init.sql"
OPEN = """```toml
version = 1
[[hold]]
id = "payouts"
action = "migration"
status = "open"
history = [
  {date=2026-12-20, status="open", evidence="plan requested"},
]
```
"""
RELEASE = OPEN.replace('status = "open"', 'status = "released"').replace(
    "\n]\n", '\n  {date=2026-12-21, status="released", creator="approved", revision="plan-v2", '
    'evidence="decision-5", filename="' + NAME + '"},\n]\n')
REOPEN = RELEASE.replace('status = "released"', 'status = "open"').replace(
    "\n]\n", '\n  {date=2026-12-22, status="open", evidence="withdrawn"},\n]\n')


class Register(unittest.TestCase):
    def test_invalid_or_conflicting_records(self):
        duplicate = RELEASE[RELEASE.index("[[hold]]"):].split("```")[0]
        for text in ("", OPEN * 2, OPEN.replace("open", "released"),
                     RELEASE.replace("2026-12-21", "2026-12-01"),
                     RELEASE.replace('creator="approved"', 'creator=""'),
                     RELEASE.replace("migration", "review"),
                     RELEASE.replace("status = \"released\"", "status = \"open\""),
                     RELEASE.replace(NAME, "../x.sql"), RELEASE.replace(NAME, "0042_*.sql"),
                     RELEASE.replace("[[hold]]", duplicate + "[[hold]]"),
                     RELEASE.replace("[[hold]]", duplicate.replace("payouts", "other") + "[[hold]]")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                holds.parse(text)

    def test_append_only(self):
        opened, released, reopened = map(holds.parse, (OPEN, RELEASE, REOPEN))
        holds.validate_update(opened, released)
        holds.validate_update(released, reopened)
        for old, new in ((released, {}), (released, opened), ({}, released),
                         (opened, holds.parse(OPEN.replace("requested", "edited")))):
            with self.assertRaises(ValueError):
                holds.validate_update(old, new)
        with self.assertRaises(ValueError):
            holds.authorize(reopened, NEW)


class Gates(ProjectTest):
    def git(self, *args):
        return git(self.p.root, *args).stdout.strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def setup_gate(self, record=OPEN, scope="mvp"):
        cfg = self.p.hg / "config.toml"
        self.p.write(".hallgoose/config.toml", cfg.read_text("utf-8").replace(
            "protected = []", f'migration_register = "{REGISTER}"\nprotected = ["{REGISTER}"]'))
        self.p.write(REGISTER, record)
        self.p.write(OLD, "old\n")
        for name in ("tooling", "mvp"):
            self.p.write(f".hallgoose/scopes/{name}.txt", "docs/**\ndb/migrations/**\n")
        self.base = self.commit()
        self.git("update-ref", holds.MAIN, self.base)
        result = self.p.bin("set-scope", scope, "--branch")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def guard(self, path):
        return self.p.guard(dict(kind="write", paths=[path]))

    def staged(self, allowed):
        self.git("add", "-A")
        self.assert_gate(self.p.bin("check", "pre-commit"), allowed)

    def assert_gate(self, result, allowed):
        self.assertEqual(result.returncode, 0 if allowed else 1, result.stdout + result.stderr)
        if not allowed:
            self.assertIn("migration-hold", result.stdout)

    def ci(self, allowed, branch="work/mvp", tip=None):
        self.assert_gate(self.p.bin("check", "ci", "--base", self.base, "--head", "HEAD",
                                    "--branch", branch, env={"HALLGOOSE_CI_BASE_SHA": tip or self.base}), allowed)

    def test_no_release_even_in_tooling_audit_and_nonwork_ci(self):
        self.setup_gate(scope="tooling")
        self.p.set_mode("audit")
        for path in (NEW, "db/migrations/tmp/file", "db/migrations/README", "DB/MIGRATIONS/x"):
            self.assertEqual(self.guard(path)["rule"], "migration-hold")
        shell = self.p.guard(dict(kind="shell", command="echo test > " + NEW))
        self.assertEqual(shell["rule"], "migration-hold", shell)
        self.assertEqual(self.guard("docs/x")["decision"], "allow")
        self.p.write(NEW, "new")
        self.staged(False)
        self.commit()
        self.ci(False, "feature")

    def test_named_file_and_stale_base(self):
        self.setup_gate(RELEASE)
        self.assertEqual(self.guard(NEW)["decision"], "allow")
        self.p.write(NEW, "new")
        self.staged(True)
        candidate = self.commit()
        self.ci(True)
        self.git("switch", "main")
        self.p.write(REGISTER, REOPEN)
        tip = self.commit()
        self.git("switch", "--detach", candidate)
        self.ci(False, tip=tip)

    def test_different_file(self):
        self.setup_gate(RELEASE)
        for path in (NEW + ".sql", NEW.upper(), NEW.replace("0042", "0043")):
            self.assertEqual(self.guard(path)["rule"], "migration-hold")
        self.p.write(NEW + ".sql", "wrong")
        self.staged(False)
        self.commit()
        self.ci(False)

    def test_rename_onto_release(self):
        self.setup_gate(RELEASE)
        for command in (f"git mv {OLD} {NEW}", f"mv {OLD} {NEW}"):
            result = self.p.guard(dict(kind="shell", command=command))
            self.assertEqual(result["decision"], "deny", result)
        self.git("mv", OLD, NEW)
        self.staged(False)
        self.commit()
        self.ci(False)

    def test_self_release_worktree_index_and_two_commits(self):
        self.setup_gate(scope="tooling")
        self.p.write(REGISTER, RELEASE)
        self.assertEqual(self.guard(NEW)["rule"], "migration-hold")
        self.staged(True)
        self.assertEqual(self.guard(NEW)["rule"], "migration-hold")
        self.commit()
        self.ci(True, "work/tooling")
        self.ci(False, "work/mvp")
        self.assertEqual(self.guard(NEW)["rule"], "migration-hold")
        self.p.write(NEW, "new")
        self.staged(False)
        self.commit()
        self.ci(False, "work/tooling")

    def test_index_and_candidate_are_independent_of_worktree(self):
        self.setup_gate(scope="tooling")
        self.p.write(REGISTER, "broken")
        self.git("add", REGISTER)
        self.p.write(REGISTER, OPEN)
        self.assert_gate(self.p.bin("check", "pre-commit"), False)
        self.git("commit", "-qm", "broken")
        self.ci(False, "work/tooling")

    def test_release_cannot_widen_scope(self):
        self.setup_gate(RELEASE, "docs")
        self.assertEqual(self.guard(NEW)["rule"], "outside-scope")

    def test_no_register_preserves_scope(self):
        self.p.write(".hallgoose/scopes/mvp.txt", "db/migrations/**\n")
        self.commit()
        self.assertEqual(self.p.bin("set-scope", "mvp", "--branch").returncode, 0)
        self.assertEqual(self.guard(NEW)["decision"], "allow")
        self.p.write(NEW, "new")
        self.staged(True)

    def test_missing_authority_and_working_release_withdrawn(self):
        self.setup_gate(RELEASE)
        self.p.write(REGISTER, REOPEN)
        self.assertEqual(self.guard(NEW)["rule"], "migration-hold")
        self.p.write(REGISTER, RELEASE)
        self.git("update-ref", "-d", holds.MAIN)
        self.assertEqual(self.guard(NEW)["rule"], "migration-hold")
        self.p.write(NEW, "new")
        self.staged(False)

    def test_bootstrap_must_be_open(self):
        self.setup_gate(RELEASE)
        self.base = self.git("rev-parse", "HEAD^")
        self.ci(False, "work/tooling")

    def test_missing_register(self):
        self.setup_gate()
        self.git("rm", REGISTER)
        self.assertEqual(self.p.bin("check", "config").returncode, 1)
        self.staged(False)
        self.commit()
        self.ci(False, "work/tooling")

    def test_uncommitted_opt_out_cannot_authorize(self):
        self.setup_gate(scope="tooling")
        cfg = self.p.hg / "config.toml"
        self.p.write(".hallgoose/config.toml", cfg.read_text("utf-8").replace(
            f'migration_register = "{REGISTER}"', ""))
        self.assertEqual(self.guard(NEW)["rule"], "migration-hold")
        self.staged(False)
        self.commit()
        self.ci(False, "work/tooling")

    def test_link_in_index_and_pr(self):
        self.setup_gate(RELEASE)
        blob = self.git("rev-parse", "HEAD:README.md")
        self.git("update-index", "--add", "--cacheinfo", f"120000,{blob},{NEW}")
        self.assert_gate(self.p.bin("check", "pre-commit"), False)
        self.git("commit", "-qm", "link")
        self.ci(False)
