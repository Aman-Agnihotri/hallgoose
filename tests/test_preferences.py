"""Human settings transactions, on real installed copies and temporary Git indexes."""

import os
import unittest
from contextlib import chdir, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from helpers import HARNESSES, InstalledProject, git, tree
from hallgoose import board, cli, preferences as prefs, status, terminal


class Preferences(unittest.TestCase):
    def setUp(self):
        self.p = InstalledProject(HARNESSES)
        self.addCleanup(self.p.close)
        self.root = Path(self.p.root).resolve()
        self.path = self.root / prefs.LOCAL
        self.enterContext(patch.dict(os.environ, self.p.env({})))
        p = self.p.bin("orchestration", "enable")
        self.assertEqual(p.returncode, 0, p.stdout)
        self.p.commit_all()
        self.before = prefs.inspect(self.root)

    def test_new_pin_same_as_default_off_inherit_and_undo(self):
        orig = self.before
        pin = prefs.plan(orig, "implementer", orig.defaults["implementer"])
        self.assertFalse(self.path.exists())
        undo = prefs.apply(pin)
        self.assertEqual(undo.before.local, {"implementer": "claude:sonnet"})
        self.assertEqual(self.p.status(), "")
        off = prefs.apply(prefs.plan(undo.before, "implementer", "")).before
        self.assertEqual(off.effective("implementer"), "")
        inherit = prefs.apply(prefs.plan(off, "implementer", None)).before
        self.assertNotIn("implementer", inherit.local)
        self.assertEqual(inherit.effective("implementer"), "claude:sonnet")
        self.assertEqual(self.p.status(), "")
        if os.name != "nt":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_exact_undo_and_preservation(self):
        undo = prefs.apply(prefs.plan(self.before, "reviewer", "codex:test"))
        prefs.apply(undo)
        self.assertFalse(self.path.exists())
        old = b"# private\r\n[models]\r\nreviewer  = 'codex:test'   # keep me\r\narchitect = \"\""
        self.path.write_bytes(old)
        settings = prefs.inspect(self.root)
        change = prefs.plan(settings, "reviewer", "claude:opus")
        self.assertEqual(change.data, old.replace(b"codex:test", b"claude:opus"))
        undo = prefs.apply(change)
        self.assertEqual(self.path.read_bytes(), change.data)
        inherit = prefs.plan(undo.before, "reviewer", None)
        self.assertIn(b"\r\n# keep me\r\narchitect", inherit.data)
        prefs.apply(undo)
        self.assertEqual(self.path.read_bytes(), old)

    def test_validation_and_conflicts(self):
        for role, model in (("other", ""), ("implementer", "missing:x"), ("reviewer", "codex:- foo"),
                            ("architect", "claude:\n"), ("architect", None)):
            with self.assertRaises(prefs.EditError):
                prefs.plan(self.before, role, model)
        draft = prefs.plan(self.before, "reviewer", "codex:test")
        self.path.write_bytes(b'[models]\nreviewer = ""\n')
        with self.assertRaises(prefs.EditError):
            prefs.apply(draft)
        self.assertEqual(self.path.read_bytes(), b'[models]\nreviewer = ""\n')
        self.path.unlink()
        git(self.root, "switch", "-qc", "new-branch")
        with self.assertRaises(prefs.EditError):
            prefs.apply(draft)
        self.assertFalse(self.path.exists())

    def test_unignored_tracked_and_linked_settings_refused(self):
        ignores = self.path.with_name(".gitignore")
        original = ignores.read_bytes()
        ignores.write_bytes(original + b"\n!roles.local.toml\n")
        with self.assertRaisesRegex(prefs.EditError, "ignore"):
            prefs.inspect(self.root)
        ignores.write_bytes(original)
        other = self.root.parent / "other"
        other.write_bytes(b"[models]\n")
        os.link(other, self.path)
        with self.assertRaisesRegex(prefs.EditError, "links"):
            prefs.inspect(self.root)
        self.path.unlink()
        self.path.write_bytes(b"[models]\n")
        git(self.root, "add", "-f", prefs.LOCAL)
        with self.assertRaisesRegex(prefs.EditError, "untracked"):
            prefs.inspect(self.root)

    def test_busy_and_failed_replace(self):
        draft = prefs.plan(self.before, "implementer", "codex:example")
        lock = self.before.gitdir / "hallgoose-models.lock"
        lock.touch()
        with self.assertRaisesRegex(prefs.EditError, "lock"):
            prefs.apply(draft)
        lock.unlink()
        with patch.object(os, "replace", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                prefs.apply(draft)
        self.assertFalse(lock.exists())
        self.assertFalse(self.path.exists())
        self.assertFalse(list(self.path.parent.glob(".roles-*")))

    def test_failed_verification_only_restores_our_change(self):
        draft = prefs.plan(self.before, "implementer", "codex:example")
        verify = prefs._verified
        with patch.object(prefs, "_verified", side_effect=[OSError(), None]) as check:
            def transient(change):
                if check.call_count == 1:
                    raise OSError()
                return verify(change)
            check.side_effect = transient
            with self.assertRaisesRegex(prefs.EditError, "Restored"):
                prefs.apply(draft)
        self.assertFalse(self.path.exists())
        external = b'[models]\nreviewer = "codex:other"\n'
        def conflict(change):
            self.path.write_bytes(external)
            return verify(change)
        with patch.object(prefs, "_verified", side_effect=conflict):
            with self.assertRaisesRegex(prefs.EditError, "Inspect"):
                prefs.apply(draft)
        self.assertEqual(self.path.read_bytes(), external)

    def test_linked_worktree_and_stale_undo(self):
        target = self.root.parent / "review space"
        git(self.root, "worktree", "add", "-q", "--detach", str(target))
        (target / ".hallgoose/role-active.txt").write_text("reviewer\n")
        undo = prefs.apply(prefs.plan(prefs.inspect(target), "reviewer", "antigravity:neon"))
        self.assertFalse(self.path.exists())
        self.assertEqual(undo.before.active, "reviewer")
        external = b'[models]\nreviewer = "claude:sonnet"\n'
        (target / prefs.LOCAL).write_bytes(external)
        with self.assertRaises(prefs.EditError):
            prefs.apply(undo)
        self.assertEqual((target / prefs.LOCAL).read_bytes(), external)
        self.assertEqual(git(target, "status", "--porcelain").stdout, "")

    def interact(self, replies, *flags):
        with (chdir(self.root), patch("sys.stdin.isatty", return_value=True),
              patch("sys.stdout.isatty", return_value=True), patch("builtins.print") as output,
              patch("builtins.input", side_effect=replies)):
            self.assertEqual(cli.main(["dashboard", "--plain", *flags]), 0)
        return "\n".join(str(c.args[0]) for c in output.call_args_list if c.args)

    def test_plain_save_and_undo(self):
        out = self.interact(["e 1", "/reviewer", "4", "1", "2", "example", "SAVE", "",
                             "u", "SAVE", "", "q"])
        self.assertIn('+ reviewer = "codex:example"', out)
        self.assertIn("Saved and verified", out)
        self.assertIn("Restored and verified", out)
        self.assertFalse(self.path.exists())

    def test_preview_cancel_and_read_only(self):
        before = tree(self.root.parent)
        out = self.interact(["e 1", "p", "", "3", "3", "", "q"])
        self.assertIn("PROJECT POLICY", out)
        self.assertIn("This role will be off", out)
        self.assertNotIn("Saved and verified", out)
        with patch.object(prefs, "apply") as apply:
            self.assertNotIn("MY SETTINGS", self.interact(["e 1", "u", "q"], "--read-only"))
            apply.assert_not_called()
        self.assertEqual(tree(self.root.parent), before)

    def test_card_width_controls_and_navigation(self):
        reviewer = self.root.parent / "reviewer"
        git(self.root, "worktree", "add", "-q", "--detach", str(reviewer))
        (reviewer / ".hallgoose/role-active.txt").write_text("reviewer\n")
        args = SimpleNamespace(root=str(self.root), role=None, harness=None, require=None, all=True, cockpit="t3code")
        result, code = status.snapshot(args)
        self.assertEqual(code, 0)
        result["worktrees"][1]["root"] += "漢字" * 20 + "\x1b[2J"
        for width in (44, 60, 80, 104, 119, 136):
            view = board.home(result, width, 25, 1, False, True)
            self.assertTrue(all(terminal.cells(line) <= width for line in view.splitlines()))
            self.assertNotIn("\x1b[2J", view)
            self.assertIn("Settings", view)
            self.assertIn("Undo", view)
        with (chdir(self.root), patch("sys.stdin.isatty", return_value=True),
              patch("sys.stdout.isatty", return_value=True), patch("builtins.print") as output,
              patch.object(terminal, "screen", return_value=nullcontext(True)),
              patch.object(terminal, "width", return_value=119),
              patch.object(terminal, "key", side_effect=["next", "e", "q"]),
              patch("builtins.input", side_effect=["4", "1", "2", "example", "SAVE", ""])):
            self.assertEqual(cli.main(["dashboard"]), 0)
        self.assertIn("Saved and verified", str(output.call_args_list))
        self.assertEqual(prefs.inspect(reviewer).effective("reviewer"), "codex:example")
        self.assertFalse(self.path.exists())
