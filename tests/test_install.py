"""Phase 3: the installer and its ownership manifest, through the shipped command lines
(installer/hallgoose from the kit, .hallgoose/bin/hallgoose in the project)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from helpers import BASH, HARNESSES, INSTALLER, KIT, InstalledProject, git, rmtree, run, tree
from hallgoose import install as I
from hallgoose import secrets

ADAPTER_DIRS = {"claude": ".claude", "codex": ".codex", "antigravity": ".agents"}


class InstallTest(unittest.TestCase):
    harnesses = ("claude", "codex", "antigravity")

    def setUp(self):
        self.p = InstalledProject(self.harnesses)
        self.addCleanup(self.p.close)

    def manifest(self) -> dict:
        return json.loads((Path(self.p.root) / I.MANIFEST).read_text(encoding="utf-8"))

    def cli(self, *args):
        """The installed command line: python -I .hallgoose/bin/hallgoose ..."""
        return self.p.bin(*args)


class Layout(InstallTest):
    def test_manifest_and_files(self):
        m = self.manifest()
        self.assertEqual(m["packages"], ["core", *self.harnesses])
        self.assertEqual(m["hallgoose_version"], I.kit_version(KIT))
        for rel, rec in m["files"].items():
            self.assertTrue((Path(self.p.root) / rel).is_file(), rel)
            self.assertIn(rec["owner"], I.PACKAGES, rel)
        self.assertEqual(m["files"]["AGENTS.md"]["owner"], "core")
        self.assertEqual(list(m["files"]["AGENTS.md"]["sections"]), ["core", *self.harnesses])
        self.assertEqual((Path(self.p.root) / "CLAUDE.md").read_text(encoding="utf-8"),
                         "<!-- hallgoose:claude -->\n@AGENTS.md\n<!-- /hallgoose:claude -->\n")
        self.assertEqual(git(self.p.root, "config", "core.hooksPath").stdout.strip(), ".githooks")
        for h in self.harnesses:
            self.assertTrue((self.p.hg / "adapters" / f"{h}.toml").is_file())
            self.assertFalse((Path(self.p.root) / ADAPTER_DIRS[h] / "capabilities.toml").exists())
            self.assertFalse((Path(self.p.root) / ADAPTER_DIRS[h] / "agents-section.md").exists())
        conf = tomllib.loads((Path(self.p.root) / ".codex" / "config.toml").read_text(encoding="utf-8"))
        self.assertEqual(conf, {"default_permissions": ":workspace"})

    def test_installed_hooks_equal_the_kit(self):
        for h in self.harnesses:
            name = {"claude": "settings.json", "codex": "hooks.json", "antigravity": "hooks.json"}[h]
            got = json.loads((Path(self.p.root) / ADAPTER_DIRS[h] / name).read_text(encoding="utf-8"))
            want = json.loads((KIT / "adapters" / h / name).read_text(encoding="utf-8"))
            self.assertEqual(got, want, h)

    def test_every_kit_file_has_one_owner(self):
        seen = {}
        for pkg in I.PACKAGES:
            for e in I.kit_entries(KIT, pkg):
                if e.kind == "sections":
                    continue
                self.assertNotIn(e.rel, seen, f"{e.rel} is owned by {seen.get(e.rel)} and {pkg}")
                seen[e.rel] = pkg

    def test_no_adapter_writes_into_another_adapters_folder(self):
        for pkg in HARNESSES:
            for e in I.kit_entries(KIT, pkg):
                for other, d in ADAPTER_DIRS.items():
                    if other != pkg:
                        self.assertFalse(e.rel.startswith(d + "/"), f"{pkg} writes {e.rel}")

    @unittest.skipIf(os.name == "nt", "file modes")
    def test_scripts_are_executable(self):
        for rel in (".hallgoose/bin/hallgoose", ".githooks/pre-commit", ".githooks/commit-msg", "scripts/checks/run.sh",
                    ".claude/hooks/hallgoose-hook.sh"):
            self.assertTrue(os.access(Path(self.p.root) / rel, os.X_OK), rel)
        self.assertFalse(os.access(Path(self.p.root) / "AGENTS.md", os.X_OK))
        self.assertEqual(oct((Path(self.p.root) / ".hallgoose" / "config.toml").stat().st_mode & 0o044), oct(0o044))

    def test_shipped_files_pass_the_secret_scan(self):
        """The kit's own source must not trip the project's secret scan once installed."""
        for rel, data in tree(self.p.root).items():
            text = data.decode("utf-8", "replace")
            self.assertEqual(secrets.find_assignments(text.splitlines()) + secrets.find_high_confidence(text), [], rel)

    @unittest.skipUnless(BASH, "the git hooks need bash")
    def test_install_commits_through_its_own_pre_commit_in_the_tooling_scope(self):
        p = self.p.bin("set-scope", "tooling", "--branch")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        git(self.p.root, "add", "-A")
        c = run(["git", "commit", "-q", "-m", "chore: install hallgoose"], self.p.root, env=self.p.env())
        self.assertEqual(c.returncode, 0, c.stdout + c.stderr)
        self.assertEqual(self.p.status(), "")

    def test_install_twice_and_outside_the_top_are_refused(self):
        p = self.p.installer("install", "--harness", "claude")
        self.assertEqual(p.returncode, 1)
        self.assertIn("already installed", p.stdout)
        sub = run([sys.executable, "-I", str(INSTALLER), "install", "--harness", "claude", "--project",
                   str(Path(self.p.root) / "docs")], self.p.root)
        self.assertEqual(sub.returncode, 1)
        self.assertIn("top of the work tree", sub.stdout)
        bad = self.p.installer("add", "vscode")
        self.assertEqual(bad.returncode, 1)
        self.assertIn("unknown harness", bad.stdout)


class Lifecycle(InstallTest):
    def test_remove_and_add_each_harness_leaves_git_status_clean(self):
        self.p.commit_all()
        for h in self.harnesses:
            with self.subTest(h=h):
                r = self.cli("remove", h)
                self.assertEqual(r.returncode, 0, r.stdout)
                self.assertFalse((Path(self.p.root) / ADAPTER_DIRS[h]).exists())
                self.assertNotIn(f"hallgoose:{h}", (Path(self.p.root) / "AGENTS.md").read_text(encoding="utf-8"))
                a = self.cli("add", h, "--from", str(KIT))
                self.assertEqual(a.returncode, 0, a.stdout + a.stderr)
                self.assertEqual(self.p.status(), "")

    def test_uninstall_leaves_only_what_you_wrote(self):
        self.p.commit_all()
        (self.p.hg / "scope-active.txt").write_text("# hallgoose scope: docs\ndocs/**\n", encoding="utf-8")   # state goes too
        (self.p.hg / "roles.local.toml").write_bytes(b'[models]\nimplementer = "codex:gpt-6.2"\n')
        r = self.cli("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout)
        left = tree(self.p.root)
        self.assertEqual(left.pop(".hallgoose/roles.local.toml"), b'[models]\nimplementer = "codex:gpt-6.2"\n')
        self.assertEqual(left, self.p.before)
        self.assertEqual(git(self.p.root, "config", "--get", "core.hooksPath", check=False).stdout.strip(), "")

    def test_upgrade_with_the_same_kit_changes_nothing(self):
        self.p.commit_all()
        u = self.cli("upgrade", "--from", str(KIT))
        self.assertEqual(u.returncode, 0, u.stdout + u.stderr)
        self.assertEqual(self.p.status(), "")

    def test_dry_run_changes_nothing(self):
        self.p.commit_all()
        for args in (("remove", "codex", "--dry-run"), ("uninstall", "--dry-run")):
            r = self.cli(*args)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("dry run", r.stdout)
            self.assertEqual(self.p.status(), "")


class HandEdits(InstallTest):
    def setUp(self):
        super().setUp()
        self.p.commit_all()
        self.kit = Path(tempfile.mkdtemp(prefix="hallgoose-kit-"))
        self.addCleanup(rmtree, self.kit)
        for part in ("core", "adapters", "installer"):
            shutil.copytree(KIT / part, self.kit / part, ignore=shutil.ignore_patterns("__pycache__"))

    def edit_kit(self, rel, text):
        f = self.kit / rel
        f.write_text(f.read_text(encoding="utf-8") + text, encoding="utf-8")

    def test_downgrade_refused_before_old_launcher_and_by_direct_installer(self):
        version = self.kit / "core/hallgoose/engine/hallgoose/__init__.py"
        version.write_text('__version__ = "0.1.0"\n', encoding="utf-8")
        (version.parent / "project.py").unlink()
        before = tree(self.p.root)
        index = Path(self.p.root, ".git/index")
        old_index = index.read_bytes()
        launcher = self.kit / "installer/hallgoose"
        r = run([sys.executable, "-I", str(launcher), "upgrade"], self.p.root, env=self.p.env())
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("refusing to downgrade", r.stdout)
        # Model an old installer that knows nothing about a version check.
        launcher.write_text("raise SystemExit(42)\n", encoding="utf-8")
        for args in [("upgrade",), ("upgrade", "--dry-run"), ("upgrade", "--adopt"), ("add", "claude")]:
            r = self.cli(*args, "--from", str(self.kit))
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("refusing to downgrade", r.stdout)
            self.assertIn(self.manifest()["hallgoose_version"], r.stdout)
            self.assertIn("0.1.0", r.stdout)
        self.assertEqual(before, tree(self.p.root))
        self.assertEqual(old_index, index.read_bytes())

    def test_versions_are_numeric_and_unknown_versions_fail_closed(self):
        version = self.kit / "core/hallgoose/engine/hallgoose/__init__.py"
        version.write_text('__version__ = "0.10.0"\n', encoding="utf-8")
        self.assertEqual(I.checked_kit_version(self.kit, {"hallgoose_version": "0.9.9"}), "0.10.0")
        for bad in (None, 2, "unknown", "0.2", "0.2.1-dev"):
            with self.assertRaises(I.InstallError):
                I.checked_kit_version(self.kit, {"hallgoose_version": bad})
        for text in ('# __version__ = "9.0.0"', '__version__ = "unknown"'):
            version.write_text(text, encoding="utf-8")
            result = self.cli("upgrade", "--from", str(self.kit))
            self.assertEqual(result.returncode, 1)
            self.assertIn("cannot verify kit version", result.stdout)
        self.assertEqual(self.p.status(), "")

    def test_upgrade_applies_kit_changes_and_drops_removed_files(self):
        self.edit_kit("core/hallgoose/deny-commands.txt", "\n# a new comment\n")
        (self.kit / "core" / "checks" / "README.md").unlink()
        self.edit_kit("core/templates/AGENTS.md", "- A new rule.\n")
        u = self.cli("upgrade", "--from", str(self.kit))
        self.assertEqual(u.returncode, 0, u.stdout + u.stderr)
        self.assertIn("# a new comment", (self.p.hg / "deny-commands.txt").read_text(encoding="utf-8"))
        self.assertFalse((Path(self.p.root) / "scripts" / "checks" / "README.md").exists())
        self.assertIn("- A new rule.", (Path(self.p.root) / "AGENTS.md").read_text(encoding="utf-8"))
        self.assertNotIn("scripts/checks/README.md", self.manifest()["files"])

    def test_a_hand_edit_stops_the_upgrade_and_nothing_changes(self):
        self.edit_kit("core/hallgoose/deny-commands.txt", "\n# a new comment\n")
        self.edit_kit("adapters/claude/hooks/hallgoose-hook.sh", "\n# kit change\n")
        hook = Path(self.p.root) / ".claude" / "hooks" / "hallgoose-hook.sh"
        hook.write_text(hook.read_text(encoding="utf-8") + "# mine\n", encoding="utf-8")
        before = tree(self.p.root)
        u = self.cli("upgrade", "--from", str(self.kit))
        self.assertEqual(u.returncode, 1)
        self.assertIn(".claude/hooks/hallgoose-hook.sh was edited by hand", u.stdout)
        self.assertIn("+# kit change", u.stdout)           # the diff is shown
        self.assertEqual(tree(self.p.root), before)

    def test_line_endings_are_not_an_edit(self):
        f = self.p.hg / "deny-commands.txt"
        f.write_bytes(f.read_bytes().replace(b"\n", b"\r\n"))
        u = self.cli("upgrade", "--from", str(KIT))
        self.assertEqual(u.returncode, 0, u.stdout)
        r = self.cli("remove", "codex")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_remove_refuses_an_edited_file_unless_forced(self):
        f = Path(self.p.root) / ".codex" / "hooks" / "hallgoose-hook.sh"
        f.write_text("# mine\n", encoding="utf-8")
        r = self.cli("remove", "codex")
        self.assertEqual(r.returncode, 1)
        self.assertTrue(f.is_file())
        self.assertTrue((Path(self.p.root) / ".codex" / "hooks.json").is_file())   # nothing was removed
        r = self.cli("remove", "codex", "--force")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertFalse((Path(self.p.root) / ".codex").exists())

    def test_edited_section_and_merged_entries_are_kept(self):
        agents = Path(self.p.root) / "AGENTS.md"
        agents.write_text(agents.read_text(encoding="utf-8").replace("## Codex", "## Codex (ours)"), encoding="utf-8")
        r = self.cli("remove", "codex")
        self.assertEqual(r.returncode, 1)
        self.assertIn("hallgoose:codex block was edited by hand", r.stdout)
        settings = Path(self.p.root) / ".claude" / "settings.json"
        data = json.loads(settings.read_text(encoding="utf-8"))
        data["hooks"]["Stop"][0]["hooks"][0]["timeout"] = 5
        settings.write_text(json.dumps(data), encoding="utf-8")
        u = self.cli("upgrade", "--from", str(KIT))
        self.assertEqual(u.returncode, 1)
        self.assertIn("hallgoose entries were changed by hand", u.stdout)

    def test_another_packages_file_is_never_written(self):
        m = self.manifest()
        m["files"][".claude/hooks/hallgoose-hook.sh"]["owner"] = "codex"
        (Path(self.p.root) / I.MANIFEST).write_text(json.dumps(m), encoding="utf-8")
        u = self.cli("upgrade", "--from", str(KIT))
        self.assertEqual(u.returncode, 1)
        self.assertIn("is owned by 'codex', not 'claude'", u.stdout)


class ExistingFiles(unittest.TestCase):
    """Files the project already has: refused without --adopt; with it, merged or replaced, and
    removing the package gives back exactly what was there."""

    def setUp(self):
        self.p = InstalledProject(install=False)
        self.addCleanup(self.p.close)

    def put(self, rel, text):
        self.p.write(rel, text)
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "-m", f"add {rel}")

    def test_existing_settings_are_merged_and_restored(self):
        mine = {"permissions": {"allow": ["Bash(npm test)"]},
                "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "my-lint"}]}]}}
        text = json.dumps(mine, indent=4) + "\n"
        self.put(".claude/settings.json", text)
        original = (Path(self.p.root) / ".claude" / "settings.json").read_bytes()     # CRLF on Windows
        snapshot = tree(self.p.root)
        r = self.p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1)
        self.assertIn("pass --adopt", r.stdout)
        self.assertEqual(tree(self.p.root), snapshot)          # nothing was written
        r = self.p.installer("install", "--harness", "claude", "--adopt")
        self.assertEqual(r.returncode, 0, r.stdout)
        got = json.loads((Path(self.p.root) / ".claude" / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(got["permissions"], mine["permissions"])
        self.assertEqual(got["hooks"]["PreToolUse"][0], mine["hooks"]["PreToolUse"][0])
        self.assertEqual(len(got["hooks"]["PreToolUse"]), 2)
        self.assertIn("Stop", got["hooks"])
        r = self.p.bin("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((Path(self.p.root) / ".claude" / "settings.json").read_bytes(), original)   # byte for byte

    def test_existing_agents_md_keeps_your_text(self):
        self.put("AGENTS.md", "# Our project\n\nUse tabs.\n")
        r = self.p.installer("install", "--harness", "codex")
        self.assertEqual(r.returncode, 0, r.stdout)
        text = (Path(self.p.root) / "AGENTS.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Our project\n\nUse tabs.\n\n<!-- hallgoose:core -->"))
        self.assertEqual(self.p.bin("uninstall").returncode, 0)
        self.assertEqual((Path(self.p.root) / "AGENTS.md").read_text(encoding="utf-8"), "# Our project\n\nUse tabs.\n")

    def test_existing_codex_config_gets_a_block_at_the_top(self):
        mine = 'model = "gpt-6.2"\n\n[tui]\ntheme = "dark"\n'
        self.put(".codex/config.toml", mine)
        r = self.p.installer("install", "--harness", "codex", "--adopt")
        self.assertEqual(r.returncode, 0, r.stdout)
        conf = tomllib.loads((Path(self.p.root) / ".codex" / "config.toml").read_text(encoding="utf-8"))
        self.assertEqual((conf["default_permissions"], conf["model"], conf["tui"]), (":workspace", "gpt-6.2", {"theme": "dark"}))
        self.assertEqual(self.p.bin("uninstall").returncode, 0)
        self.assertEqual((Path(self.p.root) / ".codex" / "config.toml").read_text(encoding="utf-8"), mine)

    def test_a_conflicting_codex_config_is_refused(self):
        self.put(".codex/config.toml", 'default_permissions = ":read-only"\n')
        snapshot = tree(self.p.root)
        r = self.p.installer("install", "--harness", "codex", "--adopt")
        self.assertEqual(r.returncode, 1)
        self.assertIn("invalid TOML", r.stdout)
        self.assertEqual(tree(self.p.root), snapshot)

    def test_existing_plain_file_needs_adopt_and_shows_the_diff(self):
        self.put(".github/workflows/guardrails.yml", "name: old guardrails\n")
        r = self.p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1)
        self.assertIn("-name: old guardrails", r.stdout)
        r = self.p.installer("install", "--harness", "claude", "--adopt")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((Path(self.p.root) / ".github/workflows/guardrails.yml").read_bytes(),
                         (KIT / "core" / "ci" / "guardrails.yml").read_bytes())

    def test_a_failed_write_rolls_everything_back(self):
        (Path(self.p.root) / ".claude" / "settings.json").mkdir(parents=True)   # a folder where a file must go
        snapshot = tree(self.p.root)
        r = self.p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("rolled back", r.stdout)
        self.assertEqual(tree(self.p.root), snapshot)
        self.assertFalse((self.p.hg).exists())

    def test_not_a_git_repository(self):
        d = tempfile.mkdtemp(prefix="hallgoose-nogit-")
        self.addCleanup(rmtree, d)
        r = run([sys.executable, "-I", str(INSTALLER), "install", "--harness", "claude", "--project", d], d,
                env={"GIT_CEILING_DIRECTORIES": str(Path(d).parent)})
        self.assertEqual(r.returncode, 1)
        self.assertIn("not inside a git repository", r.stdout)


class Sections(unittest.TestCase):
    def test_damaged_markers_are_refused(self):
        with self.assertRaises(I.InstallError):
            I.find_section("<!-- hallgoose:core -->\ntext\n", "core", "md")
        with self.assertRaises(I.InstallError):
            I.find_section("<!-- /hallgoose:core -->\n<!-- hallgoose:core -->\n", "core", "md")

    def test_order_follows_packages(self):
        t, _ = I.put_section("", "core", "md", "a\n")
        t, _ = I.put_section(t, "antigravity", "md", "c\n")
        with_claude, pad = I.put_section(t, "claude", "md", "b\n")
        names = [ln for ln in with_claude.splitlines() if ln.startswith("<!-- hallgoose:")]
        self.assertEqual(names, ["<!-- hallgoose:core -->", "<!-- hallgoose:claude -->", "<!-- hallgoose:antigravity -->"])
        self.assertEqual(I.drop_section(with_claude, "claude", "md", pad), t)
        self.assertEqual(I.put_section(t, "claude", "md", "b\n")[0], with_claude)

    def test_crlf_files_stay_crlf(self):
        t, pad = I.put_section("mine\r\n", "core", "md", "a\n")
        self.assertEqual(t, "mine\r\n\r\n<!-- hallgoose:core -->\r\na\r\n<!-- /hallgoose:core -->\r\n")
        self.assertEqual(I.drop_section(t, "core", "md", pad), "mine\r\n")

    def test_user_text_round_trips_byte_for_byte(self):
        # Trailing blank lines, a missing final newline, CRLF and no newline at all all come back exactly.
        for mine in ("mine\n\n\n", "mine", "mine\r\n\r\n", "", "a\n\nb  \n\t\n", "x\r\ny"):
            for top in (False, True):
                t, pad = I.put_section(mine, "core", "md", "a\n", top=top)
                t2, pad2 = I.put_section(t, "claude", "md", "b\n")
                self.assertEqual(I.drop_section(I.drop_section(t2, "claude", "md", pad2), "core", "md", pad), mine, repr((mine, top)))
                self.assertEqual(I.put_section(t, "core", "md", "new\n")[0].replace("new", "a"), t)

    def test_non_utf8_text_is_refused(self):
        for data in ("mine\n".encode("utf-16"), b"caf\xe9\n", "x".encode("utf-16-be")):
            with self.assertRaises(I.InstallError):
                I.decode_text(data, "AGENTS.md")
        self.assertEqual(I.decode_text(b"\xef\xbb\xbfmine\n", "AGENTS.md"), ("\ufeff", "mine\n"))

    def test_json_merge_round_trip(self):
        base = {"a": 1, "hooks": {"Stop": [{"x": 1}]}}
        frag = {"hooks": {"Stop": [{"y": 2}], "PreToolUse": [{"z": 3}]}}
        merged = I.json_merge(base, frag)
        self.assertTrue(I.json_contains(merged, frag))
        self.assertEqual(I.json_unmerge(merged, frag), base)
        with self.assertRaises(I.InstallError):
            I.json_merge({"a": 1}, {"a": 2})


class KitCopy:
    """A writable copy of the kit, to play a newer release."""

    def make_kit(self):
        self.kit = Path(tempfile.mkdtemp(prefix="hallgoose-kit-"))
        self.addCleanup(rmtree, self.kit)
        for part in ("core", "adapters", "installer"):
            shutil.copytree(KIT / part, self.kit / part, ignore=shutil.ignore_patterns("__pycache__"))

    def edit_kit(self, rel, text):
        f = self.kit / rel
        f.write_bytes(f.read_bytes() + text.encode("utf-8"))


class PolicyUpgrades(InstallTest, KitCopy):
    """Option B (Aman, 2026-12-16): untouched policy upgrades itself; customised policy is kept
    byte for byte, and the kit's change to it stays pending until someone acknowledges it."""
    harnesses = ("claude",)

    def setUp(self):
        super().setUp()
        self.p.commit_all()
        self.make_kit()
        self.config = self.p.hg / "config.toml"
        # Aman's case: enable Explore through the supported setting, with CRLF and trailing blanks.
        text = self.config.read_bytes().replace(b'[subagents.claude]\nallowed = []', b'[subagents.claude]\nallowed = ["Explore"]')
        self.assertNotEqual(text, self.config.read_bytes())
        self.mine = text.replace(b"\n", b"\r\n") + b"\r\n\r\n"
        self.config.write_bytes(self.mine)

    def upgrade(self, *extra):
        return self.cli("upgrade", "--from", str(self.kit), *extra)

    def test_customised_policy_is_kept_and_the_kit_change_is_shown(self):
        self.edit_kit("core/hallgoose/config.toml", "\n# kit change one\n")
        self.edit_kit("core/hallgoose/roles.toml", "\n# roles change\n")        # untouched here: upgrades itself
        u = self.upgrade()
        self.assertEqual(u.returncode, 0, u.stdout + u.stderr)
        self.assertEqual(self.config.read_bytes(), self.mine)
        self.assertIn("+# kit change one", u.stdout)
        self.assertIn("NOT applied", u.stdout)
        self.assertIn("# roles change", (self.p.hg / "roles.toml").read_text(encoding="utf-8"))
        self.assertEqual((self.p.hg / "defaults" / "config.toml").read_bytes(), (self.kit / "core/hallgoose/config.toml").read_bytes())
        files = self.manifest()["files"]
        self.assertIn("pending", files[".hallgoose/config.toml"])
        self.assertNotIn("pending", files[".hallgoose/roles.toml"])
        self.assertNotIn(".hallgoose/roles.local.toml", files)

        # A second release: the first change is still pending, and the second joins it.
        self.edit_kit("core/hallgoose/config.toml", "# kit change two\n")
        u = self.upgrade()
        self.assertEqual(u.returncode, 0, u.stdout + u.stderr)
        self.assertEqual(self.config.read_bytes(), self.mine)
        self.assertIn("+# kit change one", u.stdout)
        self.assertIn("+# kit change two", u.stdout)
        status = self.cli("policy", "status")
        self.assertIn("customised .hallgoose/config.toml; kit changes", status.stdout)
        diff = self.cli("policy", "diff", "config.toml")
        self.assertIn("+# kit change one", diff.stdout)
        self.assertIn('+allowed = ["Explore"]', diff.stdout)             # and the customisation itself

        # A same-kit upgrade never drops it either; only acknowledging does.
        self.assertEqual(self.upgrade().returncode, 0)
        self.assertIn("pending", self.manifest()["files"][".hallgoose/config.toml"])
        a = self.cli("policy", "acknowledge", "config.toml")
        self.assertEqual(a.returncode, 0, a.stdout + a.stderr)
        self.assertNotIn("pending", self.manifest()["files"][".hallgoose/config.toml"])
        self.assertEqual(self.config.read_bytes(), self.mine)
        u = self.upgrade()
        self.assertNotIn("NOT applied", u.stdout)

    def test_reverting_to_the_default_makes_it_upgrade_again(self):
        self.edit_kit("core/hallgoose/config.toml", "\n# kit change\n")
        self.assertEqual(self.upgrade().returncode, 0)
        self.config.write_bytes((self.p.hg / "defaults" / "config.toml").read_bytes())
        self.edit_kit("core/hallgoose/config.toml", "# another\n")
        u = self.upgrade()
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertIn("# another", self.config.read_text(encoding="utf-8"))
        self.assertNotIn("pending", self.manifest()["files"][".hallgoose/config.toml"])

    def test_policy_the_new_engine_rejects_aborts_the_upgrade(self):
        policy_py = self.kit / "core/hallgoose/engine/hallgoose/policy.py"
        text = policy_py.read_text(encoding="utf-8")
        hook = '    cfg_file = pd / "config.toml"\n'
        self.assertIn(hook, text)
        policy_py.write_text(text.replace(hook, hook + '    if cfg_file.is_file() and "Explore" in cfg_file.read_text(encoding="utf-8"):\n'
                                                       '        errors.append("[subagents.claude] Explore is no longer supported")\n', 1),
                             encoding="utf-8")
        before = tree(self.p.root)
        u = self.upgrade()
        self.assertEqual(u.returncode, 1, u.stdout)
        self.assertIn("Explore is no longer supported", u.stdout)
        self.assertIn("nothing was changed", u.stdout)
        self.assertEqual(tree(self.p.root), before)

    def test_roles_local_is_outside_the_mechanism(self):
        local = self.p.hg / "roles.local.toml"
        local.write_bytes(b'[enforcement]\nmode = "audit"\n')          # not allowed there, and still not the upgrade's business
        self.edit_kit("core/hallgoose/config.toml", "\n# kit change\n")
        u = self.upgrade()
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertEqual(local.read_bytes(), b'[enforcement]\nmode = "audit"\n')
        self.assertFalse((self.p.hg / "defaults" / "roles.local.toml").exists())
        self.assertNotIn(".hallgoose/roles.local.toml", self.manifest()["files"])

    def test_deleted_scope_stays_deleted(self):
        (self.p.hg / "scopes" / "example.txt").unlink()
        self.edit_kit("core/hallgoose/scopes/example.txt", "# changed\n")
        u = self.upgrade()
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertFalse((self.p.hg / "scopes" / "example.txt").exists())
        self.assertIn("deleted by you", u.stdout)

    def test_uninstall_keeps_customised_policy_and_your_scopes(self):
        (self.p.hg / "scopes" / "mine.txt").write_bytes(b"# hallgoose scope: mine\nsrc/**\n")
        u = self.cli("uninstall")
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertIn("Kept your policy", u.stdout)
        left = tree(self.p.root)
        self.assertEqual(left.pop(".hallgoose/config.toml"), self.mine)
        self.assertEqual(left.pop(".hallgoose/scopes/mine.txt"), b"# hallgoose scope: mine\nsrc/**\n")
        self.assertEqual(left, self.p.before)         # untouched policy, the defaults and the rest are gone

    def test_doctor_tells_customisation_from_damage(self):
        r = json.loads(self.cli("doctor", "--json", "--no-hook-run").stdout)
        rows = {x["id"]: x for x in r["general"]}
        self.assertEqual(rows["install"]["status"], "ok")
        self.assertEqual(rows["policy-files"]["status"], "ok")
        self.assertIn("customised by this project: config.toml", rows["policy-files"]["detail"])
        self.edit_kit("core/hallgoose/config.toml", "\n# kit change\n")
        self.assertEqual(self.upgrade().returncode, 0)
        r = json.loads(self.cli("doctor", "--json", "--no-hook-run").stdout)
        rows = {x["id"]: x for x in r["general"]}
        self.assertEqual((rows["policy-files"]["status"], rows["policy-files"]["attention"]), ("gap", True))
        self.assertIn("kit changes not applied yet: config.toml", rows["policy-files"]["detail"])
        # Damage is still damage: an edited default or engine file is not a customisation.
        d = self.p.hg / "defaults" / "config.toml"
        d.write_bytes(d.read_bytes() + b"# tampered\n")
        r = json.loads(self.cli("doctor", "--json", "--no-hook-run").stdout)
        rows = {x["id"]: x for x in r["general"]}
        self.assertEqual(rows["install"]["status"], "gap")
        self.assertIn(".hallgoose/defaults/config.toml was edited", rows["install"]["detail"])
        self.assertNotIn(".hallgoose/config.toml", rows["install"]["detail"])

    def test_existing_policy_is_adopted_as_yours(self):
        q = InstalledProject(install=False)
        self.addCleanup(q.close)
        q.write(".hallgoose/deny-commands.txt", "# ours\n")
        ours = (q.hg / "deny-commands.txt").read_bytes()
        r = q.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1)
        self.assertIn("pass --adopt to keep it", r.stdout)
        r = q.installer("install", "--harness", "claude", "--adopt")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual((q.hg / "deny-commands.txt").read_bytes(), ours)
        self.assertIn("pending", json.loads((q.hg / "manifest.json").read_text(encoding="utf-8"))["files"][".hallgoose/deny-commands.txt"])


class GitConfig(unittest.TestCase):
    """core.hooksPath: checked, rolled back with the files, and only unset when hallgoose set it
    and no other worktree of the clone still uses it."""

    def setUp(self):
        self.p = InstalledProject(install=False)
        self.addCleanup(self.p.close)

    def hooks_path(self, root=None):
        return git(root or self.p.root, "config", "--get", "core.hooksPath", check=False).stdout.strip()

    def test_a_locked_config_fails_the_install_and_rolls_back(self):
        lock = Path(self.p.root) / ".git" / "config.lock"
        lock.write_text("", encoding="utf-8")
        self.addCleanup(lambda: lock.unlink(missing_ok=True))
        before = tree(self.p.root)
        r = self.p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("rolled back", r.stdout)
        self.assertEqual(tree(self.p.root), before)
        lock.unlink()
        self.assertEqual(self.hooks_path(), "")

    def test_a_hooks_path_the_project_set_is_left_alone(self):
        git(self.p.root, "config", "core.hooksPath", ".githooks")
        self.assertEqual(self.p.installer("install", "--harness", "claude").returncode, 0)
        r = self.p.bin("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.hooks_path(), ".githooks")
        self.assertIn("hallgoose did not set it", r.stdout)

    def test_another_hooks_path_is_not_overridden(self):
        cfg = Path(self.p.tmp) / "global.gitconfig"
        cfg.write_text("[core]\n\thooksPath = /company/hooks\n", encoding="utf-8")
        env = {"GIT_CONFIG_GLOBAL": str(cfg)}
        r = self.p.installer("install", "--harness", "claude", env=env)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("WARNING: core.hooksPath is '/company/hooks'", r.stdout)
        self.assertEqual(git(self.p.root, "config", "--local", "--get", "core.hooksPath", check=False).stdout.strip(), "")

    def test_uninstall_in_one_worktree_keeps_hooks_for_another(self):
        self.assertEqual(self.p.installer("install", "--harness", "claude").returncode, 0)
        self.p.commit_all()
        wt = os.path.join(self.p.tmp, "second")
        git(self.p.root, "worktree", "add", "-q", "-b", "other", wt)
        r = run([sys.executable, "-I", str(Path(wt) / ".hallgoose" / "bin" / "hallgoose"), "uninstall"], wt, env=self.p.env())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("still installed in 1 other worktree", r.stdout)
        self.assertEqual(self.hooks_path(), ".githooks")
        self.assertEqual(self.hooks_path(wt), ".githooks")
        # The last install to go takes the setting with it.
        r = self.p.bin("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.hooks_path(), "")
        self.assertEqual(git(self.p.root, "config", "--get", I.HOOKS_OWNER_KEY, check=False).stdout.strip(), "")


class ExecutableBits(unittest.TestCase):
    """A Windows install (core.fileMode false) must still commit the hooks as 100755."""

    def setUp(self):
        self.p = InstalledProject(("claude", "codex"), config=(("core.fileMode", "false"),))
        self.addCleanup(self.p.close)

    def modes(self, root, *paths):
        out = git(root, "ls-files", "-s", "--", *paths).stdout
        return {ln.split("\t")[1]: ln.split()[0] for ln in out.splitlines()}

    def test_hooks_reach_a_linux_clone_executable(self):
        self.p.commit_all()
        scripts = [".githooks/pre-commit", ".githooks/commit-msg", ".hallgoose/bin/hallgoose", ".claude/hooks/hallgoose-hook.sh",
                   ".codex/hooks/hallgoose-hook.sh", "scripts/checks/run.sh"]
        self.assertEqual(set(self.modes(self.p.root, *scripts).values()), {"100755"})
        clone = os.path.join(self.p.tmp, "clone")
        git(self.p.tmp, "clone", "-q", "-c", "core.fileMode=true", self.p.root, clone)
        self.assertEqual(set(self.modes(clone, *scripts).values()), {"100755"})
        if os.name != "nt":
            for rel in scripts:
                self.assertTrue(os.access(Path(clone) / rel, os.X_OK), rel)

    def test_marking_stages_nothing_and_uninstall_leaves_the_index_as_it_was(self):
        status = self.p.status()
        self.assertIn(" A .githooks/pre-commit", status)                 # intent to add, nothing staged
        self.assertEqual(git(self.p.root, "diff", "--cached", "--name-only").stdout, "")
        self.assertEqual(self.p.bin("remove", "codex").returncode, 0)
        self.assertNotIn(".codex/", self.p.status())
        self.assertEqual(self.p.bin("uninstall").returncode, 0)
        self.assertEqual(self.p.status(), "")

    @unittest.skipUnless(BASH, "the git hooks need bash")
    def test_pre_commit_refuses_a_hook_without_its_bit(self):
        self.assertEqual(self.p.bin("set-scope", "tooling", "--branch").returncode, 0)
        git(self.p.root, "add", "-A")
        git(self.p.root, "update-index", "--chmod=-x", ".githooks/pre-commit")
        c = run(["git", "commit", "-q", "-m", "chore: install hallgoose"], self.p.root, env=self.p.env())
        self.assertEqual(c.returncode, 1, c.stdout + c.stderr)
        self.assertIn(".githooks/pre-commit would be committed without the executable bit", c.stdout + c.stderr)
        r = json.loads(self.p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in r["general"] if x["id"] == "pre-commit")
        self.assertEqual(row["status"], "gap")
        self.assertIn("git update-index --cacheinfo 100755,", row["fix"])
        self.assertIn(",.githooks/pre-commit", row["fix"])
        self.assertNotIn("--chmod", row["fix"])
        # upgrade repairs the index, and then the commit goes through
        u = self.p.bin("upgrade", "--from", str(KIT))
        self.assertEqual(u.returncode, 0, u.stdout + u.stderr)
        c = run(["git", "commit", "-q", "-m", "chore: install hallgoose"], self.p.root, env=self.p.env())
        self.assertEqual(c.returncode, 0, c.stdout + c.stderr)


class Encodings(unittest.TestCase):
    def setUp(self):
        self.p = InstalledProject(install=False)
        self.addCleanup(self.p.close)

    def put(self, rel, data: bytes):
        f = Path(self.p.root) / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "-m", f"add {rel}")

    def test_a_utf16_agents_md_is_refused_untouched(self):
        data = "# Ours\r\n\r\nUse tabs.\r\n".encode("utf-16")
        self.put("AGENTS.md", data)
        before = tree(self.p.root)
        r = self.p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("AGENTS.md is not UTF-8 text", r.stdout)
        self.assertEqual(tree(self.p.root), before)

    def test_your_bytes_survive_install_and_uninstall(self):
        cases = {"AGENTS.md": b"# Ours\n\nUse tabs.\n\n\n", "CLAUDE.md": b"\xef\xbb\xbfno final newline",
                 ".gitattributes": b"*.png binary\r\n*.sh text eol=lf\r\n"}
        for rel, data in cases.items():
            self.put(rel, data)
        r = self.p.installer("install", "--harness", "claude,codex")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue((Path(self.p.root) / "CLAUDE.md").read_bytes().startswith(b"\xef\xbb\xbfno final newline"))
        self.assertEqual(self.p.bin("remove", "codex").returncode, 0)
        self.assertEqual(self.p.installer("add", "codex").returncode, 0)
        r = self.p.bin("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout)
        for rel, data in cases.items():
            self.assertEqual((Path(self.p.root) / rel).read_bytes(), data, rel)
        self.assertEqual(tree(self.p.root), self.p.before | cases)


class UnicodeFolder(unittest.TestCase):
    """A project folder named café (git prints it as UTF-8; Windows' locale is not UTF-8)."""

    def test_install_doctor_and_uninstall(self):
        p = InstalledProject(("claude",), name="café नमस्ते")
        self.addCleanup(p.close)
        self.assertTrue((p.hg / "manifest.json").is_file())
        d = p.bin("doctor", "--json", "--no-hook-run")
        report = json.loads(d.stdout)
        self.assertEqual(Path(report["root"]).resolve(), Path(p.root).resolve())     # resolve: Windows short names
        self.assertEqual(next(r for r in report["general"] if r["id"] == "install")["status"], "ok")
        self.assertEqual(p.bin("uninstall").returncode, 0)
        self.assertEqual(tree(p.root), p.before)

    def test_no_locale_decoding_of_git_output(self):
        """Every git call in the installer, doctor and remote goes through the UTF-8 helpers."""
        engine = KIT / "core" / "hallgoose" / "engine" / "hallgoose"
        for name in ("install.py", "doctor.py", "remote.py"):
            text = (engine / name).read_text(encoding="utf-8")
            self.assertNotIn("text=True", text, name)


class RoundTwo(unittest.TestCase):
    """Aman's second review of PR 6 (at 6f98801), one test per finding."""

    def project(self, *a, **kw):
        p = InstalledProject(*a, **kw)
        self.addCleanup(p.close)
        return p

    def commit(self, p, rel, data: bytes):
        f = Path(p.root) / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        git(p.root, "add", "-A")
        git(p.root, "commit", "-q", "-m", f"add {rel}")

    def test_private_settings_never_reach_the_manifest(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b".claude/settings.json\n")
        mine = b'{\n  "env": {"MY_PRIVATE_TOKEN": "dummy-private-value-123"}\n}\n'
        (Path(p.root) / ".claude").mkdir()
        (Path(p.root) / ".claude" / "settings.json").write_bytes(mine)
        r = p.installer("install", "--harness", "claude", "--adopt")
        self.assertEqual(r.returncode, 0, r.stdout)
        git(p.root, "add", "-A")
        # The staged diff can contain bytes outside the Windows console code page.
        staged = subprocess.check_output(["git", "diff", "--cached"], cwd=p.root, timeout=120)
        self.assertIn(b".hallgoose/manifest.json", staged)
        self.assertNotIn(b"dummy-private-value-123", staged)
        for rel, data in tree(p.root).items():
            if rel != ".claude/settings.json":
                self.assertNotIn(b"dummy-private-value-123", data, rel)
        self.assertEqual(p.bin("uninstall").returncode, 0)
        self.assertEqual((Path(p.root) / ".claude" / "settings.json").read_bytes(), mine)
        self.assertFalse(any(I.backup_dir(Path(p.root)).glob("*")))       # the backup goes with the install

    def test_an_existing_empty_container_survives(self):
        for keep_backup in (True, False):
            p = self.project(install=False)
            mine = b'{ "hooks": {} }\n'
            self.commit(p, ".claude/settings.json", mine)
            self.assertEqual(p.installer("install", "--harness", "claude", "--adopt").returncode, 0)
            if not keep_backup:                                  # another clone: no backup there
                rmtree(I.backup_dir(Path(p.root)))
            self.assertEqual(p.bin("uninstall").returncode, 0)
            got = (Path(p.root) / ".claude" / "settings.json").read_bytes()
            if keep_backup:
                self.assertEqual(got, mine)
            else:
                self.assertEqual(json.loads(got), {"hooks": {}})

    def test_exactly_the_scripts_are_executable(self):
        p = self.project(("claude", "codex"))
        m = json.loads((p.hg / "manifest.json").read_text(encoding="utf-8"))
        execs = sorted(rel for rel, rec in m["files"].items() if rec.get("executable"))
        self.assertEqual(execs, [".claude/hooks/hallgoose-hook.sh", ".codex/hooks/hallgoose-hook.sh", ".githooks/commit-msg",
                                 ".githooks/pre-commit", ".hallgoose/bin/hallgoose", "scripts/checks/run.sh"])

    def test_the_list_matches_the_kit(self):
        """EXECUTABLES is the kit's own 100755 files, at their installed paths."""
        out = git(str(KIT), "ls-files", "-s", "core", "adapters").stdout
        kit_execs = {ln.split("\t")[1] for ln in out.splitlines() if ln.startswith("100755")}
        where = {"core/githooks/": ".githooks/", "core/checks/": "scripts/checks/", "core/hallgoose/": ".hallgoose/",
                 "adapters/claude/": ".claude/", "adapters/codex/": ".codex/", "adapters/antigravity/": ".agents/"}
        mapped = {next(v + k_rel[len(k):] for k, v in where.items() if k_rel.startswith(k)) for k_rel in kit_execs}
        self.assertEqual(mapped, set(I.EXECUTABLES))

    def test_fixing_a_mode_never_stages_your_edit(self):
        p = self.project(("claude",), config=(("core.fileMode", "false"),))
        hook = ".claude/hooks/hallgoose-hook.sh"
        p.commit_all()
        git(p.root, "update-index", "--chmod=-x", hook)
        git(p.root, "commit", "-q", "--no-verify", "-m", "hook as 100644")
        f = Path(p.root) / hook
        f.write_bytes(f.read_bytes() + b"# my unstaged edit\n")
        r = p.installer("add", "codex")
        self.assertEqual(r.returncode, 0, r.stdout)
        staged = git(p.root, "diff", "--cached", "--", hook).stdout
        self.assertIn("new mode 100755", staged)
        self.assertNotIn("my unstaged edit", staged)
        self.assertIn("my unstaged edit", git(p.root, "diff", "--", hook).stdout)

    def test_same_version_upgrade_changes_no_modes(self):
        p = self.project(("claude", "codex"), config=(("core.fileMode", "false"),))
        p.commit_all()
        u = p.bin("upgrade", "--from", str(KIT))
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertEqual(p.status(), "")

    @unittest.skipIf(os.name == "nt", "a fake git on PATH needs a POSIX shell")
    def test_uninstall_stops_when_worktrees_cannot_be_listed(self):
        p = self.project(("claude",))
        p.commit_all()
        wt = os.path.join(p.tmp, "second")
        git(p.root, "worktree", "add", "-q", "-b", "other", wt)
        fake = Path(p.tmp) / "fakebin"
        fake.mkdir()
        real = shutil.which("git")
        (fake / "git").write_text(f'#!/bin/sh\nfor a in "$@"; do [ "$a" = worktree ] && {{ echo "timed out" >&2; exit 128; }}; done\n'
                                  f'exec "{real}" "$@"\n', encoding="utf-8")
        (fake / "git").chmod(0o755)
        before = tree(p.root)
        r = p.bin("uninstall", env={"PATH": f"{fake}{os.pathsep}{os.environ['PATH']}"})
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("cannot list this clone's worktrees", r.stdout)
        self.assertEqual(tree(p.root), before)
        self.assertEqual(git(wt, "config", "--get", "core.hooksPath").stdout.strip(), ".githooks")

    @unittest.skipIf(os.name == "nt", "Unix permission bits")
    def test_a_failed_uninstall_puts_hooks_back_executable(self):
        p = self.project(("claude",))
        p.commit_all()
        lock = Path(p.root) / ".git" / "config.lock"
        lock.write_text("", encoding="utf-8")
        self.addCleanup(lambda: lock.unlink(missing_ok=True))
        r = p.bin("uninstall")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("rolled back", r.stdout)
        for rel in I.EXECUTABLES & set(tree(p.root)):
            self.assertTrue(os.access(Path(p.root) / rel, os.X_OK), rel)
        self.assertEqual(p.status(), "")

    def test_sha256_repositories_leave_no_index_entries(self):
        p = self.project(("claude", "codex"), config=(("core.fileMode", "false"),), init_args=("--object-format=sha256",))
        self.assertIn(" A .githooks/pre-commit", p.status())
        self.assertEqual(p.bin("remove", "codex").returncode, 0)
        self.assertEqual(p.bin("uninstall").returncode, 0)
        self.assertEqual(p.status(), "")

    def test_a_scope_the_kit_drops_keeps_its_pending_change(self):
        p = self.project(("claude",))
        p.commit_all()
        kit = Path(tempfile.mkdtemp(prefix="hallgoose-kit-"))
        self.addCleanup(rmtree, kit)
        for part in ("core", "adapters", "installer"):
            shutil.copytree(KIT / part, kit / part, ignore=shutil.ignore_patterns("__pycache__"))
        scope = p.hg / "scopes" / "example.txt"
        mine = scope.read_bytes() + b"src/mine/**\n"
        scope.write_bytes(mine)
        (kit / "core/hallgoose/scopes/example.txt").unlink()
        u = p.bin("upgrade", "--from", str(kit))
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertIn("removed from the kit", u.stdout)
        self.assertEqual(scope.read_bytes(), mine)
        rec = json.loads((p.hg / "manifest.json").read_text(encoding="utf-8"))["files"][".hallgoose/scopes/example.txt"]
        self.assertTrue(rec.get("pending"))
        u = p.bin("upgrade", "--from", str(kit))             # a later upgrade still shows it
        self.assertIn("removed from the kit", u.stdout)
        self.assertIn("kit changes", p.bin("policy", "status").stdout)
        a = p.bin("policy", "acknowledge", "scopes/example.txt")
        self.assertEqual(a.returncode, 0, a.stdout)
        self.assertNotIn(".hallgoose/scopes/example.txt", json.loads((p.hg / "manifest.json").read_text(encoding="utf-8"))["files"])
        self.assertEqual(scope.read_bytes(), mine)
        self.assertEqual(p.bin("uninstall").returncode, 0)
        self.assertEqual(scope.read_bytes(), mine)


class RoundThree(RoundTwo):
    """Aman's third review of PR 6 (at f9bfe1d): git state, permissions and backups belong to
    the same transaction as the file contents."""

    @unittest.skipIf(os.name == "nt", "Unix permission bits")
    def test_private_settings_stay_private(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b".claude/settings.json\n")
        f = Path(p.root) / ".claude" / "settings.json"
        f.parent.mkdir()
        f.write_bytes(b'{"env": {"MY_PRIVATE_TOKEN": "dummy"}}\n')
        f.chmod(0o600)
        self.assertEqual(p.installer("install", "--harness", "claude", "--adopt").returncode, 0)
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        d = I.backup_dir(Path(p.root))
        self.assertEqual([x.stat().st_mode & 0o777 for x in d.iterdir()], [0o600])
        self.assertEqual(d.stat().st_mode & 0o777, 0o700)
        self.assertEqual(d.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(p.bin("uninstall").returncode, 0)
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        self.assertEqual(f.read_bytes(), b'{"env": {"MY_PRIVATE_TOKEN": "dummy"}}\n')

    def test_an_unresolved_conflict_stops_the_change(self):
        p = self.project(("claude",), config=(("core.fileMode", "false"),))
        hook = ".claude/hooks/hallgoose-hook.sh"
        p.commit_all()
        git(p.root, "update-index", "--chmod=-x", hook)
        git(p.root, "commit", "-q", "--no-verify", "-m", "hook as 100644")
        git(p.root, "checkout", "-q", "-b", "theirs")
        f = Path(p.root) / hook
        base = f.read_bytes()
        f.write_bytes(base + b"# theirs\n")
        git(p.root, "commit", "-q", "--no-verify", "-am", "theirs")
        git(p.root, "checkout", "-q", "main")
        f.write_bytes(base + b"# ours\n")
        git(p.root, "commit", "-q", "--no-verify", "-am", "ours")
        self.assertNotEqual(git(p.root, "merge", "-q", "theirs", check=False).returncode, 0)
        conflict = git(p.root, "ls-files", "-u", "--", hook).stdout
        self.assertTrue(conflict)
        before = tree(p.root)
        r = p.installer("add", "codex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("unresolved merge conflict", r.stdout)
        self.assertEqual(git(p.root, "ls-files", "-u", "--", hook).stdout, conflict)     # still unresolved
        self.assertEqual(tree(p.root), before)

    def test_a_moved_worktree_keeps_its_hooks(self):
        p = self.project(("claude",))
        p.commit_all()
        wt = os.path.join(p.tmp, "second")
        git(p.root, "worktree", "add", "-q", "-b", "other", wt)
        moved = wt + "-away"
        os.rename(wt, moved)
        self.assertIn("prunable", git(p.root, "worktree", "list", "--porcelain").stdout)
        r = p.bin("uninstall")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("registered but missing", r.stdout)
        os.rename(moved, wt)
        self.assertEqual(git(wt, "config", "--get", "core.hooksPath").stdout.strip(), ".githooks")

    def test_a_locked_index_fails_the_install(self):
        p = self.project(install=False, config=(("core.fileMode", "false"),))
        lock = Path(p.root) / ".git" / "index.lock"
        lock.write_text("", encoding="utf-8")
        self.addCleanup(lambda: lock.unlink(missing_ok=True))
        before = tree(p.root)
        r = p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("another git process is using the index", r.stdout)
        self.assertIn("rolled back", r.stdout)
        self.assertTrue(lock.exists())                  # someone else's lock is never removed
        self.assertEqual(tree(p.root), before)
        self.assertEqual(git(p.root, "config", "--get", "core.hooksPath", check=False).stdout.strip(), "")
        lock.unlink()
        self.assertEqual(p.status(), "")

    def test_doctor_sees_scripts_git_would_add_without_the_bit(self):
        p = self.project(("claude",), config=(("core.fileMode", "false"),))
        git(p.root, "rm", "-q", "--cached", ".githooks/pre-commit")      # the intent-to-add entry is gone
        r = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in r["general"] if x["id"] == "pre-commit")
        self.assertEqual((row["status"], row["attention"]), ("gap", True))
        self.assertIn("--intent-to-add --chmod=+x -- .githooks/pre-commit", row["fix"])

    def test_a_backup_that_cannot_be_deleted_is_only_a_warning(self):
        p = self.project(install=False)
        mine = b'{"permissions": {"allow": ["Bash(npm test)"]}}\n'
        self.commit(p, ".claude/settings.json", mine)
        self.assertEqual(p.installer("install", "--harness", "claude", "--adopt").returncode, 0)
        b = next(I.backup_dir(Path(p.root)).iterdir())
        b.unlink()
        b.mkdir()                                   # something unlink cannot remove, root or not
        (b / "x").write_text("x", encoding="utf-8")
        r = p.bin("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("could not delete the saved original", r.stdout)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(json.loads((Path(p.root) / ".claude" / "settings.json").read_bytes()), json.loads(mine))
        self.assertFalse((p.hg / "manifest.json").exists())

    def test_your_identical_hook_entry_stays_yours(self):
        p = self.project(install=False)
        frag = json.loads((KIT / "adapters" / "claude" / "settings.json").read_text(encoding="utf-8"))
        mine = {"hooks": {"PreToolUse": [frag["hooks"]["PreToolUse"][0]]}, "model": "x"}
        self.commit(p, ".claude/settings.json", json.dumps(mine).encode())
        self.assertEqual(p.installer("install", "--harness", "claude", "--adopt").returncode, 0)
        rmtree(I.backup_dir(Path(p.root)))          # judged by ownership alone, not by the saved copy
        self.assertEqual(p.bin("uninstall").returncode, 0)
        self.assertEqual(json.loads((Path(p.root) / ".claude" / "settings.json").read_bytes()), mine)

    def test_a_staged_empty_file_is_not_an_intent(self):
        p = self.project(("claude",), config=(("core.fileMode", "false"),))
        canary = p.hg / ".canary"
        canary.write_bytes(b"")
        git(p.root, "add", "-f", ".hallgoose/.canary")             # someone really staged it
        self.assertEqual(p.bin("uninstall").returncode, 0)
        self.assertIn(".hallgoose/.canary", git(p.root, "diff", "--cached", "--name-only").stdout)

    def test_policy_diff_explains_a_removed_adopted_scope(self):
        p = self.project(install=False)
        self.commit(p, ".hallgoose/scopes/example.txt", b"# hallgoose scope: example\nsrc/**\n")
        self.assertEqual(p.installer("install", "--harness", "claude", "--adopt").returncode, 0)
        p.commit_all()
        kit = Path(tempfile.mkdtemp(prefix="hallgoose-kit-"))
        self.addCleanup(rmtree, kit)
        for part in ("core", "adapters", "installer"):
            shutil.copytree(KIT / part, kit / part, ignore=shutil.ignore_patterns("__pycache__"))
        (kit / "core/hallgoose/scopes/example.txt").unlink()
        self.assertEqual(p.bin("upgrade", "--from", str(kit)).returncode, 0)
        d = p.bin("policy", "diff", "scopes/example.txt")
        self.assertIn("no longer ships .hallgoose/scopes/example.txt", d.stdout)
        self.assertNotIn("(no difference)", d.stdout)


class RoundFour(RoundTwo):
    """Aman's fourth review of PR 6 (at 8acde72): rollback and git's index must never report
    success they did not have."""

    def test_an_ignored_adapter_is_refused(self):
        # (round 5: leaving ignored scripts out of the index gave other clones half an install)
        p = self.project(install=False, config=(("core.fileMode", "false"),))
        self.commit(p, ".gitignore", b".claude/\n")
        before = tree(p.root)
        r = p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(".claude/hooks/hallgoose-hook.sh is ignored by git (.gitignore:1: .claude/)", r.stdout)
        self.assertEqual(tree(p.root), before)
        self.assertEqual(p.status(), "")

    def test_a_failing_git_command_still_restores_the_index(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b"ignored/\n")
        for rel in ("ignored/a.sh", "kept/b.sh"):
            (Path(p.root) / rel).parent.mkdir(parents=True, exist_ok=True)
            (Path(p.root) / rel).write_bytes(b"#!/bin/sh\n")
        before = (Path(p.root) / ".git" / "index").read_bytes()
        # git add takes kept/b.sh, refuses the ignored path and exits 1
        with self.assertRaises(I.InstallError) as e:
            I.apply_index(Path(p.root), I.IndexStep(intents=["ignored/a.sh", "kept/b.sh"]))
        self.assertIn("git refused to update the index", str(e.exception))
        self.assertEqual(git(p.root, "ls-files", "--", "kept").stdout, "")
        self.assertEqual((Path(p.root) / ".git" / "index").read_bytes(), before)

    @unittest.skipIf(os.name == "nt", "Unix permission bits (Windows refuses to replace a read-only file at all)")
    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can write a read-only file anyway")
    def test_rollback_puts_back_read_only_files(self):
        p = self.project(install=False, config=(("core.fileMode", "false"),))
        self.commit(p, "AGENTS.md", b"# my agents\n...\n")
        self.commit(p, ".claude/settings.json", b'{"permissions": {"allow": []}}')
        files = {rel: (Path(p.root) / rel) for rel in ("AGENTS.md", ".claude/settings.json")}
        before = {rel: f.read_bytes() for rel, f in files.items()}
        for f in files.values():
            f.chmod(0o444)
        lock = Path(p.root) / ".git" / "index.lock"
        lock.write_text("", encoding="utf-8")
        self.addCleanup(lambda: lock.unlink(missing_ok=True))
        r = p.installer("install", "--harness", "claude", "--adopt")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("every change was rolled back", r.stdout)
        for rel, f in files.items():
            self.assertEqual(f.read_bytes(), before[rel], rel)
            self.assertEqual(f.stat().st_mode & 0o777, 0o444, rel)
        d = I.backup_dir(Path(p.root))
        self.assertFalse(d.is_dir() and any(d.iterdir()))
        lock.unlink()
        self.assertEqual(p.status(), "")

    def test_a_rollback_that_fails_says_so_and_keeps_the_originals(self):
        from unittest import mock
        p = self.project(install=False)
        mine = b'{"permissions": {"allow": []}}'
        self.commit(p, ".claude/settings.json", mine)
        settings = Path(p.root) / ".claude" / "settings.json"
        real = I._replace

        def replace(f, data, mode):
            if data == mine:                        # putting your file back fails
                raise PermissionError(13, "Permission denied", str(f))
            real(f, data, mode)

        def index(root, step):
            raise I.InstallError("git refused to update the index (test)")

        lines = []
        with mock.patch.object(I, "_replace", replace), mock.patch.object(I, "apply_index", index):
            with self.assertRaises(I.RollbackError) as e:
                I.install(KIT, Path(p.root), ["claude"], adopt=True, out=lines.append)
        msg = str(e.exception)
        self.assertIn("the rollback did NOT complete", msg)
        self.assertIn(".claude/settings.json could not be put back", msg)
        self.assertNotIn("every change was rolled back", msg)
        rescue = Path(msg.split("its previous contents are saved in ", 1)[1].splitlines()[0])
        self.assertEqual(rescue.read_bytes(), mine)
        self.assertEqual(next(I.backup_dir(Path(p.root)).iterdir()).read_bytes(), mine)     # original kept
        self.assertNotEqual(settings.read_bytes(), mine)                                       # really not restored
        self.assertFalse((Path(p.root) / "CLAUDE.md").exists())                                # the rest was

    def test_symlinks_are_refused_before_anything_is_written(self):
        p = self.project(install=False)
        self.commit(p, "AGENTS.md", b"# shared instructions\n")
        link = Path(p.root) / "CLAUDE.md"
        try:
            os.symlink("AGENTS.md", link)
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symbolic links here")
        git(p.root, "add", "-A")
        git(p.root, "commit", "-q", "-m", "CLAUDE.md -> AGENTS.md")
        before = tree(p.root)
        r = p.installer("install", "--harness", "claude", "--harness", "codex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("CLAUDE.md is a symbolic link", r.stdout)
        self.assertTrue(link.is_symlink())
        self.assertEqual(tree(p.root), before)
        # a linked folder too, on a later add
        link.unlink()
        git(p.root, "commit", "-qam", "plain CLAUDE.md")
        self.assertEqual(p.installer("install", "--harness", "claude").returncode, 0)
        p.commit_all()
        elsewhere = Path(p.tmp) / "codex-config"
        elsewhere.mkdir()
        os.symlink(elsewhere, Path(p.root) / ".codex", target_is_directory=True)
        r = p.installer("add", "codex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(".codex/hooks.json is a symbolic link (or inside one)", r.stdout)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_an_intent_to_add_entry_keeps_its_intent(self):
        p = self.project(("claude",), config=(("core.fileMode", "false"),))
        hook = ".claude/hooks/hallgoose-hook.sh"
        git(p.root, "rm", "-q", "--cached", hook)
        git(p.root, "add", "--intent-to-add", hook)                   # recorded as 100644
        self.assertEqual(git(p.root, "ls-files", "-s", "--", hook).stdout.split()[0], "100644")
        r = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in r["general"] if x["id"] == "pre-commit")
        self.assertIn(f"git add --intent-to-add --chmod=+x -- {hook}", row["fix"])
        self.assertNotIn("--cacheinfo", row["fix"])
        self.assertEqual(p.bin("upgrade", "--from", str(KIT)).returncode, 0)
        self.assertEqual(git(p.root, "ls-files", "-s", "--", hook).stdout.split()[0], "100755")
        self.assertNotIn(hook, git(p.root, "diff", "--cached", "--name-only").stdout)     # nothing staged
        self.assertEqual(I.intent_entries(Path(p.root), [hook]), [hook])

    def test_doctors_repair_never_stages_your_edits(self):
        import re
        p = self.project(("claude",), config=(("core.fileMode", "false"),))
        hook = ".claude/hooks/hallgoose-hook.sh"
        p.commit_all()
        blob = git(p.root, "ls-files", "-s", "--", hook).stdout.split()[1]
        git(p.root, "update-index", "--cacheinfo", f"100644,{blob},{hook}")
        git(p.root, "commit", "-q", "--no-verify", "-m", "hook as 100644")
        f = Path(p.root) / hook
        f.write_bytes(f.read_bytes() + b"# my unfinished edit\n")
        r = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in r["general"] if x["id"] == "pre-commit")
        for cmd in re.findall(r"'(git [^']+)'", row["fix"]):
            git(p.root, *cmd.split()[1:])
        self.assertEqual(git(p.root, "ls-files", "-s", "--", hook).stdout.split()[:2], ["100755", blob])
        self.assertIn(hook, git(p.root, "diff", "--name-only").stdout)          # the edit is still unstaged



class RoundFive(unittest.TestCase):
    """Aman's fifth review of PR 6 (at 118b9f1): junctions on Python 3.11, other processes'
    staged work, ignored kit files, the final message and a linked manifest."""

    def project(self, *a, **kw):
        p = InstalledProject(*a, **kw)
        self.addCleanup(p.close)
        return p

    def commit(self, p, rel, data: bytes):
        f = Path(p.root) / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        git(p.root, "add", "-A")
        git(p.root, "commit", "-q", "-m", f"add {rel}")

    def scripts(self, p, *rels):
        for rel in rels:
            f = Path(p.root) / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b"#!/bin/sh\n")

    def staged(self, p):
        return git(p.root, "diff", "--cached", "--name-only").stdout.split()

    # 1. junctions

    def test_a_junction_is_a_link_whatever_the_python(self):
        from unittest import mock
        fake = os.stat_result((0o040777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        junction = mock.Mock(st_mode=fake.st_mode, st_reparse_tag=0xA0000003)        # IO_REPARSE_TAG_MOUNT_POINT
        onedrive = mock.Mock(st_mode=fake.st_mode, st_reparse_tag=0x9000001A)        # a cloud file, not a link
        with mock.patch.object(I.os, "lstat", return_value=junction):
            self.assertTrue(I._is_link(Path("x")))
        with mock.patch.object(I.os, "lstat", return_value=onedrive):
            self.assertFalse(I._is_link(Path("x")))

    @unittest.skipUnless(os.name == "nt", "Windows junctions")
    def test_a_junctioned_folder_is_refused(self):
        import subprocess
        p = self.project(install=False)
        target = Path(p.tmp) / "elsewhere"
        target.mkdir()
        subprocess.run(["cmd", "/c", "mklink", "/J", str(Path(p.root) / ".claude"), str(target)], check=True, capture_output=True)
        r = p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(".claude/settings.json is a symbolic link (or inside one)", r.stdout)
        self.assertEqual(list(target.iterdir()), [])

    # 2. git's index, shared with other processes

    def test_work_staged_after_the_plan_is_kept(self):
        p = self.project(install=False)
        self.commit(p, "README.md", b"one\n")
        self.scripts(p, "kept/b.sh")
        step = I.IndexStep(intents=["kept/b.sh"])
        (Path(p.root) / "README.md").write_bytes(b"two\n")
        git(p.root, "add", "README.md")                     # another agent stages between plan and apply
        I.apply_index(Path(p.root), step)
        self.assertIn("README.md", self.staged(p))
        self.assertEqual(git(p.root, "ls-files", "-s", "--", "kept/b.sh").stdout.split()[0], "100755")
        self.assertFalse((Path(p.root) / ".git" / "index.lock").exists())

    def test_staging_during_the_change_waits_for_git_s_lock(self):
        from unittest import mock
        p = self.project(install=False)
        self.commit(p, "README.md", b"one\n")
        self.scripts(p, "kept/b.sh")
        (Path(p.root) / "README.md").write_bytes(b"two\n")
        real = I._index_ops
        other = []

        def ops(root, step, env):
            other.append(git(p.root, "add", "README.md", check=False))   # another agent, mid-change
            return real(root, step, env)

        with mock.patch.object(I, "_index_ops", ops):
            I.apply_index(Path(p.root), I.IndexStep(intents=["kept/b.sh"]))
        self.assertNotEqual(other[0].returncode, 0)          # git's lock held it off...
        self.assertIn("index.lock", other[0].stderr)
        self.assertEqual(git(p.root, "add", "README.md").returncode, 0)   # ...and it can retry afterwards
        self.assertIn("README.md", self.staged(p))
        self.assertIn("kept/b.sh", git(p.root, "ls-files").stdout)

    def test_a_failure_never_unstages_anyone_s_work(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b"ignored/\n")
        self.commit(p, "README.md", b"one\n")
        self.scripts(p, "ignored/a.sh", "kept/b.sh")
        (Path(p.root) / "README.md").write_bytes(b"two\n")
        git(p.root, "add", "README.md")
        before = (Path(p.root) / ".git" / "index").read_bytes()
        with self.assertRaises(I.InstallError):
            I.apply_index(Path(p.root), I.IndexStep(intents=["ignored/a.sh", "kept/b.sh"]))
        self.assertEqual((Path(p.root) / ".git" / "index").read_bytes(), before)
        self.assertIn("README.md", self.staged(p))
        self.assertEqual([x.name for x in (Path(p.root) / ".git").iterdir() if "index" in x.name], ["index"])

    def test_someone_else_s_lock_is_left_alone(self):
        p = self.project(install=False)
        self.scripts(p, "kept/b.sh")
        lock = Path(p.root) / ".git" / "index.lock"
        lock.write_bytes(b"theirs")
        self.addCleanup(lambda: lock.unlink(missing_ok=True))
        with self.assertRaises(I.InstallError) as e:
            I.apply_index(Path(p.root), I.IndexStep(intents=["kept/b.sh"]))
        self.assertIn("another git process is using the index", str(e.exception))
        self.assertEqual(lock.read_bytes(), b"theirs")

    def test_the_bit_goes_on_the_blob_staged_now(self):
        p = self.project(install=False, config=(("core.fileMode", "false"),))
        self.commit(p, "kept/b.sh", b"#!/bin/sh\n")
        planned = git(p.root, "ls-files", "-s", "--", "kept/b.sh").stdout.split()[1]
        (Path(p.root) / "kept/b.sh").write_bytes(b"#!/bin/sh\necho staged since\n")
        git(p.root, "add", "kept/b.sh")
        now = git(p.root, "ls-files", "-s", "--", "kept/b.sh").stdout.split()[1]
        I.apply_index(Path(p.root), I.IndexStep(modes={"kept/b.sh": planned}))
        self.assertEqual(git(p.root, "ls-files", "-s", "--", "kept/b.sh").stdout.split()[:2], ["100755", now])

    # 3. ignored kit files

    def test_ignored_git_hooks_are_refused(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b".githooks/\n")
        r = p.installer("install", "--harness", "codex")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(".githooks/pre-commit is ignored by git (.gitignore:1: .githooks/)", r.stdout)
        self.assertEqual(p.status(), "")

    def test_ignored_private_settings_are_respected(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b".claude/settings.json\n")
        r = p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("private   .claude/settings.json: ignored by git", r.stdout)
        self.assertEqual(git(p.root, "ls-files", "--", ".claude/settings.json").stdout, "")     # never force-added
        d = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in d["general"] if x["id"] == "committed")
        self.assertEqual((row["status"], row["attention"]), ("gap", False))
        self.assertIn("known gap", row["detail"])

    def test_doctor_sees_kit_files_git_now_ignores(self):
        p = self.project(("claude",))
        p.commit_all()
        git(p.root, "rm", "-q", "-r", "--cached", ".claude/hooks")
        (Path(p.root) / ".gitignore").write_bytes(b".claude/hooks/\n")
        d = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in d["general"] if x["id"] == "committed")
        self.assertEqual((row["status"], row["attention"]), ("gap", True))
        self.assertIn(".claude/hooks/hallgoose-hook.sh", row["detail"])

    # 4. the final message

    def test_an_incomplete_rollback_never_says_nothing_changed(self):
        from types import SimpleNamespace
        from unittest import mock
        p = self.project(install=False)
        mine = b'{"permissions": {"allow": []}}'
        self.commit(p, ".claude/settings.json", mine)
        real = I._replace

        def replace(f, data, mode):
            if data == mine:
                raise PermissionError(13, "Permission denied", str(f))
            real(f, data, mode)

        def index(root, step):
            raise I.InstallError("git refused to update the index (test)")

        lines = []
        a = SimpleNamespace(project=p.root, cmd="install", harness=["claude"], adopt=True, dry_run=False)
        with mock.patch.object(I, "_replace", replace), mock.patch.object(I, "apply_index", index):
            self.assertEqual(I.run(a, KIT, out=lines.append), 1)
        text = "\n".join(lines)
        self.assertIn("the rollback did NOT complete", text)
        self.assertIn("NOT completely rolled back", text)
        self.assertNotIn("nothing was changed", text)

    # 5. a linked manifest

    def _link_manifest(self, p):
        m = p.hg / "manifest.json"
        real = Path(p.tmp) / "manifest-elsewhere.json"
        real.write_bytes(m.read_bytes())
        m.unlink()
        try:
            os.symlink(real, m)
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symbolic links here")
        return m, real

    def test_a_linked_manifest_is_refused_everywhere(self):
        p = self.project(install=False)
        self.commit(p, ".hallgoose/scopes/example.txt", b"# hallgoose scope: example\nsrc/**\n")
        self.assertEqual(p.installer("install", "--harness", "claude", "--adopt").returncode, 0)
        p.commit_all()
        m, real = self._link_manifest(p)
        saved = real.read_bytes()
        for args in (("add", "codex"), ("uninstall",), ("policy", "acknowledge", "--all")):
            r = p.installer(*args) if args[0] == "add" else p.bin(*args)
            self.assertEqual(r.returncode, 1, f"{args}: {r.stdout}")
            self.assertIn(".hallgoose/manifest.json is a symbolic link", r.stdout, args)
            self.assertTrue(m.is_symlink(), args)
            self.assertEqual(real.read_bytes(), saved, args)



class RoundSix(unittest.TestCase):
    """Aman's sixth review of PR 6 (at 3107b01): gitignore negations, and conflicts that appear
    after the plan or that doctor would resolve."""

    project, commit, scripts = RoundFive.project, RoundFive.commit, RoundFive.scripts

    def test_a_re_included_settings_file_is_not_private(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b".claude/*.json\n!.claude/settings.json\n")
        self.assertEqual(I.ignore_rules(Path(p.root), [".claude/settings.json", ".claude/other.json"]),
                         {".claude/other.json": ".gitignore:1: .claude/*.json"})
        r = p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("private", r.stdout)
        d = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in d["general"] if x["id"] == "committed")
        self.assertEqual(row["status"], "ok", row)
        git(p.root, "add", "-A")
        self.assertIn(".claude/settings.json", git(p.root, "diff", "--cached", "--name-only").stdout)   # as git sees it

    def test_re_included_scripts_are_not_refused(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b"*.sh\n!.claude/hooks/*.sh\n!scripts/checks/*.sh\n.claude/*\n!.claude/hooks/\n")
        self.assertEqual(I.ignore_rules(Path(p.root), [".claude/hooks/hallgoose-hook.sh", "scripts/checks/run.sh", "x.sh"]),
                         {"x.sh": ".gitignore:1: *.sh"})
        r = p.installer("install", "--harness", "claude")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("is ignored by git", r.stdout)
        self.assertIn("private   .claude/settings.json: ignored by git (.gitignore:4: .claude/*)", r.stdout)
        git(p.root, "add", "-A")
        self.assertIn(".claude/hooks/hallgoose-hook.sh", git(p.root, "diff", "--cached", "--name-only").stdout)

    def _conflict(self, p, rel):
        """A real merge conflict on rel, committed as 100644 on both sides."""
        f = Path(p.root) / rel
        base = f.read_bytes()
        git(p.root, "checkout", "-q", "-b", "theirs")
        f.write_bytes(base + b"# theirs\n")
        git(p.root, "commit", "-q", "--no-verify", "-am", "theirs")
        git(p.root, "checkout", "-q", "main")
        f.write_bytes(base + b"# ours\n")
        git(p.root, "commit", "-q", "--no-verify", "-am", "ours")
        self.assertNotEqual(git(p.root, "merge", "-q", "theirs", check=False).returncode, 0)
        conflict = git(p.root, "ls-files", "-u", "--", rel).stdout
        self.assertTrue(conflict)
        return conflict

    def test_a_conflict_after_the_plan_stops_the_index_step(self):
        p = self.project(install=False, config=(("core.fileMode", "false"),))
        self.commit(p, "kept/b.sh", b"#!/bin/sh\n")
        blob = git(p.root, "ls-files", "-s", "--", "kept/b.sh").stdout.split()[1]
        step = I.IndexStep(modes={"kept/b.sh": blob})          # planned while there was no conflict
        conflict = self._conflict(p, "kept/b.sh")
        with self.assertRaises(I.InstallError) as e:
            I.apply_index(Path(p.root), step)
        self.assertIn("unresolved merge conflict", str(e.exception))
        self.assertEqual(git(p.root, "ls-files", "-u", "--", "kept/b.sh").stdout, conflict)
        self.assertFalse((Path(p.root) / ".git" / "index.lock").exists())

    def test_doctor_gives_no_mode_repair_for_a_conflict(self):
        p = self.project(("claude",), config=(("core.fileMode", "false"),))
        hook = ".claude/hooks/hallgoose-hook.sh"
        p.commit_all()
        blob = git(p.root, "ls-files", "-s", "--", hook).stdout.split()[1]
        git(p.root, "update-index", "--cacheinfo", f"100644,{blob},{hook}")
        git(p.root, "commit", "-q", "--no-verify", "-m", "hook as 100644")
        conflict = self._conflict(p, hook)
        d = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        row = next(x for x in d["general"] if x["id"] == "pre-commit")
        self.assertEqual((row["status"], row["attention"]), ("gap", True))
        self.assertIn("unresolved merge conflict", row["detail"])
        self.assertNotIn("cacheinfo", row["fix"])
        self.assertNotIn("chmod", row["fix"])
        self.assertEqual(git(p.root, "ls-files", "-u", "--", hook).stdout, conflict)


    def test_a_fresh_clone_with_private_settings_recovers_as_documented(self):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b".claude/settings.json\n")
        self.assertEqual(p.installer("install", "--harness", "claude").returncode, 0)
        p.commit_all()
        clone = os.path.join(p.tmp, "clone")
        git(p.tmp, "clone", "-q", "-c", "core.autocrlf=true", p.root, clone)     # a CRLF checkout, as on Windows
        self.assertIn(b"\r\n", (Path(clone) / "AGENTS.md").read_bytes())
        hg = [sys.executable, "-I", os.path.join(clone, ".hallgoose", "bin", "hallgoose")]
        env = p.env()
        d = json.loads(run([*hg, "doctor", "--json", "--no-hook-run"], clone, env=env).stdout)
        row = next(x for x in d["general"] if x["id"] == "install")
        self.assertIn("not set up in this worktree yet", row["detail"])
        # (round 7) upgrade sets the private file up in this clone; remove and add still work too
        r = run([*hg, "upgrade", "--from", str(KIT)], clone, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((Path(clone) / ".claude" / "settings.json").is_file())
        self.assertEqual(git(clone, "status", "--porcelain").stdout, "")
        r = run([*hg, "remove", "claude"], clone, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse((Path(clone) / ".claude" / "settings.json").exists())     # created here, so it goes
        r = run([*hg, "add", "claude", "--from", str(KIT)], clone, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((Path(clone) / ".claude" / "settings.json").is_file())
        self.assertEqual(git(clone, "status", "--porcelain").stdout, "")

    def test_blocks_come_out_of_a_crlf_checkout_cleanly(self):
        text, pad = I.put_section("<!-- hallgoose:core -->\nx\n<!-- /hallgoose:core -->\n", "claude", "md", "y\n")
        self.assertEqual(pad, ["\n", ""])
        crlf = text.replace("\n", "\r\n")                    # the same file, checked out with core.autocrlf
        self.assertEqual(I.drop_section(crlf, "claude", "md", pad), "<!-- hallgoose:core -->\r\nx\r\n<!-- /hallgoose:core -->\r\n")
        again, pad2 = I.put_section("<!-- hallgoose:core -->\r\nx\r\n<!-- /hallgoose:core -->\r\n", "claude", "md", "y\n")
        self.assertEqual((again, pad2), (crlf, pad))            # the recorded padding is the same on every OS


class RoundSeven(unittest.TestCase, KitCopy):
    """Aman's seventh review of PR 6 (at 5302d57): what hallgoose added to a private (git-ignored)
    hook config belongs to that worktree, never to the committed manifest."""

    project, commit = RoundFive.project, RoundFive.commit

    def two_clones(self, mine: bytes):
        p = self.project(install=False)
        self.commit(p, ".gitignore", b".claude/settings.json\n")
        f = Path(p.root) / ".claude" / "settings.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(mine)
        r = p.installer("install", "--harness", "claude", "--adopt")
        self.assertEqual(r.returncode, 0, r.stdout)
        p.commit_all()
        manifest = (p.hg / "manifest.json").read_bytes()
        b = os.path.join(p.tmp, "clone-b")
        git(p.tmp, "clone", "-q", p.root, b)
        return p, f, manifest, b

    def hg(self, p, where, *args):
        r = run([sys.executable, "-I", os.path.join(where, ".hallgoose", "bin", "hallgoose"), *args], where, env=p.env())
        self.assertEqual(r.returncode, 0, f"{args}: {r.stdout}{r.stderr}")
        return r

    def check(self, mine: bytes):
        p, f, manifest, b = self.two_clones(mine)
        rec = json.loads(manifest)["files"][".claude/settings.json"]
        self.assertEqual(sorted(rec), ["merged", "owner", "private"])        # nothing clone-specific is committed
        # clone B recovers as documented; the committed manifest does not change
        self.hg(p, b, "remove", "claude")
        self.hg(p, b, "add", "claude", "--from", str(KIT))
        self.hg(p, b, "upgrade", "--from", str(KIT))
        self.assertEqual((Path(b) / ".hallgoose" / "manifest.json").read_bytes(), manifest)
        self.assertEqual(git(b, "status", "--porcelain").stdout, "")
        # whatever B commits comes back to A: uninstall in A restores A's own file exactly
        git(b, "-c", "user.name=b", "-c", "user.email=b@example.invalid", "commit", "-q", "--allow-empty", "--no-verify", "-m", "from clone b")
        git(p.root, "pull", "-q", "--no-rebase", "--no-edit", b, "main")
        self.assertEqual((p.hg / "manifest.json").read_bytes(), manifest)
        self.hg(p, p.root, "uninstall")
        self.assertEqual(f.read_bytes(), mine)
        # and in B, which created its own file, uninstall takes it away again
        self.hg(p, b, "uninstall")
        self.assertFalse((Path(b) / ".claude" / "settings.json").exists())
        return p

    def test_an_adopted_empty_private_file_survives(self):
        self.check(b"{}\n")

    def test_an_identical_private_hook_entry_survives(self):
        frag = json.loads((KIT / "adapters" / "claude" / "settings.json").read_text(encoding="utf-8"))
        mine = json.dumps({"hooks": {"PreToolUse": [frag["hooks"]["PreToolUse"][0]]}, "env": {"MY_TOKEN": "dummy"}}).encode()
        self.check(mine)

    @unittest.skipIf(os.name == "nt", "Unix permission bits")
    def test_the_worktree_record_is_private(self):
        p, f, manifest, b = self.two_clones(b"{}\n")
        rec = I._state_file(Path(p.root), ".claude/settings.json")
        self.assertEqual(json.loads(rec.read_bytes())["created"], False)
        self.assertEqual(rec.stat().st_mode & 0o777, 0o600)
        self.assertEqual(rec.parent.stat().st_mode & 0o777, 0o700)
        self.assertNotIn(b"dummy", manifest)

    def test_a_private_file_this_worktree_never_set_up_stays(self):
        p, f, manifest, b = self.two_clones(b"{}\n")
        theirs = Path(b) / ".claude" / "settings.json"
        theirs.parent.mkdir(parents=True, exist_ok=True)
        theirs.write_bytes(b'{"model": "mine"}\n')
        r = self.hg(p, b, "uninstall")
        self.assertIn("never changed it in this worktree", r.stdout)
        self.assertEqual(theirs.read_bytes(), b'{"model": "mine"}\n')

    def changed_hooks(self):
        self.make_kit()
        template = self.kit / "adapters/claude/settings.json"
        fragment = json.loads(template.read_bytes())
        fragment["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 99
        template.write_bytes(I.dump_json(fragment))
        return fragment

    def test_private_hook_update_after_pull(self):
        p, a_file, _, b = self.two_clones(b'{"model":"a"}\n')
        b_file = Path(b) / ".claude/settings.json"
        mine = b'{"model":"b","hooks":{"Stop":[]}}\r\n'
        b_file.write_bytes(mine)
        self.hg(p, b, "upgrade", "--from", str(KIT))
        other = Path(p.tmp) / "linked"
        git(b, "worktree", "add", "-q", "--detach", str(other))
        self.hg(p, other, "upgrade", "--from", str(KIT))
        fragment = self.changed_hooks()
        self.hg(p, p.root, "upgrade", "--from", str(self.kit))
        p.commit_all("upgrade the shared hooks")
        git(b, "pull", "-q", "--ff-only")
        git(other, "merge", "-q", "--ff-only", "main")
        # Removing the adapter before upgrading must also use the locally installed version.
        self.hg(p, other, "remove", "claude")
        self.assertFalse((other / ".claude/settings.json").exists())
        # The merge brought the new manifest but left B's private settings at the old version.
        before = b_file.read_bytes()
        self.assertNotIn(b"99", before)
        self.assertIn(b"99", a_file.read_bytes())
        report = json.loads(run([sys.executable, "-I", str(Path(b) / ".hallgoose/bin/hallgoose"),
                                 "doctor", "--json", "--no-hook-run"], b, env=p.env()).stdout)
        row = next(r for r in report["general"] if r["id"] == "install")
        self.assertIn("upgrade", row["detail"])
        self.assertNotIn("changed", row["detail"])
        edited = json.loads(before)
        edited["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 42
        b_file.write_bytes(I.dump_json(edited))
        result = run([sys.executable, "-I", str(Path(b) / ".hallgoose/bin/hallgoose"),
                      "upgrade", "--from", str(self.kit)], b, env=p.env())
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("changed by hand", result.stdout)
        self.assertEqual(json.loads(b_file.read_bytes()), edited)
        b_file.write_bytes(before)
        self.hg(p, b, "upgrade", "--from", str(self.kit))
        self.assertEqual(json.loads(b_file.read_bytes())["hooks"], fragment["hooks"])
        self.assertEqual(git(b, "status", "--porcelain").stdout, "")
        self.hg(p, b, "uninstall")
        self.assertEqual(b_file.read_bytes(), mine)

    def test_failed_upgrade_restores_private_record_and_hooks_together(self):
        mine = b'{"model":"mine"}\n'
        p, f, _, _ = self.two_clones(mine)
        root = Path(p.root)
        record = I._state_file(root, ".claude/settings.json")
        # The first private records contained only the ownership delta.
        legacy = json.loads(record.read_bytes())
        legacy.pop("merged", None)
        record.write_bytes(I.dump_json(legacy))
        before = record.read_bytes(), tree(root)
        self.changed_hooks()
        git(root, "config", "core.fileMode", "false")
        git(root, "update-index", "--chmod=-x", ".githooks/pre-commit")
        lock = root / ".git/index.lock"
        lock.write_bytes(b"busy")
        try:
            result = p.bin("upgrade", "--from", str(self.kit))
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("rolled back", result.stdout)
            self.assertEqual((record.read_bytes(), tree(root)), before)
            self.assertEqual(I.read_backup(root, ".claude/settings.json"), mine)
        finally:
            lock.unlink()
        self.hg(p, root, "upgrade", "--from", str(self.kit))
        self.hg(p, root, "uninstall")
        self.assertEqual(f.read_bytes(), mine)

    def test_damaged_private_record_preserves_the_original(self):
        mine = b'{"model":"mine"}\n'
        p, f, _, _ = self.two_clones(mine)
        root = Path(p.root)
        record = I._state_file(root, ".claude/settings.json")
        valid = record.read_bytes()
        before = tree(p.root)
        for broken in (b'{"created":', b"{}", None, "unreadable"):
            with self.subTest(broken=broken):
                record.unlink()
                if broken == "unreadable":
                    record.mkdir()  # A real read error, including on Windows and as root.
                elif broken is not None:
                    record.write_bytes(broken)
                d = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
                row = next(r for r in d["general"] if r["id"] == "install")
                self.assertIn("ownership record", row["detail"])
                for args in (("upgrade", "--from", str(KIT)), ("uninstall", "--force")):
                    result = p.bin(*args)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("ownership record", result.stdout)
                    self.assertEqual(tree(p.root), before)
                    self.assertEqual(I.read_backup(root, ".claude/settings.json"), mine)
                if record.is_dir():
                    record.rmdir()
                record.write_bytes(valid)
        self.hg(p, p.root, "uninstall")
        self.assertEqual(f.read_bytes(), mine)

    def test_local_ignore_cannot_turn_shared_hooks_private(self):
        p = self.project(install=False)
        self.assertEqual(p.installer("install", "--harness", "claude").returncode, 0)
        root = Path(p.root)
        rel = ".claude/settings.json"
        (root / ".gitignore").write_text(rel + "\n", encoding="utf-8")
        before = tree(root)
        result = p.bin("upgrade", "--from", str(KIT))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("shared in the manifest but ignored", result.stdout)
        self.assertEqual(tree(root), before)
        self.assertFalse(I._state_file(root, rel).exists())

    def test_private_config_requires_matching_ignore_rules(self):
        p = self.project(install=False)
        rel = ".claude/settings.json"
        # A local exclude does not travel to the other clone.
        exclude = Path(p.root) / ".git/info/exclude"
        exclude.parent.mkdir(exist_ok=True)
        exclude.write_text(rel + "\n", encoding="utf-8")
        self.assertEqual(p.installer("install", "--harness", "claude").returncode, 0)
        p.commit_all()
        b = Path(p.tmp) / "clone"
        git(p.tmp, "clone", "-q", p.root, str(b))
        mine = b'{"model":"local"}\n'
        (b / rel).write_bytes(mine)
        before = tree(b)
        cli = [sys.executable, "-I", str(b / ".hallgoose/bin/hallgoose")]
        report = json.loads(run([*cli, "doctor", "--json", "--no-hook-run"], b, env=p.env()).stdout)
        for row in ("install", "committed"):
            self.assertIn("not ignored", next(r for r in report["general"] if r["id"] == row)["detail"])
        result = run([*cli, "upgrade", "--from", str(KIT)], b, env=p.env())
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("not ignored", result.stdout)
        self.assertEqual(tree(b), before)
        self.assertFalse(I._state_file(b, rel).exists())
        (b / ".git/info/exclude").write_text(rel + "\n", encoding="utf-8")
        self.hg(p, b, "upgrade", "--from", str(KIT))
        self.assertEqual(git(b, "status", "--porcelain").stdout, "")
        self.hg(p, b, "uninstall")
        self.assertEqual((b / rel).read_bytes(), mine)


class PrivateHookRecovery(unittest.TestCase):
    rel = ".claude/settings.json"
    mine = b'{ "model": "personal" }\r\n'

    def install(self, *, adopt=False, private=True):
        p = InstalledProject(install=False)
        self.addCleanup(p.close)
        root = Path(p.root)
        f = root / self.rel
        if private:
            (root / ".gitignore").write_text(self.rel + "\n", encoding="utf-8")
        if adopt:
            f.parent.mkdir()
            f.write_bytes(self.mine)
        result = p.installer("install", "--harness", "claude", "--adopt")
        self.assertEqual(result.returncode, 0, result.stdout)
        p.commit_all()
        return p, root, f

    def doctor(self, p):
        report = json.loads(p.bin("doctor", "--json", "--no-hook-run").stdout)
        return next(r for r in report["harnesses"]["claude"] if r["id"] == "installed")

    def test_unrecorded_hooks_are_reported_and_preserved(self):
        p, root, f = self.install()
        before = f.read_bytes()
        record = I._state_file(root, self.rel)
        record.unlink()
        row = self.doctor(p)
        self.assertIn("no ownership record", row["detail"])
        self.assertNotIn("not set up", row["detail"])
        for cmd in (("remove", "claude", "--dry-run"), ("upgrade", "--from", str(KIT))):
            r = p.bin(*cmd)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("no ownership record", r.stdout)
            self.assertIn("WARNING", r.stdout)
        self.assertEqual(json.loads(record.read_bytes())["owned"], {})
        r = p.bin("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("wrapper", r.stdout)
        self.assertEqual(f.read_bytes(), before)

    def test_ignore_mismatch_explains_how_to_retry_removal(self):
        for private in (True, False):
            with self.subTest(private=private):
                p, root, f = self.install(adopt=True, private=private)
                if not private:
                    git(root, "rm", "--cached", "--", self.rel)
                ignore = root / ".gitignore"
                ignore.write_text("" if private else self.rel + "\n", encoding="utf-8")
                before = tree(root)
                for cmd in (("remove", "claude"), ("uninstall", "--force")):
                    r = p.bin(*cmd)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn("git check-ignore -v -- " + self.rel, r.stdout)
                    self.assertIn("info/exclude" if private else ".gitignore", r.stdout)
                    self.assertEqual(tree(root), before)
                if private:
                    (root / ".git/info/exclude").write_text("/" + self.rel + "\n", encoding="utf-8")
                else:
                    ignore.write_text("", encoding="utf-8")
                r = p.bin("uninstall")
                self.assertEqual(r.returncode, 0, r.stdout)
                self.assertEqual(f.read_bytes(), self.mine)

    def test_deleted_settings_can_be_removed_and_added_again(self):
        for adopt in (True, False):
            with self.subTest(adopt=adopt):
                p, root, f = self.install(adopt=adopt)
                f.unlink()
                saved = I._backup_file(root, self.rel)
                record = I._state_file(root, self.rel)
                row = self.doctor(p)
                r = p.bin("upgrade", "--from", str(KIT))
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("is missing", r.stdout)
                self.assertNotIn("changed by hand", r.stdout)
                for text in (row["fix"], r.stdout):
                    self.assertIn("remove claude", text)
                    self.assertIn("add claude --from <kit>", text)
                self.assertEqual(p.bin("remove", "claude", "--dry-run").returncode, 0)
                self.assertEqual(saved.exists(), adopt)
                self.assertTrue(record.exists())
                r = p.bin("remove", "claude")
                self.assertEqual(r.returncode, 0, r.stdout)
                self.assertFalse(record.exists() or saved.exists() or f.exists())
                if adopt:
                    archive, = saved.parent.glob(saved.name + ".removed-*")
                    self.assertIn(archive.name, r.stdout)          # the full path may be an 8.3 short name on Windows
                    self.assertEqual(archive.read_bytes(), self.mine)
                r = p.bin("add", "claude", "--from", str(KIT))
                self.assertEqual(r.returncode, 0, r.stdout)
                self.assertNotIn("model", json.loads(f.read_bytes()))
                self.assertEqual(p.bin("uninstall").returncode, 0)
                self.assertFalse(f.exists())
                if adopt:
                    self.assertEqual(archive.read_bytes(), self.mine)

    def test_failed_uninstall_restores_deleted_settings_backup(self):
        p, root, f = self.install(adopt=True)
        f.unlink()
        saved = I._backup_file(root, self.rel)
        record = I._state_file(root, self.rel)
        before = record.read_bytes(), tree(root)
        lock = root / ".git/config.lock"
        lock.write_bytes(b"busy")
        try:
            r = p.bin("uninstall")
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("rolled back", r.stdout)
            self.assertEqual((record.read_bytes(), tree(root)), before)
            self.assertEqual(saved.read_bytes(), self.mine)
            self.assertFalse(list(saved.parent.glob(saved.name + ".removed-*")))
        finally:
            lock.unlink()
        r = p.bin("uninstall")
        self.assertEqual(r.returncode, 0, r.stdout)
        archive, = saved.parent.glob(saved.name + ".removed-*")
        self.assertEqual(archive.read_bytes(), self.mine)
        self.assertFalse(record.exists() or saved.exists() or f.exists())


class IndexTimestamp(unittest.TestCase):
    """H49: apply_index preserves index mtime across the temporary copy and index.lock so
    Git's racy-git check still sees same-size edits made in the same clock tick."""

    FIXED_NS = 1_700_000_000_000_000_000

    def _setup_repo(self):
        p = InstalledProject(install=False, config=(
            ("core.trustctime", "false"),
            ("core.checkStat", "minimal"),
        ))
        self.addCleanup(p.close)
        root = Path(p.root)
        readme = root / "README.md"
        readme.write_bytes(b"one\n")
        os.utime(readme, ns=(self.FIXED_NS, self.FIXED_NS))
        git(p.root, "add", "README.md")
        git(p.root, "commit", "-q", "-m", "add README.md")
        index = root / ".git" / "index"
        os.utime(index, ns=(self.FIXED_NS, self.FIXED_NS))
        script = root / "kept" / "b.sh"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_bytes(b"#!/bin/sh\n")
        return p, root, readme, index

    def test_same_size_edit_before_apply_index_is_not_hidden(self):
        p, root, readme, _index = self._setup_repo()
        readme.write_bytes(b"two\n")
        os.utime(readme, ns=(self.FIXED_NS, self.FIXED_NS))
        I.apply_index(root, I.IndexStep(intents=["kept/b.sh"]))
        self.assertEqual(git(p.root, "add", "README.md").returncode, 0)
        staged = git(p.root, "diff", "--cached", "--name-only").stdout.split()
        self.assertIn("README.md", staged)

    def test_same_size_edit_during_apply_index_is_not_hidden(self):
        from unittest import mock
        p, root, readme, _index = self._setup_repo()
        real_run = I.gitutil.run
        edited = []

        def wrapped_run(cwd, *args, **kw):
            res = real_run(cwd, *args, **kw)
            if args and args[0] == "add" and not edited:
                edited.append(True)
                readme.write_bytes(b"two\n")
                os.utime(readme, ns=(self.FIXED_NS, self.FIXED_NS))
                tmp_index = Path(kw["env"]["GIT_INDEX_FILE"])
                os.utime(tmp_index, ns=(self.FIXED_NS, self.FIXED_NS))
            return res

        with mock.patch.object(I.gitutil, "run", wrapped_run):
            I.apply_index(root, I.IndexStep(intents=["kept/b.sh"]))
        self.assertEqual(edited, [True])
        self.assertEqual(git(p.root, "add", "README.md").returncode, 0)
        staged = git(p.root, "diff", "--cached", "--name-only").stdout.split()
        self.assertIn("README.md", staged)

    def test_utime_failure_raises_install_error_and_leaves_index_untouched(self):
        from unittest import mock
        for fail_call in (1, 2):
            with self.subTest(fail_call=fail_call):
                _p, root, _readme, index = self._setup_repo()
                before = index.read_bytes()
                real_utime = os.utime
                calls = [0]

                def flaky_utime(path, *args, **kw):
                    calls[0] += 1
                    if calls[0] == fail_call:
                        raise OSError("utime denied")
                    return real_utime(path, *args, **kw)

                with mock.patch.object(I.os, "utime", flaky_utime):
                    with self.assertRaises(I.InstallError):
                        I.apply_index(root, I.IndexStep(intents=["kept/b.sh"]))
                self.assertEqual(index.read_bytes(), before)
                self.assertEqual([x.name for x in (root / ".git").iterdir() if "index" in x.name], ["index"])

    def test_no_existing_index_keeps_working(self):
        p = InstalledProject(install=False)
        self.addCleanup(p.close)
        root = Path(p.root)
        index = root / ".git" / "index"
        index.unlink(missing_ok=True)
        self.assertFalse(index.exists())
        script = root / "kept" / "b.sh"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_bytes(b"#!/bin/sh\n")
        I.apply_index(root, I.IndexStep(intents=["kept/b.sh"]))
        self.assertTrue(index.is_file())
        self.assertEqual(git(p.root, "ls-files", "-s", "--", "kept/b.sh").stdout.split()[0], "100755")


if __name__ == "__main__":
    unittest.main()
