"""Phase 3: the installer and its ownership manifest, through the shipped command lines
(installer/hallgoose from the kit, .hallgoose/bin/hallgoose in the project)."""

from __future__ import annotations

import json
import os
import shutil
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
        (self.p.hg / "roles.local.toml").write_text('[models]\nimplementer = "codex:gpt-6.2"\n', encoding="utf-8")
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
        self.assertEqual(json.loads((Path(self.p.root) / ".claude" / "settings.json").read_text(encoding="utf-8")), mine)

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
        t = I.set_section("", "core", "md", "a\n")
        t = I.set_section(t, "antigravity", "md", "c\n")
        t = I.set_section(t, "claude", "md", "b\n")
        names = [ln for ln in t.splitlines() if ln.startswith("<!-- hallgoose:")]
        self.assertEqual(names, ["<!-- hallgoose:core -->", "<!-- hallgoose:claude -->", "<!-- hallgoose:antigravity -->"])
        self.assertEqual(I.set_section(I.set_section(t, "claude", "md", None), "claude", "md", "b\n"), t)

    def test_crlf_files_stay_crlf(self):
        t = I.set_section("mine\r\n", "core", "md", "a\n")
        self.assertEqual(t, "mine\r\n\r\n<!-- hallgoose:core -->\r\na\r\n<!-- /hallgoose:core -->\r\n")
        self.assertEqual(I.set_section(t, "core", "md", None), "mine\r\n")

    def test_json_merge_round_trip(self):
        base = {"a": 1, "hooks": {"Stop": [{"x": 1}]}}
        frag = {"hooks": {"Stop": [{"y": 2}], "PreToolUse": [{"z": 3}]}}
        merged = I.json_merge(base, frag)
        self.assertTrue(I.json_contains(merged, frag))
        self.assertEqual(I.json_unmerge(merged, frag), base)
        with self.assertRaises(I.InstallError):
            I.json_merge({"a": 1}, {"a": 2})


if __name__ == "__main__":
    unittest.main()
