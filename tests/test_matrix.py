"""Phase 3 gate: every combination of harnesses installs, works and uninstalls cleanly.

Each of the 7 combinations is installed with the shipped installer into its own project. For
each one: only the chosen adapters' files appear, doctor sees exactly those harnesses and their
hook commands run, changing roles.local.toml leaves git status unchanged, removing and
re-adding each adapter leaves git status unchanged, and uninstalling leaves only what you wrote.

HALLGOOSE_MATRIX picks combinations to also run every shared policy case through, with each
installed wrapper ("claude+codex", several separated by commas, or "all"). Kit CI runs one
combination per job: 7 combinations on Linux and Windows, 14 jobs.
"""

from __future__ import annotations

import itertools
import json
import os
import unittest
from pathlib import Path

from helpers import BASH, HARNESSES, KIT, InstalledProject, bash_first_env, git, tree

ADAPTER_DIRS = {"claude": ".claude", "codex": ".codex", "antigravity": ".agents"}
COMBOS = [c for n in (1, 2, 3) for c in itertools.combinations(HARNESSES, n)]


def combo_name(c) -> str:
    return "+".join(c)


def full_run(c) -> bool:
    want = os.environ.get("HALLGOOSE_MATRIX", "").strip()
    return want == "all" or combo_name(c) in [w.strip() for w in want.split(",") if w.strip()]


class MatrixBase(unittest.TestCase):
    def check(self, combo):
        p = InstalledProject(combo)
        self.addCleanup(p.close)
        root = Path(p.root)

        # Only the chosen adapters' files, and no adapter needs another's folder.
        for h, d in ADAPTER_DIRS.items():
            self.assertEqual((root / d).exists(), h in combo, f"{d} with {combo}")
        self.assertEqual((root / "CLAUDE.md").exists(), "claude" in combo)
        agents = (root / "AGENTS.md").read_text(encoding="utf-8")
        self.assertEqual([h for h in HARNESSES if f"<!-- hallgoose:{h} -->" in agents], list(combo))
        m = json.loads((root / ".hallgoose" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m["packages"], ["core", *combo])
        for rel, rec in m["files"].items():
            for h, d in ADAPTER_DIRS.items():
                if rel.startswith(d + "/"):
                    self.assertEqual(rec["owner"], h, rel)
        p.commit_all()

        # Every shared case through every installed wrapper (the CI job for this combination).
        if full_run(combo) and BASH:
            from test_adapters import wrapper_gate
            failures, checked = wrapper_gate(p, combo)
            self.assertEqual(failures, [], "\n".join(failures[:40]))
            for h in combo:
                self.assertGreater(checked[h], 380, f"{h} checked only {checked[h]} cases")
            self.assertEqual(p.status(), "")

        # doctor sees exactly these harnesses, and their installed hook commands run.
        d = p.bin("doctor", "--json", *(() if BASH else ("--no-hook-run",)), env=bash_first_env())
        report = json.loads(d.stdout)
        self.assertEqual(list(report["harnesses"]), list(combo))
        self.assertEqual(next(r for r in report["general"] if r["id"] == "install")["status"], "ok")
        for h in combo:
            rows = {r["id"]: r for r in report["harnesses"][h]}
            self.assertEqual(rows["installed"]["status"], "ok", h)
            if BASH:
                self.assertEqual(rows["wrapper"]["status"], "ok", f"{h}: {rows['wrapper']['detail']}")

        # Personal preferences never change git status.
        enabled = p.bin("orchestration", "enable")
        self.assertEqual(enabled.returncode, 0, enabled.stdout + enabled.stderr)
        p.commit_all("enable orchestration")
        changed = p.bin("set-roles", "architect=codex:test")
        self.assertEqual(changed.returncode, 0, changed.stdout + changed.stderr)
        self.assertEqual(p.status(), "")
        for h in combo:
            ext = "toml" if h == "codex" else "md"
            self.assertTrue((root / ADAPTER_DIRS[h] / "agents" / f"architect.{ext}").is_file())
        disabled = p.bin("orchestration", "disable")
        self.assertEqual(disabled.returncode, 0, disabled.stdout + disabled.stderr)
        p.commit_all("disable orchestration")
        local = root / ".hallgoose" / "roles.local.toml"
        local.write_text('[models]\nimplementer = "codex:gpt-6.2"\norchestrator = "antigravity:gemini-4-carbon"\n', encoding="utf-8")
        self.assertEqual(p.status(), "")
        self.assertEqual(p.bin("check", "config").returncode, 0)
        local.write_text('[models]\nimplementer = "claude:opus-5.5"\n', encoding="utf-8")
        self.assertEqual(p.status(), "")

        # Removing and re-adding each adapter changes nothing.
        for h in combo:
            r = p.bin("remove", h)
            self.assertEqual(r.returncode, 0, r.stdout)
            a = p.bin("add", h, "--from", str(KIT))
            self.assertEqual(a.returncode, 0, a.stdout + a.stderr)
            self.assertEqual(p.status(), "", h)

        # Uninstall leaves only what you wrote.
        local.unlink()
        u = p.bin("uninstall")
        self.assertEqual(u.returncode, 0, u.stdout)
        self.assertEqual(tree(p.root), p.before)
        self.assertEqual(git(p.root, "config", "--get", "core.hooksPath", check=False).stdout.strip(), "")


class EveryCombination(MatrixBase):
    """Every combination's lifecycle; the policy cases only for those HALLGOOSE_MATRIX names."""


def _make(combo):
    def test(self):
        self.check(combo)
    test.__doc__ = f"install, use and uninstall {combo_name(combo)}"
    return test


for _c in COMBOS:
    setattr(EveryCombination, f"test_{'_'.join(_c)}", _make(_c))


class Selected(MatrixBase):
    """Only the combinations HALLGOOSE_MATRIX names, each with the full policy-case run (one CI job)."""

    def test_selected(self):
        chosen = [c for c in COMBOS if full_run(c)]
        if not chosen:
            self.skipTest("HALLGOOSE_MATRIX names no combination")
        if not BASH:
            self.fail("the matrix job needs bash (Git Bash on Windows)")
        for c in chosen:
            with self.subTest(combo=combo_name(c)):
                self.check(c)


if __name__ == "__main__":
    unittest.main()
