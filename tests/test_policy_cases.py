"""Phase 1 gate: every shared case passes, and explain gives the same verdict for each."""

import json
import unittest
from pathlib import Path

from helpers import CORE, Project
from hallgoose import selftest

CASES = CORE / "hallgoose" / "tests" / "policy-cases.tsv"


class SelftestCommand(unittest.TestCase):
    def setUp(self):
        self.p = Project(git_init=False)
        self.addCleanup(self.p.close)
        self.cases = Path(self.p.tmp) / "sample.tsv"

    def test_brace_in_temp_path_stops_before_first_case(self):
        self.cases.write_text("first\tstandard\tdocs\twrite\tREADME.md\tallow\t-\n", encoding="utf-8")
        for brace in "{}":
            with self.subTest(brace=brace):
                folder = self.cases.parent / ("temp" + brace)
                folder.mkdir()
                env = dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(folder))
                p = self.p.bin("selftest", "--cases", str(self.cases), env=env)
                self.assertNotEqual(p.returncode, 0, p.stdout)
                output = p.stdout + p.stderr
                for part in (str(folder), "TMPDIR", "TEMP", "TMP ", "plain folder"):
                    self.assertIn(part, output)
                self.assertNotIn("ok: first", output)
                self.assertNotIn("[first]", output)
                self.assertNotIn("passed", output)

    def test_failure_labels_the_engine_answer(self):
        self.cases.write_text("sample\tstandard\tdocs\tshell\tgit status\tdeny\t-\n", encoding="utf-8")
        p = self.p.bin("selftest", "--cases", str(self.cases), "--quiet")
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn("[sample]", p.stdout)
        self.assertIn("engine's answer to a test command", p.stdout)


class PolicyCases(unittest.TestCase):
    def test_every_case_passes_in_process_and_through_explain(self):
        n, failures = selftest.run_cases(CASES, CORE / "hallgoose", quiet=True)
        self.assertGreaterEqual(n, 300)
        self.assertEqual(failures, [], "\n".join(failures))

    def test_case_ids_are_unique(self):
        ids = [c.id for c in selftest.load_cases(CASES)]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        self.assertEqual(dupes, [])

    def test_every_deny_rule_in_the_default_list_has_a_case(self):
        from hallgoose.policy import load_policy
        rules = {r.id for r in load_policy(CORE / "hallgoose").deny_rules}
        covered = {c.rule for c in selftest.load_cases(CASES)}
        self.assertEqual(sorted(rules - covered), [])

    def test_cases_through_the_cli(self):
        """Every case end to end: JSON in on stdin, verdict JSON out, through the installed bin/hallgoose."""
        cases = selftest.load_cases(CASES)
        p = Project(git_init=False)
        self.addCleanup(p.close)
        fx_scopes = {"docs": "docs/**\nREADME.md\n"}
        seen = 0
        for c in cases:
            with self.subTest(case=c.id, line=c.line):
                p.set_mode(c.mode)
                active = p.hg / "scope-active.txt"
                if c.scope == "-":
                    active.unlink(missing_ok=True)
                else:
                    body = fx_scopes.get(c.scope) or (p.hg / "scopes" / f"{c.scope}.txt").read_text(encoding="utf-8")
                    active.write_text(f"# hallgoose scope: {c.scope}\n{body}", encoding="utf-8")
                # Like the selftest fixture: HEAD is on the work branch of the active scope.
                p.write(".git/HEAD", f"ref: refs/heads/{'main' if c.scope == '-' else 'work/' + c.scope}\n")
                req = selftest.make_request(c, p.root)
                v = p.guard(req)
                self.assertEqual(v["decision"], c.expect, json.dumps(v))
                if c.rule != "-":
                    self.assertEqual(v["rule"], c.rule)
                seen += 1
        self.assertEqual(seen, len(cases))

if __name__ == "__main__":
    unittest.main()
