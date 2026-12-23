"""H47 regressions:
1. Secret-scan assignment check skips benign same-line function calls name(...)
   while keeping backtick-quoted values, multi-match lines, trailing expressions,
   quoted args, and long digit-first args flagged in O(N) time.
2. Stop / subagent-stop checks remember assignment-only findings per session by
   full-line SHA-256 (block -> warning -> silent), while new/changed lines
   (including after char 160), other problems, corrupt records, pre-commit,
   and CI still block.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import unittest
from pathlib import Path

from helpers import BASH, Project, git
import test_adapters
from hallgoose import checks, harness as H, secrets


def _s(part_a: str, part_b: str) -> str:
    return part_a + part_b


class H47SecretAssignments(unittest.TestCase):
    def test_benign_function_calls_pass(self):
        lines = [
            "return { kind: 'chosen', idToken: standInIdToken(account, nonce) };",
            "const refreshToken = createRefreshToken();",
            "token: buildAccessToken(user.id, now),",
            "token = signAccessToken(hashOf(user), 3600);",
            "f({ idToken: standInIdToken(a) });",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(secrets.find_assignments([line]), [], line)

    def test_real_and_disguised_assignments_flagged(self):
        val = _s("hunter2", "hunter2")
        b64 = _s("aHVudGVy", "Mmh1bnRlcjI=")
        big_num = _s("8472910", "384721")
        flagged = [
            f'{"pass" + "word"}: "{val}"',
            f'{"pass" + "word"} = `{val}`',
            f'{"PASS" + "WORD"}={val}',
            f"""{"pass" + "word"}: 'standInIdToken(account)'""",
            f'{"pass" + "word"} = decodeSecret("{b64}");',
            f'{{ {"tok" + "en"}: standInIdToken(a), {"pass" + "word"}: "{val}" }}',
            f'{{ {"pass" + "word"}: "{val}", {"tok" + "en"}: standInIdToken(a) }}',
            f'{"tok" + "en"} = standInIdToken(a) || "{val}";',
            f'{"tok" + "en"} = standInIdToken(a) + {val}',
            f'{"tok" + "en"} = standInIdToken(a, {big_num})',
            f'{"tok" + "en"} = standInIdToken(',
        ]
        for line in flagged:
            with self.subTest(line=line):
                hits = secrets.find_assignments([line])
                self.assertEqual(len(hits), 1, f"expected flag for {line!r}")

    def test_redact_covers_backtick_and_existing_patterns(self):
        val = _s("hunter2", "hunter2")
        for line in (
            f'{"pass" + "word"}: "{val}"',
            f'{"pass" + "word"} = `{val}`',
            f'{"PASS" + "WORD"}={val}',
        ):
            with self.subTest(line=line):
                red = secrets.redact(line)
                self.assertNotIn(val, red)
                self.assertIn("[REDACTED]", red)

    def test_linear_time_on_long_lines(self):
        long_benign = f'{"tok" + "en"}: standInIdToken(' + ("a, " * 66_000) + "b);"
        long_unclosed = f'{"tok" + "en"} = standInIdToken(' + ("a, " * 66_000)
        long_repeated = (f'{"tok" + "en"}: standInIdToken(a), ' * 8_000) + "x"
        for label, line, want_count in (
            ("long-benign-200k", long_benign, 0),
            ("long-unclosed-200k", long_unclosed, 1),
            ("long-repeated-200k", long_repeated, 0),
        ):
            t0 = time.monotonic()
            hits = secrets.find_assignments([line])
            elapsed = time.monotonic() - t0
            with self.subTest(case=label):
                self.assertEqual(len(hits), want_count)
                self.assertLess(elapsed, 1.0, f"{label} took {elapsed:.2f}s")

    def test_assignment_records_hash_full_line_past_160_chars(self):
        val = _s("hunter2", "hunter2")
        prefix = f'{"pass" + "word"} = "{val}" ' + ("x" * 160)
        line_a = prefix + "TAIL_A"
        line_b = prefix + "TAIL_B"
        rec_a = secrets.find_assignment_records([line_a])
        rec_b = secrets.find_assignment_records([line_b])
        self.assertEqual(len(rec_a), 1)
        self.assertEqual(len(rec_b), 1)
        self.assertEqual(rec_a[0][1], rec_b[0][1])  # 160-char snippets match
        self.assertNotEqual(rec_a[0][0], rec_b[0][0])  # full-line SHA-256 differs
        self.assertEqual(rec_a[0][0], hashlib.sha256(line_a.encode("utf-8")).hexdigest())


@unittest.skipUnless(BASH, "bash is required to run the hook wrappers")
class H47StopAssignmentLifecycle(unittest.TestCase):
    def setUp(self):
        self.p = Project()
        self.addCleanup(self.p.close)
        for h in test_adapters.HARNESSES:
            test_adapters.install_adapter(self.p, h)
        git(self.p.root, "add", "-A")
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "chore: install adapters")
        self.p.bin("set-scope", "docs", "--branch")
        self.val = _s("hunter2", "hunter2")
        self.line1 = f'{"pass" + "word"} = "{self.val}"\n'

    def _stop(self, h: str, event: str = "stop", key: str = "sess1"):
        pl = {
            "cwd": self.p.root,
            "session_id": key,
            "conversationId": key,
            "workspacePaths": [self.p.root],
            "stop_hook_active": False,
            "executionNum": 1,
        }
        if event == "subagent-stop":
            pl["agent_id"] = key
        return test_adapters.call(self.p, h, event, pl)

    def _block_decision(self, h: str) -> str:
        return "continue" if h == "antigravity" else "block"

    def test_all_harnesses_block_warn_then_silent_and_record_hashes_only(self):
        self.p.write("docs/note.md", self.line1)
        for h in test_adapters.HARNESSES:
            events = ("stop", "subagent-stop") if h != "antigravity" else ("stop",)
            for event in events:
                key = f"life-{h}-{event}"
                with self.subTest(h=h, event=event):
                    # 1st stop: block with updated message
                    out1, proc1 = self._stop(h, event, key=key)
                    self.assertEqual(proc1.returncode, 0, out1)
                    self.assertEqual(out1.get("decision"), self._block_decision(h), out1)
                    self.assertIn("[REDACTED]", out1["reason"])
                    self.assertNotIn(self.val, out1["reason"])
                    self.assertNotIn("explain in your report", out1["reason"].lower())
                    self.assertIn("stop again", out1["reason"].lower())

                    # Record file exists next to attempt counter and stores only hashes, never line text
                    recs = list(Path(self.p.home).rglob(f"stop-{h}-{key}.assignments.json"))
                    self.assertEqual(len(recs), 1, recs)
                    raw_rec = recs[0].read_text(encoding="utf-8")
                    self.assertNotIn(self.val, raw_rec)
                    self.assertNotIn("pass" + "word", raw_rec)

                    # 2nd stop (unchanged): allow stop with one warning naming redacted finding + pre-commit/CI note
                    out2, proc2 = self._stop(h, event, key=key)
                    self.assertEqual(proc2.returncode, 0, out2)
                    self.assertEqual(list(out2), ["systemMessage"], out2)
                    msg2 = out2["systemMessage"]
                    self.assertIn("[REDACTED]", msg2)
                    self.assertNotIn(self.val, msg2)
                    self.assertIn("pre-commit", msg2.lower())
                    self.assertIn("ci", msg2.lower())

                    # 3rd and 4th stops (unchanged): silent
                    out3, proc3 = self._stop(h, event, key=key)
                    self.assertEqual((out3, proc3.returncode), ({}, 0))
                    out4, proc4 = self._stop(h, event, key=key)
                    self.assertEqual((out4, proc4.returncode), ({}, 0))

    def test_new_finding_and_change_after_160_chars_block_again(self):
        long_prefix = f'{"pass" + "word"} = "{self.val}" ' + ("x" * 165)
        self.p.write("docs/long.md", long_prefix + "V1\n")
        h, key = "claude", "sess-change"
        # Block -> warn -> silent
        out1, _ = self._stop(h, key=key)
        self.assertEqual(out1.get("decision"), "block", out1)
        out2, _ = self._stop(h, key=key)
        self.assertEqual(list(out2), ["systemMessage"], out2)
        out3, _ = self._stop(h, key=key)
        self.assertEqual(out3, {}, out3)

        # Change only after char 160 -> must block again
        self.p.write("docs/long.md", long_prefix + "V2\n")
        out4, _ = self._stop(h, key=key)
        self.assertEqual(out4.get("decision"), "block", out4)
        out5, _ = self._stop(h, key=key)
        self.assertEqual(list(out5), ["systemMessage"], out5)
        out6, _ = self._stop(h, key=key)
        self.assertEqual(out6, {}, out6)

        # Add a second finding -> must block again
        val2 = _s("secret9", "secret9")
        self.p.write("docs/long.md", long_prefix + "V2\n" + f'{"tok" + "en"} = "{val2}"\n')
        out7, _ = self._stop(h, key=key)
        self.assertEqual(out7.get("decision"), "block", out7)

    def test_known_finding_plus_private_key_blocks_to_cap(self):
        self.p.write("docs/note.md", self.line1)
        h, key = "claude", "sess-privkey"
        # Reach silent state for assignment finding
        self.assertEqual(self._stop(h, key=key)[0].get("decision"), "block")
        self.assertEqual(list(self._stop(h, key=key)[0]), ["systemMessage"])
        self.assertEqual(self._stop(h, key=key)[0], {})

        # Add a high-confidence private key -> must block up to MAX_ATTEMPTS - 1 then cap
        self.p.write("docs/note.md", self.line1 + "-----BEGIN RSA " + "PRIVATE KEY-----\n")
        blocks = 0
        while True:
            out, proc = self._stop(h, key=key)
            self.assertEqual(proc.returncode, 0)
            if out.get("decision") != "block":
                break
            blocks += 1
            self.assertLess(blocks, 20)
        self.assertEqual(blocks, test_adapters.H_MAX_BLOCKS)
        self.assertEqual(list(out), ["systemMessage"])
        self.assertIn("stop-attempt-cap", out["systemMessage"])

    def test_different_session_starts_fresh_and_corrupt_record_blocks(self):
        self.p.write("docs/note.md", self.line1)
        h = "codex"
        # Session A reaches silent
        self.assertEqual(self._stop(h, key="sessA")[0].get("decision"), "block")
        self.assertEqual(list(self._stop(h, key="sessA")[0]), ["systemMessage"])
        self.assertEqual(self._stop(h, key="sessA")[0], {})

        # Session B starts fresh -> blocks
        self.assertEqual(self._stop(h, key="sessB")[0].get("decision"), "block")

        # Corrupt Session A's record -> blocks again
        recs = list(Path(self.p.home).rglob(f"stop-{h}-sessA.assignments.json"))
        self.assertEqual(len(recs), 1)
        recs[0].write_text("{corrupt", encoding="utf-8")
        out_corrupt, proc_corrupt = self._stop(h, key="sessA")
        self.assertEqual(proc_corrupt.returncode, 0)
        self.assertEqual(out_corrupt.get("decision"), "block", out_corrupt)

    def test_pre_commit_and_ci_still_block_after_stop_goes_quiet(self):
        self.p.write("docs/note.md", self.line1)
        h, key = "claude", "sess-quiet-ci"
        # Stop check goes quiet
        self.assertEqual(self._stop(h, key=key)[0].get("decision"), "block")
        self.assertEqual(list(self._stop(h, key=key)[0]), ["systemMessage"])
        self.assertEqual(self._stop(h, key=key)[0], {})

        # Pre-commit must still block when staged
        git(self.p.root, "add", "docs/note.md")
        pc = self.p.bin("check", "pre-commit")
        self.assertEqual(pc.returncode, 1, pc.stdout + pc.stderr)
        self.assertIn("possible plaintext credential assignment", (pc.stdout + pc.stderr).lower())

        # CI must still block even if committed with --no-verify
        base_sha = git(self.p.root, "rev-parse", "HEAD").stdout.strip()
        git(self.p.root, "commit", "-q", "--no-verify", "-m", "docs: add test note")
        head_sha = git(self.p.root, "rev-parse", "HEAD").stdout.strip()
        ci = self.p.bin("check", "ci", "--base", base_sha, "--head", head_sha, "--branch", "work/docs")
        self.assertEqual(ci.returncode, 1, ci.stdout + ci.stderr)
        self.assertIn("possible plaintext credential assignment", (ci.stdout + ci.stderr).lower())


if __name__ == "__main__":
    unittest.main()
