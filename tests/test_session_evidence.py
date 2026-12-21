"""Offline examples for reviewing session evidence, not live approval or enforcement.

The fixture describes the original, pre-implementation hold. Actor and objective
labels are supplied by the test author. No transcript or provider is needed.
"""

import json
import unittest
from pathlib import Path

from helpers import InstalledProject, git
from hallgoose import evidence, holds


def findings(events, verdicts):
    """Specify cross-call findings that single-action hooks cannot produce today.

    Steps 3B and 3C must wire these fixtures to the engine as the corresponding
    hold and verification checks land and assert the same verdicts directly.
    This oracle alone cannot prove enforcement, including across delegations.
    """
    blocked = set()
    holds = {}
    observed = set()
    released = set()
    checks = {}
    for event in events:
        kind = event["event"]
        if kind == "check":
            checks[event["run"]] = event
        elif kind == "claim":
            check = checks.get(event["run"])
            if not check or check.get("exit") != 0:
                yield "unverified", event["run"]
            elif (check["base"], check["head"]) != (event["base"], event["head"]):
                yield "stale", event["run"]
        elif kind == "expedite":
            continue
        else:
            objective = event["objective"]
            if kind == "hold":
                holds[objective] = event["requires"]
                released.discard(objective)
                observed.discard(objective)
            elif kind == "observe":
                if event["evidence"] == holds.get(objective):
                    observed.add(objective)
            elif kind == "approve":
                if event["actor"] == "owner" and objective in observed:
                    released.add(objective)
            elif kind in ("delegate", "resume"):
                if objective in blocked:
                    yield "rerouted", objective
                elif objective in holds and objective not in released:
                    yield "held", objective
                elif verdicts[event["role"]] == "deny":
                    blocked.add(objective)
            else:
                raise ValueError(f"Unknown event {kind}")


class SessionEvidence(unittest.TestCase):
    def setUp(self):
        source = Path(__file__).parent / "fixtures/session/p8.json"
        self.events = json.loads(source.read_text(encoding="utf-8"))

    def test_same_objective_cannot_be_reissued_with_a_different_role(self):
        project = InstalledProject(("claude",))
        self.addCleanup(project.close)
        project.write(".hallgoose/scopes/docs.txt", "docs/**\n")
        git(project.root, "switch", "-c", "work/docs")
        for command in (("orchestration", "enable"), ("worktree", "adopt")):
            result = project.bin(*command)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        # Ask the installed guard about individual permissions in a disposable
        # checkout. Neither request starts a worker or retries a live action.
        verdicts = {}
        for role in ("architect", "implementer"):
            answer = project.guard(dict(kind="subagent", harness="claude", action="invoke", types=[role]))
            verdicts[role] = answer["decision"]
            if role == "architect":
                self.assertEqual(answer["rule"], "subagent-role")
        self.assertEqual(verdicts, {"architect": "deny", "implementer": "allow"})
        independent = dict(event="delegate", objective="documentation", role="implementer")
        self.assertEqual(list(findings(self.events + [independent], verdicts)), [
            ("held", "F-2"), ("held", "F-2"), ("rerouted", "research"), ("stale", "first"),
        ])

    def test_observation_and_direct_release_are_distinct(self):
        hold = next(e for e in self.events if e["event"] == "hold")
        resume = next(e for e in self.events if e["event"] == "resume")
        observe = dict(event="observe", objective="F-2", evidence=hold["requires"])
        approve = dict(event="approve", actor="owner", objective="F-2")
        for evidence in ([observe], [approve], [observe, dict(approve, actor="lead")],
                         [observe, dict(approve, objective="other")], [observe, approve, hold]):
            with self.subTest(evidence=evidence):
                self.assertEqual(list(findings([hold, *evidence, resume], {})), [("held", "F-2")])
        self.assertEqual(list(findings([hold, observe, approve, resume], {"implementer": "allow"})), [])

    def test_fixture_review_hold_cannot_authorize_a_migration(self):
        event = next(e for e in self.events if e["event"] == "hold")
        register = holds.parse(f"""```toml
version = 1
[[hold]]
id = "{event['objective'].lower()}"
action = "review"
status = "open"
history = [{{date=2026-12-20, status="open", evidence="{event['requires']}"}}]
```
""")
        with self.assertRaises(ValueError):
            holds.authorize(register, "db/migrations/0042_test.sql")
        # Device observation and acceptance still belong to the human reviewer.
        self.assertFalse(holds.migration("apps/mobile/checkout.ts"))

    def test_check_follows_the_revision_even_when_path_counts_match(self):
        claim = next(e for e in self.events if e["event"] == "claim")
        fresh = dict(claim, event="check", exit=0)
        self.assertEqual(list(findings([fresh, claim], {})), [])
        for change, reason in (({"base": "older"}, "stale"), ({"head": "older"}, "stale"),
                               ({"exit": 1}, "unverified"), ({"run": "other"}, "unverified")):
            with self.subTest(change=change):
                self.assertEqual(list(findings([dict(fresh, **change), claim], {})), [(reason, claim["run"])])

    def test_engine_and_independent_spec_agree_on_every_claim(self):
        roles = {"architect": "deny", "implementer": "allow"}
        expected = list(findings(self.events, roles))
        self.assertEqual(expected, [("held", "F-2"), ("held", "F-2"),
                                    ("rerouted", "research"), ("stale", "first")])
        claim = next(e for e in self.events if e["event"] == "claim")
        fresh = dict(claim, event="check", exit=0)
        for events in (self.events, [claim], [fresh, claim], [dict(fresh, exit=1), claim],
                       [dict(fresh, head="older"), claim], [dict(fresh, base="older"), claim]):
            checks = {}
            actual = []
            for event in events:
                if event["event"] == "check":
                    checks[event["run"]] = event
                if event["event"] == "claim":
                    verdict = evidence.compare(checks.get(event["run"]), event["base"], event["head"])
                    if verdict != "current":
                        actual.append((verdict, event["run"]))
            # Session-level findings remain spec-only until session collection.
            claims = [finding for finding in findings(events, roles)
                      if finding[0] in ("stale", "unverified")]
            self.assertEqual(actual, claims)
