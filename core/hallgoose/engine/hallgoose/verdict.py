"""The engine's verdict: what every decision returns."""

from __future__ import annotations

from dataclasses import dataclass, field

HONK = "HONK."

# Categories decide how a verdict behaves in audit mode: only RELAXABLE ones are relaxed.
SCOPE = "scope"            # project files vs the active scope, locked worktrees
BRANCH = "branch"          # agents commit only on the work/<scope> branch of the active scope
MCP = "mcp"                # MCP tool policy
GUARD = "guard"            # guard files (engine, hooks, checks, CI)
POLICY = "policy"          # scopes, deny list, MCP policy, config, CODEOWNERS
SECRET = "secret"          # secret files and secret material
HUMAN_ONLY = "human-only"  # actions only people take (deny-commands.txt)
EVASION = "evasion"        # commands that hide the real action from analysis
OUTSIDE = "outside"        # writes outside the repository
SUBAGENT = "subagent"      # subagent creation and invocation
INTERNAL = "internal"      # engine or policy errors (always fail closed)


@dataclass
class Verdict:
    decision: str                 # "allow" or "deny"
    rule: str = ""
    reason: str = ""
    category: str = ""
    policy: str = ""              # the policy file (or "engine") the rule comes from
    paths: list[str] = field(default_factory=list)
    audit: str = ""               # "would-deny" when audit mode let a deny through

    @property
    def denied(self) -> bool:
        return self.decision == "deny"

    def to_json(self) -> dict:
        out = {"decision": self.decision, "rule": self.rule, "reason": self.reason}
        if self.category:
            out["category"] = self.category
        if self.policy:
            out["policy"] = self.policy
        if self.paths:
            out["paths"] = self.paths
        if self.audit:
            out["audit"] = self.audit
        return out


def allow(**kw) -> Verdict:
    return Verdict("allow", **kw)


def deny(rule: str, message: str, category: str, policy: str = "engine", paths=None) -> Verdict:
    msg = message.strip()
    if not msg.startswith(HONK):
        msg = f"{HONK} {msg}"
    return Verdict("deny", rule=rule, reason=msg, category=category, policy=policy,
                   paths=list(paths or []))


# Denials audit mode may log and let through. Everything else is mandatory in every mode.
RELAXABLE = {SCOPE, MCP}


def strongest(verdicts) -> "Verdict | None":
    """The deny to report when several apply: any mandatory deny beats a relaxable one,
    so audit mode can only relax a call after every mandatory protection was checked."""
    denies = [v for v in verdicts if v is not None and v.denied]
    for v in denies:
        if v.category not in RELAXABLE:
            return v
    return denies[0] if denies else None


class Denied(Exception):
    """Raised inside analysis to stop at the first deny."""

    def __init__(self, verdict: Verdict):
        super().__init__(verdict.reason)
        self.verdict = verdict
