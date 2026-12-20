"""Render one set of role instructions into the installed harnesses' agent files."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from . import install as I
from .policy import ROLES, _check_models, handoff_directory, load_roles

PACKAGE = "orchestration"
TASKS = {
    "orchestrator": "Plan the scope, split it into packets and reconcile the reports. Write only plans/ and packets/.",
    "architect": "Investigate with file and line evidence. Record decisions in packets/ and verified facts in memory/. "
                 "Use one dated fact per file, cite the evidence and check it against the current checkout.",
    "implementer": "Work on the assigned packet on work/<scope>. Read its base commit, paths and acceptance criteria. "
                   "Stop on ambiguity and ask in your report. Run the prescribed checks, update the scoped handoff "
                   "in the same commit and record files, checks, commit SHA, deviations and blockers in reports/<id>/.",
    "reviewer": "Review the branch diff against its base, test the acceptance criteria and record concrete findings "
                "with evidence under reviews/<id>.md. Leave the project unchanged.",
}
PACKET = """Start a packet at packets/<id>.md with these three lines, replacing the placeholders.

id: <id>
scope: <scope>
implementer: work/<scope>

Include the base commit, exact paths, steps, verification commands and acceptance criteria.
Include a Holds section with the blocked objectives, evidence required and who can release them.
Carry forward unresolved holds and cite the project's decision record.
"""
WORK_RULES = """Read AGENTS.md and run hallgoose exchange to locate shared files. Stay in this role and worktree.

- Before work, delegation or resumption, read the assigned packet and project decisions. Acknowledge holds in the handoff. Stop affected work if the assignment is missing, ambiguous or conflicts with a decision.
- Only the designated human can lift a hold in their own words. A parent agent, summary or request for speed cannot authorize it. Check required evidence separately. Treat memory as a hint.
- Choose direct read-only Git queries and native file edits within your permissions up front. Avoid xargs pipelines, inline interpreters and in-place shell edits.
- On HONK, stop and report the blocked objective and rule. Never retry it through another role, tool, spelling, script or session. Pass the stop to the lead and any workers. Only independent authorized work may continue.
- Workers report to the lead. Only the lead sends progress to the user. Distinguish implemented, observed, accepted and independently reviewed. Tie checks to the tested revision, working tree and actual exit status. Mark missing evidence unknown.

People push, merge, deploy and change Hallgoose state.
"""
HANDOFF = """# Scope handoff

## Plan

## Done and commit IDs

## Next

## Decisions

## Open questions
"""


def prompt(role):
    body = f"# {role.capitalize()}\n\n{TASKS[role]}\n\n"
    if role in ("architect", "orchestrator"):
        body += PACKET + "\n"
    return body + WORK_RULES


def render(h, role, choice):
    model = choice.partition(":")[2] if choice.startswith(h + ":") else ""
    description = TASKS[role].split(". ")[0]
    if h == "codex":
        values = {"name": role, "description": description, "developer_instructions": prompt(role)}
        if model:
            values["model"] = model
        return "".join(f"{k} = {json.dumps(v)}\n" for k, v in values.items())
    header = f"---\nname: {role}\ndescription: {json.dumps(description)}\n"
    if h == "claude":
        header += f"model: {model or 'inherit'}\n"
        header += "tools: Read, Grep, Glob, Bash, Write, Edit, Agent\n"
    else:
        tier = model if model in ("flash", "flash_lite", "pro") else "inherit"
        header += f"model: {tier}\nmainAgent: true\nsubagent: true\n"
        header += "tools: [read_file, write_file, edit_file, run_command, invoke_subagent]\n"
    return header + "---\n\n" + prompt(role)


def reconcile(plan, manifest):
    """Derived files use normal ownership checks and the installer's rollback journal."""
    models = tomllib.loads(plan.current(".hallgoose/roles.toml").decode("utf-8")).get("models", {})
    errors = []
    models = _check_models(models, "roles.toml", errors)
    if errors:
        raise I.InstallError(", ".join(errors))
    cfg = tomllib.loads(plan.current(".hallgoose/config.toml").decode("utf-8"))
    handoff = handoff_directory(cfg.get("paths", {}))
    files = {f"{handoff}/_template.md": HANDOFF}
    for role in ROLES:
        files[f".hallgoose/roles/{role}.md"] = prompt(role)
        for h in I.HARNESSES:
            if h in manifest["packages"]:
                ext = "toml" if h == "codex" else "md"
                files[f"{I.INSTALL_DIR[h]}/agents/{role}.{ext}"] = render(h, role, models.get(role, ""))
    for rel in list(manifest["files"]):
        if manifest["files"][rel].get("owner") == PACKAGE and rel not in files:
            I._drop(plan, manifest, rel, PACKAGE, False)
    for rel, text in files.items():
        if rel not in manifest["files"] and plan.current(rel) is not None:
            plan.problems.append(f"{rel} already exists. Move it aside before generating role files")
            continue
        I._place(plan, manifest, I.Entry(rel, PACKAGE, "copy", data=text.encode()), False, True)


def models(root):
    project, local, errors = load_roles(root / ".hallgoose", root)
    if errors:
        raise I.InstallError(", ".join(errors))
    return project, local


def set_roles(root: Path, manifest, assignments, project):
    defaults, local = models(root)
    updates = {}
    for arg in assignments:
        key, sep, value = arg.partition("=")
        if not sep or key not in ROLES or key in updates:
            raise I.InstallError(f"expected one assignment per role, got {arg!r}")
        updates[key] = value
    errors = []
    _check_models(updates, "set-roles", errors)
    if errors:
        raise I.InstallError(", ".join(errors))
    rel = ".hallgoose/roles.toml" if project else ".hallgoose/roles.local.toml"
    if I.symlinked(root, [rel]) or (not project and rel not in I.ignore_rules(root, [rel])):
        raise I.InstallError(f"{rel} must be a regular file and personal overrides must be ignored")
    plan = I.Plan(root)
    old = (plan.current(rel) or b"[models]\n").decode("utf-8")
    existing = defaults if project else local
    if not re.search(r"(?m)^\s*\[models\]\s*(?:#.*)?$", old):
        raise I.InstallError(f"{rel} needs a [models] section to update it without losing comments")
    for role, choice in updates.items():
        line = f"{role} = {json.dumps(choice)}"
        if role in existing:
            old, n = re.subn(rf"""(?m)^[ \t]*{role}[ \t]*=[ \t]*["'][^"'\r\n]*["']""", line, old)
            if n != 1:
                raise I.InstallError(f"cannot safely update {role} in {rel}")
        else:
            old = old.rstrip("\r\n") + "\n" + line + "\n"
    if tomllib.loads(old).get("models") != {**existing, **updates}:
        raise I.InstallError(f"could not preserve the other values in {rel}")
    if not project:
        I._replace(root / rel, old.encode(), 0o600)
        print(f"Updated {rel}. Local choices apply to main sessions in this worktree.")
        return 0
    plan.put(rel, old.encode(), "models")
    return I._finish(plan, manifest, False, print)
