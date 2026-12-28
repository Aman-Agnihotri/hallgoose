"""Local, read-only inventory. A canary requirement measures historical evidence only."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, canary, doctor, exchange, gitutil, install, policy, repo


class StatusError(Exception):
    def __init__(self, code, message, exit_code=2):
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


def inventory(args):
    anchor = Path(args.root or ".").resolve()
    if args.root == "" or not repo.git_dir(str(anchor)):
        raise StatusError("INVALID_ROOT", "Start at a Git worktree root or supply --root.")
    records = exchange.registrations(anchor)
    if not any(Path(r["worktree"]) == anchor and "prunable" not in r and "bare" not in r for r in records):
        raise StatusError("INVALID_ROOT", "The requested root is not an active worktree.")
    return anchor, records


def select(args, anchor, records):
    """Use an explicit root as a pin. Only an unpinned role searches siblings."""
    active = {Path(r["worktree"]): r for r in records if "prunable" not in r and "bare" not in r}
    if args.role and args.root is None:
        matches = []
        common = repo.git_common_dir(str(anchor))
        for path in active:
            if path.resolve() != path or repo.git_common_dir(str(path)) != common:
                continue
            marker = path / ".hallgoose/role-active.txt"
            if marker.is_file() and marker.read_text(encoding="utf-8").split()[:1] == [args.role]:
                matches.append(path)
        if not matches:
            raise StatusError("ROLE_NOT_FOUND", "No active worktree has that role.")
        if len(matches) > 1:
            raise StatusError("AMBIGUOUS_ROLE", "Several worktrees have that role. Pin one with --root.")
        anchor = matches[0]
    return anchor, active[anchor], sum("prunable" in r for r in records)


def model_for(root, state, packages, requested):
    installed = [h for h in install.HARNESSES if h in packages]
    if state.role:
        if "orchestration" not in packages:
            raise StatusError("ASSIGNMENT_INVALID", "Role present without orchestration. Run doctor.", 3)
        defaults, local, errors = policy.load_roles(root / ".hallgoose", root)
        if errors:
            raise StatusError("MODELS_INVALID", "Check roles.toml and roles.local.toml.", 3)
        choice = local.get(state.role, defaults.get(state.role, ""))
        harness, _, model = choice.partition(":")
        if requested and requested != harness:
            raise StatusError("HARNESS_MISMATCH", "The selected role uses a different harness or is off.")
        source = "worktree_local" if state.role in local else "project"
    else:
        harness = requested or (installed[0] if len(installed) == 1 else None)
        if requested and requested not in installed:
            raise StatusError("HARNESS_NOT_INSTALLED", "Select an installed harness.")
        model, source = None, None
    return {"harness": harness or None, "requested": model or None, "source": source, "observed": None}


def adapter_findings(root, harness, pol, state, issue):
    """Reuse doctor's local checks only. Never run its live probes."""
    caps = doctor.capabilities(str(root), harness)
    if not caps or any(not isinstance(caps.get(key), dict) for key in ("enforcement", "failure")):
        issue("CAPABILITIES_MISSING", "Check the adapter installation with doctor.", "review_install")
        return
    if harness == "claude":
        if doctor.claude_hooks(str(root))[0] == doctor.GAP:
            issue("CLAUDE_HOOKS", "Check Claude hook settings and folder trust with doctor.", "review_trust")
    elif harness == "codex":
        try:
            hooks, sandbox, extra = doctor.codex_checks(str(root), pol, state)
        except (AttributeError, TypeError) as exc:
            raise StatusError("CODEX_INVALID", "Check Codex configuration and hook entries.", 3) from exc
        if hooks.status == doctor.GAP:
            issue("CODEX_HOOKS", "Check Codex hook trust and settings with doctor.", "review_trust")
        if sandbox.status == doctor.GAP or any(row.status == doctor.GAP for row in extra):
            issue("CODEX_PROFILE", "Codex profile or sandbox needs attention. Run doctor.",
                  "review_profile" if pol.mode == "strict" else None)
    if caps["enforcement"].get("sandbox") == "not-available":
        issue("NO_SANDBOX", "This adapter has no sandbox available to Hallgoose.")
    if caps["failure"].get("unsupported_output") == "fails-open":
        issue("HOOK_OUTPUT", "Unsupported hook output can allow a tool call through.")


def inspect(args):
    if args.all and any(v is not None for v in (args.role, args.harness, args.require)):
        raise StatusError("INVALID_SELECTION", "Use --role, --harness and --require only for a single worktree.")
    if args.role is not None and args.role not in policy.ROLES:
        raise StatusError("INVALID_ROLE", "Choose one of " + ", ".join(policy.ROLES) + ".")
    if args.harness is not None and args.harness not in install.HARNESSES:
        raise StatusError("INVALID_HARNESS", "Choose one of " + ", ".join(install.HARNESSES) + ".")
    if args.cockpit is not None and not policy.CANARY_LABEL.fullmatch(args.cockpit):
        raise StatusError("INVALID_COCKPIT", "Use 1-32 lowercase letters, digits or hyphens. Start with a letter or digit.")
    if args.require is not None and (args.require != "canary" or not args.cockpit):
        raise StatusError("INVALID_REQUIREMENT", "Use --require canary with --cockpit NAME.")

    anchor, records = inventory(args)
    if args.all:
        return project(args, anchor, records)
    root, record, prunable = select(args, anchor, records)
    manifest = install.read_manifest(root)
    if not manifest:
        raise StatusError("NOT_INSTALLED", "No Hallgoose manifest at the selected root.", 3)
    row = inspect_row(args, root, record, manifest, prunable)
    satisfied = len(row["checks"]) == len(canary.KINDS) and all(c["evidence"] == "observed" for c in row["checks"])
    return {"selection": {"role": row["role"], "harness": row["model"]["harness"], "cockpit": args.cockpit},
            "worktrees": [row], "requirement": {"name": "canary", "satisfied": satisfied} if args.require else None}


def identity(root, record):
    revision = record.get("HEAD")
    return {"root": str(root), "root_id": canary.worktree_key(root),
            "revision": revision if revision and revision.strip("0") else None,
            "branch": record.get("branch", "").removeprefix("refs/heads/") or None,
            "detached": "detached" in record, "git_locked": "locked" in record}


def inspect_row(args, root, record, manifest, prunable=0):
    packages = manifest["packages"]
    pol = policy.load_policy(root / ".hallgoose")
    state = policy.load_state(root)
    if pol.errors or state.errors:
        raise StatusError("INVALID_STATE", "Check the policy, active role, scope and branch with doctor.", 3)
    if args.role and state.role != args.role:
        raise StatusError("ROLE_MISMATCH", "The requested role does not match this root.")
    model = model_for(root, state, packages, args.harness)
    harness = model["harness"]
    expected_lock = state.role is not None and state.role != "implementer"
    issues, checks = [], []

    def issue(code, message, action=None):
        issues.append({"code": code, "message": message, "next": action})

    assigned = packet = None
    areas = list(exchange.AREAS.get(state.role, ()))
    if state.role == "implementer":
        packet = exchange.packet_status(root, state)
        assigned = packet["status"] == "assigned"
        if assigned:
            areas.append("reports/" + state.packet)
        if state.locked:
            issue("IMPLEMENTER_LOCKED", "The implementer has no active scope.", "review_assignment")
        elif not assigned:
            reason = f"header mismatch on line {packet['line']}" if "line" in packet else packet["status"].replace("_", " ")
            issue("REPORT_LOCKED", f"Report access is locked. Packet {reason}.", "review_assignment")
    if pol.mode == "audit":
        issue("AUDIT_MODE", "Audit mode does not enforce all denials.")
    if pol.mode == "strict" and harness and harness != "codex":
        issue("STRICT_UNSUPPORTED", "Strict launch requires a verified Codex profile.", "review_model")
    if prunable:
        issue("PRUNABLE", f"Skipped {prunable} stale Git worktree registration(s).")

    if not harness:
        if state.role:
            issue("ROLE_DISABLED", "This role is disabled.", "review_model")
        elif args.require:
            raise StatusError("HARNESS_REQUIRED", "Choose a harness with --harness.")
        elif not any(h in packages for h in install.HARNESSES):
            issue("NO_ADAPTER", "Core only. No agent adapter installed.")
        else:
            issue("HARNESS_REQUIRED", "Use status --harness NAME in this worktree.", "select_harness")
    elif harness not in packages:
        issue("ADAPTER_MISSING", f"The {harness} adapter is not installed.", "review_install")
    else:
        adapter_findings(root, harness, pol, state, issue)
        if not args.cockpit:
            issue("COCKPIT_REQUIRED", "Choose a cockpit with --cockpit NAME.", "select_cockpit")
        else:
            checks = canary.observations(root, harness, args.cockpit)
            for kind, check in zip(canary.KINDS, checks, strict=True):
                evidence = check["evidence"]
                if evidence != "observed":
                    action = "inspect_evidence" if evidence == "unknown" else f"verify_{kind}"
                    issue(f"CANARY_{kind}_{evidence}".upper(), f"{kind} evidence is {evidence}.", action)

    next_action = next((i["next"] for i in issues if i["next"]), None)
    prompt = None
    if next_action in ("verify_write", "verify_shell"):
        prompt = canary.operation_prompt(next_action.removeprefix("verify_"), args.cockpit, str(root))
    return {**identity(root, record), "status": "installed", "version": manifest.get("hallgoose_version"),
            "mode": pol.mode, "role": state.role, "scope": state.scope, "scope_patterns": len(state.globs),
            "packet": state.packet, "packet_header": packet, "report_assigned": assigned, "exchange_areas": areas,
            "project_access": "locked" if state.locked else "scoped", "lock_expected": expected_lock,
            "model": model, "checks": checks, "issues": issues, "next": next_action, "prompt": prompt}


def registration(args, common, record):
    """A stale or foreign registration is inventory, never an inspection target."""
    root = Path(record["worktree"])
    base = identity(root, record)

    def skip(kind, code, message):
        return {**base, "status": kind, "issues": [{"code": code, "message": message, "next": None}]}

    if "bare" in record:
        return skip("bare", "BARE", "Bare repository. No working files.")
    if "prunable" in record:
        return skip("prunable", "PRUNABLE", "Git marks this registration prunable. Check its location.")
    try:
        if not root.is_dir():
            return skip("missing", "MISSING", "Worktree directory unavailable.")
        dotgit = root / ".git"
        gd = repo.git_dir(str(root))
        if (root.resolve() != root or dotgit.resolve() != dotgit or not gd
                or Path(repo.git_common_dir(str(root)) or ".") != Path(common)):
            return skip("external", "ROOT_MISMATCH", "Cannot confirm this path belongs to the selected clone.")
        if dotgit.is_file():
            # Two linked worktrees share a common directory. Check the reverse pointer too.
            gitdir = Path(gd).resolve()
            back = (gitdir / "gitdir").read_text(encoding="utf-8").rstrip("\r\n")
            if (gitdir / back).resolve() != dotgit:
                return skip("external", "ROOT_MISMATCH", "Git metadata points to a different worktree.")
        path = root / install.MANIFEST
        if path.resolve() != path:
            return skip("external", "MANIFEST_LINK", "The installation path traverses a link.")
        manifest = install.read_manifest(root)
        if not manifest:
            if (root / ".hallgoose/bin/hallgoose").exists():
                return skip("invalid", "MISSING_MANIFEST", "Hallgoose launcher found without a manifest.")
            return skip("uninstalled", "NOT_INSTALLED", "No installation here. Preview installation from a trusted kit.")
        version = manifest.get("hallgoose_version")
        packages = manifest["packages"]
        if (install._release(version, "installed")[:2] != install._release(__version__, "reader")[:2]
                or "core" not in packages or any(p not in install.PACKAGES for p in packages)):
            return {**skip("incompatible", "INCOMPATIBLE", "Inspect with a compatible Hallgoose kit."), "version": version}
        row = inspect_row(args, root, record, manifest)
        if row["role"]:
            row["exchange_root"] = str(exchange.directory(root))
        return row
    except StatusError as exc:
        return skip("invalid", exc.code, str(exc))
    except install.InstallError:
        return skip("invalid", "INVALID_MANIFEST", "Check the manifest and kit version.")
    except (OSError, ValueError, RuntimeError, TypeError, AttributeError):
        return skip("unreadable", "READ_FAILED", "Check this worktree's files and Git metadata.")


def project(args, anchor, records):
    common = repo.git_common_dir(str(anchor))
    if not common:
        raise StatusError("INVALID_ROOT", "Cannot identify the selected Git clone.", 3)
    rows = [registration(args, common, r) for r in records]
    rows.sort(key=lambda r: (r.get("packet") or "~", r.get("role") or "~", r["root"]))
    partial = any(r["status"] not in ("installed", "uninstalled", "prunable", "bare") for r in rows)
    versions = sorted({r["version"] for r in rows if "version" in r})
    implementers = [r for r in rows if r.get("role") == "implementer"]
    tip = implementers[0]["revision"] if len(implementers) == 1 and not partial else None
    for row in rows:
        if row.get("role") != "reviewer":
            continue
        if not tip or not row["revision"]:
            comparison = "unknown"
        elif row["revision"] == tip:
            comparison = "same"
        else:
            comparison = "different"
        row["implementation_tip"] = tip
        row["revision_comparison"] = comparison
        if comparison != "same":
            reason = ("Reviewer HEAD differs from the implementer." if comparison == "different"
                      else "No unique, verified implementer tip for comparison.")
            row["issues"].append({"code": "REVIEW_TARGET", "message": reason + " Confirm the review commit.",
                                  "next": "check_revision"})
            row["next"] = row["next"] or "check_revision"
    checks = [c for row in rows for c in row.get("checks", ())]
    summary = {"registered": len(rows), "installed": sum(r["status"] == "installed" for r in rows),
               "checks": len(checks), "observed": sum(c["evidence"] == "observed" for c in checks)}
    return {"inspection": "partial" if partial else "complete", "summary": summary,
            "selection": {"root": str(anchor), "cockpit": args.cockpit, "all": True},
            "versions": versions, "worktrees": rows, "requirement": None}


def safe(text):
    """Keep control sequences from local names out of the terminal."""
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in text)


def render(result, row):
    branch = "detached" if row["detached"] else row["branch"]
    revision = (row["revision"] or "unborn")[:12]
    access = row["project_access"] + (" (expected)" if row["lock_expected"] else "")
    print(safe(f"Hallgoose  {row['role'] or 'unassigned'}  |  {branch} @ {revision}"))
    print(safe(f"  Root          {row['root']}"))
    if result["selection"].get("all"):
        print(safe(f"  Revision      {row['revision'] or 'unborn'}"))
        print(f"  Kit           {row['version']}" + ("  |  Git administrative lock" if row["git_locked"] else ""))
        if row.get("implementation_tip"):
            print(safe(f"  Implementer   {row['implementation_tip']} ({row['revision_comparison']} commit)"))
    print(f"  Project       {access}  |  {row['mode']} mode")
    if row["scope"] or row["packet"]:
        print(safe(f"  Assignment    scope {row['scope'] or '-'}  |  packet {row['packet'] or '-'}"))
    if row.get("exchange_root"):
        print(safe(f"  Exchange root {row['exchange_root']}"))
        if row["packet"]:
            print(f"  Packet file   packets/{row['packet']}.md")
    if row["exchange_areas"]:
        print("  Exchange      " + ", ".join(row["exchange_areas"]))
    if row["packet_header"] and row["packet_header"]["status"] == "mismatch":
        print("  Expected packet header")
        print(f"    id: {row['packet']}\n    scope: {row['scope']}\n    implementer: {row['branch']}")
    m = row["model"]
    if m["requested"]:
        source = "local override" if m["source"] == "worktree_local" else "project default"
        print(safe(f"  Next launch   {m['harness']}:{m['requested']} ({source})"))
    if row["checks"]:
        print(f"  Canary        {m['harness']} / {result['selection']['cockpit']}")
        for c in row["checks"]:
            detail = c["time"] or ""
            if c["evidence"] != "observed":
                detail = f"{c['reason'].replace('_', ' ')} {detail}".strip()
            print(f"    {c['code'].removeprefix('canary.'):8} {c['evidence']:9} {detail}")
        print("  Receipts record past hook denials. Cockpit labels are user supplied.")
    for item in row["issues"]:
        if not item["code"].startswith("CANARY_"):
            print("  - " + item["message"])
    action = row["next"]
    if row["prompt"]:
        print(f"\nNext, send this to {m['harness']} in {result['selection']['cockpit']} at the root above.\n")
        print(row["prompt"])
    elif action == "inspect_evidence":
        print("  Inspect the hook and saved receipts before repeating the canary.")


def failure(code, message):
    return {"schema_version": 1, "operation": "status", "changed": False,
            "inspection": "incomplete", "error": {"code": code, "message": message}}


def snapshot(args):
    try:
        result = {"schema_version": 1, "operation": "status", "changed": False,
                  "inspection": "complete", **inspect(args),
                  "inspected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    except StatusError as exc:
        result = failure(exc.code, str(exc))
        code = exc.exit_code
    except (OSError, ValueError, RuntimeError, install.InstallError, gitutil.GitError):
        result = failure("READ_FAILED", "Cannot read the Git or Hallgoose state. Run doctor.")
        code = 3
    else:
        code = 3 if result["inspection"] == "partial" else 0
        if args.require and not result["requirement"]["satisfied"]:
            code = 1
    return result, code


def run(args):
    if args.all and not args.json:
        from . import dashboard
        return dashboard.run(args)
    result, code = snapshot(args)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    elif "error" in result:
        print("ERROR: " + result["error"]["message"])
    else:
        render(result, result["worktrees"][0])
    return code
