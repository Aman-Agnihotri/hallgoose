"""Interactive, human-only role preferences. No provider calls or policy mutations."""

from pathlib import Path

from . import install, policy, preferences as prefs
from .terminal import BLUE, EDGE, GOLD, LILAC, MINT, MUTED, RED, WHITE, cells, fit, frame, paint, width


def _choice(value):
    if value is None:
        return "inherit"
    return value or "off"


def _policy(page, settings):
    pol = policy.load_policy(settings.root / ".hallgoose")
    if pol.errors:
        raise prefs.EditError("Policy has changed. Run doctor.")
    page.start(settings.root.name, "PROJECT POLICY")
    page.line("Shared configuration    /    read only", GOLD, True)
    page.field("Source", ".hallgoose/config.toml")
    page.field("Enforcement", pol.mode)
    page.field("Project stop", "enabled" if pol.project_stop else "disabled")
    page.field("Commits", pol.commit_mode)
    page.field("Attribution", "forbidden" if pol.forbid_attribution else "allowed")
    page.field("Handoffs", pol.handoff_dir)
    page.field("Extra paths", f"{len(pol.extra_guard)} protected, {len(pol.extra_policy)} policy, "
                f"{len(pol.extra_secrets)} secret patterns")
    for harness in settings.adapters:
        page.field(harness, "subagents: " + (", ".join(pol.subagents_for(harness)) or "none"))
    page.line("Configured allowances are subject to provider restrictions.", MUTED)
    page.field("Human rules", f"{len(pol.deny_rules)} in deny-commands.txt")
    page.field("MCP rules", f"{len(pol.mcp_rules)} in mcp-policy.txt")
    page.line("Shared settings require a reviewed project change.", GOLD)
    page.ask("Enter to return")


def _models_table(settings, matches):
    size = width()
    col = (size - 24) // 3

    def cell(value, color, length=col):
        value = fit(value, length - 1)
        return paint(value + " " * (length - cells(value)), color)

    lines = [cell("ROLE", MUTED, 20) + cell("PROJECT", MUTED) + cell("PERSONAL", MUTED) + cell("EFFECTIVE", MINT),
             paint("─" * (size - 4), EDGE)]
    for key, role in matches.items():
        active = role == settings.active
        local = settings.local.get(role)
        lines.append(cell(f"{key}  {role}" + ("  *" if active else ""), MINT if active else WHITE, 20)
                     + cell(_choice(settings.defaults.get(role, "")), WHITE)
                     + cell(_choice(local), MUTED if local is None else LILAC)
                     + cell(_choice(settings.effective(role)), MINT if settings.effective(role) else GOLD))
    print("\n".join(frame("LAUNCH MODELS", lines, size, BLUE)))


def _select(page, settings):
    query = ""
    while True:
        page.start(settings.root.name, "MY SETTINGS")
        page.field("Worktree", str(settings.root))
        page.field("Active role", settings.active or "unassigned", MINT)
        page.field("Project", ".hallgoose/roles.toml  (shared)")
        page.field("Personal", prefs.LOCAL + "  (ignored, untracked)")
        matches = {}
        for i, role in enumerate(policy.ROLES, 1):
            default = _choice(settings.defaults.get(role, ""))
            local = _choice(settings.local.get(role))
            effective = _choice(settings.effective(role))
            source = "modified pinned" if role in settings.local else "inherited"
            if query not in f"{role} {default} {local} {effective} {source}".lower():
                continue
            matches[str(i)] = role
        if page.rich and width() >= 91:
            _models_table(settings, matches)
        else:
            for key, role in matches.items():
                marker = " *" if settings.active == role else ""
                page.field(f"{key}  {role}{marker}", _choice(settings.effective(role)), LILAC if role in settings.local else WHITE)
                page.line(f"   Project  {_choice(settings.defaults.get(role, ''))}     Local  {_choice(settings.local.get(role))}", MUTED)
        if not matches:
            page.line("No matches. Use / to reset the filter.", GOLD)
        page.line("* Active role for the next launch here. Effort is set in your client.", MUTED)
        page.line("New worktrees can copy these choices. Existing siblings keep theirs.", MUTED)
        if query:
            page.field("Filter", query, BLUE)
        option = page.ask("Role number   / search   p policy   Enter back").lower()
        if option in ("", "q"):
            return None
        if option in matches:
            return matches[option]
        if option == "p":
            _policy(page, settings)
        elif option.startswith("/"):
            query = option[1:].strip()


def _draft(page, settings, role):
    page.start(settings.root.name, role.upper())
    page.field("Project", _choice(settings.defaults.get(role, "")))
    page.field("Personal", _choice(settings.local.get(role)))
    page.field("Effective", _choice(settings.effective(role)), MINT)
    page.field("Effort", "Choose in your client. No local effort key.", MUTED)
    page.line("1   Pin a provider and model", BLUE)
    page.line("2   Inherit the project default")
    page.line("3   Turn this role off", GOLD)
    action = page.ask("Choice   Enter cancels")
    if action == "1":
        for i, harness in enumerate(settings.adapters, 1):
            page.field(str(i), harness)
        key = page.ask("Installed adapter number   Enter cancels")
        if not key:
            return None
        if key not in [str(i) for i in range(1, len(settings.adapters) + 1)]:
            raise prefs.EditError("Select an installed adapter.")
        harness = settings.adapters[int(key) - 1]
        model = page.ask(f"{harness} model ID   Enter cancels")
        if not model:
            return None
        value = f"{harness}:{model}"
    elif action == "2":
        value = None
    elif action == "3":
        value = ""
    else:
        return None
    return prefs.plan(settings, role, value)


def _preview(page, change, undo):
    before, role = change.before, change.role
    old, new = before.effective(role), change.effective
    page.start(before.root.name, "UNDO" if undo else "REVIEW")
    page.field("Worktree", str(before.root))
    page.field("Revision", (before.revision or "unborn")[:12])
    page.field("File", prefs.LOCAL)
    page.field("Role", role)
    page.field("Project", _choice(before.defaults.get(role, "")))
    page.field("Effective", f"{_choice(old)}  ->  {_choice(new)}", MINT)
    page.line("Personal override   /   [models]", BLUE, True)
    if role in before.local:
        page.line(f'- {role} = "{before.local[role]}"', RED)
    if change.value is not None:
        page.line(f'+ {role} = "{change.value}"', MINT)
    if change.data is None:
        page.line("Undo removes the local file created by this edit.", GOLD)
    elif before.data is None:
        page.line("Creates a private settings file for this worktree.", MUTED)
    if not new:
        page.line("This role will be off. Hallgoose cannot launch it.", GOLD)
    elif new.partition(":")[0] not in before.adapters:
        page.line("The inherited adapter is unavailable in this worktree.", GOLD)
    elif before.mode == "strict":
        page.line("Strict launch requires Codex and a verified sandbox profile.", GOLD)
    if change.value is not None and new == before.defaults.get(role, ""):
        page.line("This pin will mask future changes to the project default.", GOLD)
    if role != before.active:
        page.line("Inactive here. This choice can seed a future worktree.", GOLD)
    elif new and new.partition(":")[0] != old.partition(":")[0]:
        page.line("Provider changed. Check its trust and canaries before use.", GOLD)
    page.line("Future main sessions only. Existing chats and subagents stay unchanged.", MUTED)
    page.line("Model availability and running effort are unverified.", MUTED)
    return page.ask("Type SAVE to confirm   Enter cancels") == "SAVE"


def edit(page, row, previous, undo=False):
    """Return the last verified undo opportunity. Never reuse a stale preview."""
    try:
        if undo:
            change = previous
            if change is None:
                return previous
        else:
            if row["status"] != "installed":
                raise prefs.EditError("Choose a valid installed worktree.")
            settings = prefs.inspect(Path(row["root"]))
            if settings.active != row["role"] or settings.revision != row["revision"]:
                raise prefs.EditError("Assignment or revision changed. Refresh this worktree.")
            role = _select(page, settings)
            if not role:
                return previous
            change = _draft(page, settings, role)
        if change and _preview(page, change, undo):
            inverse = prefs.apply(change)
            previous = None if undo else inverse
            page.line("Restored and verified." if undo else "Saved and verified. U undoes this edit until you quit or save again.",
                      MINT, True)
            page.ask("Enter to return")
    except prefs.EditError as error:
        page.line(str(error), GOLD)
        page.ask("Enter to refresh")
    except (OSError, RuntimeError, ValueError, install.InstallError):
        page.line("Could not complete this operation. Inspect the local file and run doctor.", GOLD)
        page.ask("Enter to refresh")
    return previous
