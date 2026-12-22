"""Responsive, keyboard-driven view of a status snapshot."""

from pathlib import Path

from .terminal import BLUE, EDGE, GOLD, INK, LILAC, MINT, MUTED, WHITE
from .terminal import bar, cells, fit, frame, paint, row


def _card(item, number, selected, anchor, width):
    size = width - 4
    accent = MINT if selected else EDGE
    title = ("→ " if selected else "") + f"{number}  {(item.get('role') or 'unassigned').upper()}"
    if item["root"] == anchor:
        title += "  /  ROOT"
    if item["status"] != "installed":
        return ("→ " if selected else "") + f"{number}  {item['status'].upper()}", [
            paint(fit(item["root"], size), WHITE), paint(fit(item["issues"][0]["message"], size), GOLD)
        ], GOLD if not selected else accent

    def field(label, value, color=WHITE):
        return paint(f"{label:10}", MUTED) + paint(fit(value, size - 10), color)

    model = item["model"]
    branch = "detached" if item["detached"] else item["branch"] or "-"
    tip = (item["revision"] or "unborn")[:8]
    name = Path(item["root"]).name
    mode = item["mode"]
    lines = [row(paint(fit(name, size - len(mode) - 2), WHITE, bold=True), size, paint(mode, MUTED)),
             paint("─" * size, EDGE)]
    choice = model["harness"] or ("off" if item["role"] else "unselected")
    if model["requested"]:
        choice += ":" + model["requested"]
    source = {"worktree_local": "local", "project": "project"}.get(model["source"], "")
    lines.append(row(field("Model", fit(choice, size - len(source) - 12), LILAC), size, paint(source, MUTED)))
    lines.append(row(field("Git", fit(branch, size - 21)), size, paint(tip, BLUE)))
    scope = item["scope"] or ("locked (expected)" if item["lock_expected"] else "locked")
    lines.append(field("Scope", scope + ("  /  Git lock" if item["git_locked"] else "")))
    if item["role"] == "reviewer":
        comparison = item["revision_comparison"]
        label = {"same": "Same HEAD as implementer", "different": "Different HEAD", "unknown": "Target unknown"}
        lines.append(field("Target", label[comparison], MUTED if comparison == "same" else GOLD))
    elif item["packet"]:
        reports = "assigned" if item["report_assigned"] else "locked"
        lines.append(field("Packet", f"{item['packet']}  /  reports {reports}", MINT if reports == "assigned" else GOLD))
    else:
        lines.append(field("Exchange", ", ".join(item["exchange_areas"]) or "No assignment", MUTED))

    def evidence(label, state):
        seen = state == "observed"
        return paint(("● " if seen else "○ ") + label + " " + ("seen" if seen else state),
                     MINT if seen else GOLD if state != "-" else MUTED, bold=seen)
    write, shell = [c["evidence"] for c in item["checks"]] or ["-", "-"]
    lines.append(paint("Hooks     " if size >= 43 else "", MUTED)
                 + evidence("Write", write) + paint("   ") + evidence("Shell", shell))
    issues = [i for i in item["issues"] if i["code"] != "COCKPIT_REQUIRED"]
    if issues:
        issue = next((i for i in issues if i["next"]), issues[0])
        message = {"NO_SANDBOX": "No sandbox available", "HOOK_OUTPUT": "Unsupported hook output can fail open",
                   "CODEX_PROFILE": "Check Codex sandbox profile", "REPORT_LOCKED": issue["message"],
                   "REVIEW_TARGET": "Confirm the intended review commit"}.get(issue["code"], issue["message"])
        more = f" +{len(issues) - 1}" if len(issues) > 1 else ""
        lines.append(paint(fit("!  " + message, size - len(more)), GOLD) + paint(more, GOLD))
    else:
        lines.append(paint("No outstanding checks" if item["checks"] else "Choose a cockpit to see checks", MUTED))
    return title, lines, accent


def home(result, width, height, focus, readonly, undo=False):
    selection, totals, items = result["selection"], result["summary"], result["worktrees"]
    columns = 2 if width >= 104 and len(items) > 1 else 1
    card_width = (width - 2) // 2 if columns == 2 else width
    count = max(1, (height - 10) // 12) * columns
    start = focus // count * count
    section = "READ ONLY" if readonly else "PROJECT"
    lines = [bar(Path(selection["root"]).name, section, width)]
    time = result["inspected_at"][11:19] + " UTC"
    lines.append(row(paint(" " + fit(selection["root"], width - 16), MUTED, INK), width, paint(time + " ", MUTED, INK), INK))
    lines.append("")
    label = selection["cockpit"] or "no cockpit"
    receipts = f"{totals['observed']}/{totals['checks']} receipts" if totals["checks"] else "unchecked"
    state = result["inspection"]
    stats = (paint(f" {len(items)} worktree{'s' if len(items) != 1 else ''}  ", WHITE, INK, True)
             + paint(f" {receipts}  ", MINT if totals["observed"] == totals["checks"] and totals["checks"] else GOLD, INK, True))
    if cells(stats) + len(label) + 3 <= width:
        stats += paint(" " + label, BLUE, INK)
    tag = f" {state} inventory " if len(result["versions"]) < 2 else " mixed versions "
    if len(items) > count:
        tag = f" {start+1}-{min(len(items), start+count)} of {len(items)} "
    lines.append(row(stats, width, paint(tag, MUTED if state == "complete" else GOLD, INK)
                     if cells(stats) + len(tag) <= width else "", INK))
    for i in range(start, min(len(items), start + count), columns):
        cards = [_card(items[j], j + 1, j == focus, selection["root"], card_width)
                 for j in range(i, min(i + columns, len(items)))]
        depth = max(len(card[1]) for card in cards)
        boxes = [frame(title, body + [""] * (depth - len(body)), card_width, color) for title, body, color in cards]
        lines.extend("  ".join(pair) for pair in zip(*boxes))
    note = "Requested models  /  Receipts show past denials only" if width >= 55 else "Requested models  /  Past denials only"
    lines.append(paint(" " + note, MUTED, INK))
    lines.append("")
    commands = [("← →", "Select"), ("Enter", "Details")]
    if not readonly:
        commands.append(("E", "Settings"))
        if undo:
            commands.append(("U", "Undo"))
    commands.extend([("C", "Cockpit"), ("R", "Refresh"), ("Q", "Quit")])
    line = ""
    for key, name in commands:
        command = paint(f" {key} ", INK, MINT if key == "E" else BLUE, True) + paint(f" {name}  ", WHITE, INK)
        if cells(line + command) > width:
            lines.append(line)
            line = ""
        line += command
    lines.append(line)
    return "\n".join(lines)


def details(page, result, item):
    page.start(Path(item["root"]).name, "WORKTREE")
    page.field("Root", item["root"])
    page.field("Revision", item["revision"] or "unborn", BLUE)
    if item["status"] != "installed":
        page.line(item["issues"][0]["message"], GOLD)
        return
    page.field("Git", (item["branch"] or "detached") + ("  /  Git administrative lock" if item["git_locked"] else ""))
    page.field("Role", f"{item['role'] or 'unassigned'}  /  {item['mode']}  /  Hallgoose {item['version']}")
    page.field("Project writes", item["scope"] or ("locked (expected)" if item["lock_expected"] else "locked"))
    model = item["model"]
    if model["harness"]:
        page.field("Next launch", model["harness"] + (":" + model["requested"] if model["requested"] else ""), LILAC)
        if model["source"]:
            page.field("Source", "Worktree override" if model["source"] == "worktree_local" else "Project default")
    if item.get("implementation_tip"):
        page.field("Implementer", item["implementation_tip"], BLUE)
        page.line("Commit comparison only. Review outcome unknown.", MUTED)
    if item.get("exchange_root"):
        page.field("Exchange", item["exchange_root"])
        page.field("Areas", ", ".join(item["exchange_areas"]) or "none")
    if item["packet"]:
        page.field("Packet", f"packets/{item['packet']}.md  /  {item['packet_header']['status']}")
        if item["packet_header"]["status"] == "mismatch":
            page.line("Expected header", GOLD)
            for key, value in (("id", item["packet"]), ("scope", item["scope"]), ("implementer", item["branch"])):
                page.line(f"  {key}: {value}")
    for check in item["checks"]:
        page.field(check["code"], f"{check['evidence']}  /  {check['reason'].replace('_', ' ')}  {check['time'] or ''}",
                   MINT if check["evidence"] == "observed" else GOLD)
    for issue in item["issues"]:
        if not issue["code"].startswith("CANARY_"):
            page.line("!  " + issue["message"], GOLD)
    if item["prompt"]:
        page.line(f"Next check in {result['selection']['cockpit']} at the root above", BLUE)
        print(item["prompt"])
    elif item["next"] == "inspect_evidence":
        page.line("Inspect the hook and saved receipts before repeating the canary.", GOLD)
    elif item["role"] and item["revision"] and not item["next"]:
        page.line("Session handoff", MINT)
        page.line(f"Use the {item['role']} role in {item['root']}.")
        page.line(f"Check that HEAD is {item['revision']}. Stop on any mismatch.")
