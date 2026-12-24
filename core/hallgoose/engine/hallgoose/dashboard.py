"""Project browser and human settings entry point. No worktree launcher is run."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from textwrap import wrap

from . import policy, status


def overview(result, width, interactive=False, readonly=True):
    """One numbered list in both interactive and captured output."""
    selection = result["selection"]
    anchor = selection["root"]
    rows = result["worktrees"]
    cockpit = selection["cockpit"]
    summary = result["summary"]
    width = max(28, min(width, 100))
    lines = []

    def line(value, indent=""):
        # Keep paths intact for copying. Let the terminal wrap them naturally.
        lines.extend(wrap(status.safe(value), width, initial_indent=indent, subsequent_indent=" " * len(indent),
                          break_long_words=False, break_on_hyphens=False, replace_whitespace=False))

    narrow = width < 64
    title = f"Hallgoose  /  {Path(anchor).name}"
    stamp = result["inspected_at"] + ("  |  read-only" if readonly else "  |  personal settings")
    if narrow:
        line(title)
        line(stamp)
    else:
        line(f"{title}     {stamp}")
    lines.append(status.safe(anchor))
    line(f"{summary['installed']} installed  /  {summary['registered']} registered  |  {result['inspection']}")
    if len(result["versions"]) > 1:
        line("Mixed kit versions  " + ", ".join(result["versions"]))
    if not cockpit and summary["installed"]:
        hint = "Press c to choose a label." if interactive else "Choose a label with --cockpit NAME."
        line("Checks skipped. " + hint)
    elif summary["checks"]:
        line(f"{cockpit}  |  {summary['observed']}/{summary['checks']} matching receipts"
             + ("" if narrow else "  |  past denials only"))
    elif cockpit:
        line(f"{cockpit}  |  No checks available.")
    if result["inspection"] == "partial":
        line("Some worktrees could not be inspected. Check the flagged paths.")
    lines.append("-" * width)
    wide = width >= 78 and len(rows) < 100
    if wide and summary["installed"]:
        lines.append("  #  Role           Scope          Write      Shell      HEAD")
    for n, row in enumerate(rows, 1):
        marker = "*" if row["root"] == anchor else " "
        key = f"{marker}{n:2}  "
        if row["status"] != "installed":
            line(key + row["status"].upper() + ("  |  Git administrative lock" if row["git_locked"] else ""))
            line(row["root"], "     ")
            line(row["issues"][0]["message"], "     ")
            continue

        model = row["model"]
        role = row["role"] or "unassigned"
        choice = model["harness"] or ("off" if row["role"] else "unselected")
        if model["requested"]:
            choice += ":" + model["requested"]
            choice += " (local)" if model["source"] == "worktree_local" else " (project)"
        git = "detached" if row["detached"] else row["branch"] or "-"
        rev = (row["revision"] or "unborn")[:8]
        access = row["scope"] or "locked"
        if row["scope"] == "locked":
            access = "scope:locked"
        write, shell = [c["evidence"] for c in row["checks"]] or ["-", "-"]
        tabular = wide and len(access) <= 13 and len(git) <= width - 66 and git.isascii() and access.isascii()
        if tabular:
            lines.append(status.safe(f"{key}{role:15}{access:15}{write:11}{shell:11}{git} {rev}"))
        else:
            line(f"{key}{role}  |  {git} {rev}")
            line(f"Scope {access}  |  {row['mode']}", "     ")
            line(f"Write {write}  |  Shell {shell}", "     ")
        if narrow:
            line(Path(row["root"]).name, "     ")
            line(choice, "     ")
        else:
            line(f"{Path(row['root']).name}  |  {choice}" + (f"  |  {row['mode']}" if tabular else ""), "     ")
        if row["packet"]:
            reports = "assigned" if row["report_assigned"] else "locked"
            line(f"Packet {row['packet']}  |  Reports {reports}", "     ")
        if row.get("revision_comparison") == "same":
            line("Same HEAD as implementer. Review unknown.", "     ")
        if row["git_locked"]:
            line("Git administrative lock", "     ")
        for issue in row["issues"]:
            if issue["code"] != "COCKPIT_REQUIRED" and not issue["code"].startswith("CANARY_"):
                line(issue["message"], "   ! ")
        if row["prompt"]:
            hint = f"Select {n} for the prompt." if interactive else "Open dashboard for the prompt."
            line("Next  " + row["next"].replace("_", " ") + f" in {cockpit}. {hint}", "     ")
        elif row["next"] == "inspect_evidence":
            line("Inspect the hook and saved receipts.", "     ")
    lines.append("-" * width)
    if not summary["installed"]:
        line("* Selected root")
    elif narrow:
        line("* Selected root  |  - unchecked")
        line("Requested models and past denials only.")
    else:
        line("* Selected root  |  Requested models  |  - means unchecked")
    return "\n".join(lines)


def detail(result, row):
    print()
    if row["status"] != "installed":
        print(status.safe(row["root"]))
        print(status.safe(f"  Git HEAD      {row['revision'] or '-'}"))
        if row.get("version"):
            print(f"  Kit           {row['version']}")
        print(row["issues"][0]["message"])
        return
    status.render(result, row)
    if row["role"] and row["revision"] and not row["next"]:
        print("\nSession handoff (confirm the revision before work)")
        print(status.safe(f"Use the {row['role']} role in {row['root']}."))
        print(f"Check that HEAD is {row['revision']}.")
        print("Stop and report any mismatch in root, revision or assignment.")
        print("Confirm the actual model and effort in your client.")


def run(args):
    from . import terminal
    interactive = (args.cmd != "status" and not args.once and sys.stdin is not None
                   and sys.stdin.isatty() and sys.stdout.isatty())
    if not interactive:
        result, code = status.snapshot(args)
        if "error" in result:
            print("ERROR: " + result["error"]["message"])
        else:
            print(overview(result, shutil.get_terminal_size().columns))
        return code
    with terminal.screen(not args.plain) as rich:
        code, error = browse(args, terminal.Page(rich))
    if error:
        print("ERROR: " + error)
    return code


def browse(args, page):
    from . import board, terminal
    from .editor import edit
    selected, undo, code = None, None, 0
    try:
        while True:
            result, code = status.snapshot(args)
            if "error" in result:
                return code, result["error"]["message"]
            rows = result["worktrees"]
            anchor = result["selection"]["root"]
            focus = next((i for i, r in enumerate(rows) if r["root"] == (selected or anchor)), 0)
            while True:
                rich = page.rich and terminal.width() >= 44
                if rich:
                    view = board.home(result, terminal.width(), shutil.get_terminal_size().lines,
                                      focus, args.read_only, undo is not None)
                    print("\033[H\033[2J" + view, end="", flush=True)
                    answer = terminal.key()
                else:
                    print(overview(result, shutil.get_terminal_size().columns, True, args.read_only))
                    options = "" if args.read_only else "  e NUMBER settings" + ("  u undo" if undo else "")
                    answer = input(f"\nNumber for details{options}  c cockpit  r refresh  q quit > ").strip().lower()
                if answer in ("prev", "next", "j", "k"):
                    focus = (focus + (1 if answer in ("next", "j") else -1)) % len(rows)
                    continue
                selected = rows[focus]["root"]
                if answer == "q":
                    return code, None
                if answer == "r":
                    break
                if answer == "c":
                    label = page.ask("Cockpit label (blank skips checks)")
                    if label and not policy.CANARY_LABEL.fullmatch(label):
                        page.ask("Invalid label. Use lowercase letters, digits or hyphens. Enter to return")
                        continue
                    args.cockpit = label or None
                    break
                if answer == "u" and not args.read_only and undo:
                    undo = edit(page, rows[focus], undo, undo=True)
                    break
                if answer == "e" and not rich and not args.read_only:
                    answer = "e " + page.ask("Worktree number")
                editing = answer == "e" or answer.startswith("e ")
                number = answer.removeprefix("e ").strip()
                if number.isdecimal() and len(number) <= 8 and 1 <= int(number) <= len(rows):
                    focus = int(number) - 1
                elif answer not in ("enter", "e") or not rich:
                    continue
                item = rows[focus]
                selected = item["root"]
                if editing:
                    if args.read_only:
                        continue
                    undo = edit(page, item, undo)
                    break
                if rich:
                    board.details(page, result, item)
                else:
                    detail(result, item)
                tip = "" if args.read_only else "   e settings"
                action = page.ask("Enter for dashboard" + tip + "   q quit").lower()
                if action == "q":
                    return code, None
                if action == "e" and not args.read_only:
                    undo = edit(page, item, undo)
                break
    except (EOFError, KeyboardInterrupt):
        print()
        return code, None
