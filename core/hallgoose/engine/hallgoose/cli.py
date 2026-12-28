"""hallgoose command line: guard, hook, explain, set-scope, check, selftest, doctor, and the
installer's add, remove, upgrade and uninstall."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path

from . import __version__, project
from . import verdict as V

ENGINE_DIR = Path(__file__).resolve().parent.parent      # .hallgoose/engine
POLICY_HOME = ENGINE_DIR.parent                          # .hallgoose (this install's policy)
DEFAULT_TIMEOUT = 8.0
STOP_TIMEOUT = 50.0  # allow the 30s project check to finish inside the 60s harness limit


def _tool_timeout() -> float:
    return float(os.environ.get("HALLGOOSE_TIMEOUT") or DEFAULT_TIMEOUT)


def read_stdin() -> bytes:
    """The raw bytes on stdin. Never the text layer: with -I, Python ignores PYTHONIOENCODING and
    decodes stdin in the locale's code page (cp1252 on most Windows machines), which mangles UTF-8."""
    stream = getattr(sys.stdin, "buffer", None)
    return stream.read() if stream is not None else sys.stdin.read().encode("utf-8")


def _emit(v: V.Verdict) -> None:
    sys.stdout.write(json.dumps(v.to_json()) + "\n")
    sys.stdout.flush()


def guard(policy_dir: str | None, timeout: float | None) -> int:
    """Reads one normalised request on stdin and prints one verdict. Always exits 0."""
    explicit_timeout = timeout is not None
    if timeout is None:
        timeout = DEFAULT_TIMEOUT
    lock = threading.Lock()
    state = {"done": False}

    def on_timeout():
        with lock:
            if state["done"]:
                return
            state["done"] = True
            _emit(V.deny("timeout", f"the guard engine did not decide within {timeout:g}s; blocking (fail closed).", V.INTERNAL))
            os._exit(0)

    timer = threading.Timer(timeout, on_timeout)
    timer.daemon = True
    timer.start()
    try:
        raw = read_stdin()
        if os.environ.get("HALLGOOSE_DEBUG_HANG"):   # test hook for the watchdog
            time.sleep(float(os.environ["HALLGOOSE_DEBUG_HANG"]))
        try:
            req = json.loads(raw.decode("utf-8-sig"))
        except ValueError:   # UnicodeDecodeError is a ValueError too
            v = V.deny("bad-request", "the hook input is not valid JSON; blocking (fail closed).", V.INTERNAL)
        else:
            stop = isinstance(req, dict) and req.get("kind") == "stop"
            if not explicit_timeout and (stop or os.environ.get("HALLGOOSE_TIMEOUT")):
                timeout = STOP_TIMEOUT if stop else _tool_timeout()
                timer.cancel()
                timer = threading.Timer(timeout, on_timeout)
                timer.daemon = True
                timer.start()
            from .engine import decide
            with project.stop_budget(timeout) if stop else nullcontext():
                v = decide(req, policy_dir)
    except Exception as e:  # noqa: BLE001 - every crash becomes a deny
        v = V.deny("internal-error", f"the guard engine failed ({type(e).__name__}: {e}); blocking (fail closed).", V.INTERNAL)
    with lock:
        if state["done"]:
            return 0
        state["done"] = True
        timer.cancel()
        _emit(v)
    return 0


def hook(harness: str, event: str, timeout: float) -> int:
    """Reads one native hook payload on stdin and prints the harness's own output. Always exits 0."""
    from . import harness as H
    lock = threading.Lock()
    state = {"done": False}

    def out(obj: dict) -> None:
        sys.stdout.write(H.dump(obj) + "\n")
        sys.stdout.flush()

    def timed_out() -> dict:
        v = V.deny("timeout", f"the hallgoose hook did not decide within {timeout:g}s; blocking (fail closed).", V.INTERNAL)
        if event in H.STOP_EVENTS or event == "session-start":
            return H.warning(v.reason)
        return H.render(harness, "pre-tool", v)

    def on_timeout():
        with lock:
            if state["done"]:
                return
            state["done"] = True
            out(timed_out())
            os._exit(0)

    timer = threading.Timer(timeout, on_timeout)
    timer.daemon = True
    timer.start()
    try:
        raw = read_stdin()
    except Exception as e:  # noqa: BLE001 - an unreadable stdin is a bad payload, not a crash of the hook
        raw = f"<stdin unreadable: {type(e).__name__}>"
    if os.environ.get("HALLGOOSE_DEBUG_HANG"):   # test hook for the watchdog
        time.sleep(float(os.environ["HALLGOOSE_DEBUG_HANG"]))
    with project.stop_budget(timeout) if event in H.STOP_EVENTS else nullcontext():
        result = H.handle(harness, event, raw)
    with lock:
        if state["done"]:
            return 0
        state["done"] = True
        timer.cancel()
        out(result)
    return 0


def _from_kit(a, argv: list[str]) -> int:
    """add and upgrade run the kit's own installer, so a newer kit installs with its own code."""
    import subprocess
    kit = Path(a.kit).resolve()
    launcher = kit / "installer" / "hallgoose"
    if not launcher.is_file():
        print(f"ERROR: {kit} is not a hallgoose kit (no installer/hallgoose).")
        return 1
    # Older installers cannot enforce our version floor. Read metadata only
    # until the source has passed the installed copy's check.
    from . import install
    try:
        manifest = install.read_manifest(install.project_root(a.project))
        if manifest is None:
            raise install.InstallError("hallgoose is not installed here; use 'install'")
        install.checked_kit_version(kit, manifest)
    except (install.InstallError, OSError) as exc:
        print(f"ERROR: {exc}. Nothing was changed.")
        return 1
    rest, skip = [], False
    for x in argv:
        if skip:
            skip = False
            continue
        if x == "--from":
            skip = True
            continue
        if x.startswith("--from="):
            continue
        rest.append(x)
    if a.project is None:
        rest += ["--project", os.getcwd()]
    return subprocess.run([sys.executable, "-I", str(launcher), *rest]).returncode


class _Selector(argparse.Action):
    """A script must never accidentally replace a pinned worktree or cockpit."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"specify {option_string} only once")
        setattr(namespace, self.dest, values)


class _StatusJsonParser(argparse.ArgumentParser):
    def error(self, message):
        from . import status
        print(json.dumps(status.failure("INVALID_ARGUMENTS", "Check hallgoose status --help.")))
        self.exit(2)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    json_status = args and args[0] in ("status", "dashboard", "ui") and "--json" in args
    parser = _StatusJsonParser if json_status else argparse.ArgumentParser
    ap = parser(prog="hallgoose", description="Keeps coding agents in their lanes.", allow_abbrev=False)
    ap.add_argument("--version", action="version", version=f"hallgoose {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("guard", help="decide one hook request (normalised JSON on stdin)")
    g.add_argument("--policy-dir", help="read policy from this directory instead of <project>/.hallgoose")
    g.add_argument("--timeout", type=float)

    hk = sub.add_parser("hook", help="decide one native hook payload (a harness adapter's wrapper calls this)")
    hk.add_argument("harness", choices=["claude", "codex", "antigravity"])
    hk.add_argument("event", choices=["pre-tool", "stop", "subagent-stop", "session-start"])
    hk.add_argument("--timeout", type=float)

    e = sub.add_parser("explain", help="show why a write, command or MCP call would be allowed or denied")
    grp = e.add_mutually_exclusive_group(required=True)
    grp.add_argument("--write", metavar="PATH", nargs="+", help="one or more paths written in one call")
    grp.add_argument("--command", metavar="CMD")
    grp.add_argument("--mcp", metavar="TOOL")
    grp.add_argument("--subagent", metavar="JSON", help='e.g. {"action": "invoke", "types": ["implementer"]}')
    e.add_argument("--arguments", metavar="JSON", help="MCP tool arguments, with --mcp")
    e.add_argument("--root", help="project root (default: current directory)")
    e.add_argument("--cwd", help="working directory the call would run in (default: the root)")
    e.add_argument("--json", action="store_true")

    s = sub.add_parser("set-scope", help="activate a scope in this worktree (people only)")
    s.add_argument("scope", nargs="?")
    s.add_argument("--branch", action="store_true", help="also switch to work/<scope>, creating it if needed")
    s.add_argument("--clear", action="store_true", help="remove the active scope (locks the worktree)")
    s.add_argument("--root")

    c = sub.add_parser("check", help="repository protection checks")
    csub = c.add_subparsers(dest="check", required=True)
    csub.add_parser("pre-commit")
    cm = csub.add_parser("commit-msg")
    cm.add_argument("file")
    cc = csub.add_parser("ci", epilog="0 pass, 1 blocked, 2 usage, preflight or error, "
                         "3 check passed but completion not saved. Interrupts propagate.")
    cc.add_argument("--base", required=True)
    cc.add_argument("--head", required=True)
    cc.add_argument("--branch", required=True)
    cc.add_argument("--policy-dir")
    cc.add_argument("--repo")
    cc.add_argument("--record", action="store_true", help="save local advisory evidence for this checkout")
    ev = sub.add_parser("evidence", help="inspect local check records")
    show = ev.add_subparsers(dest="action", required=True).add_parser(
        "show", description="Local advisory evidence only. Exit 0 current local pass, 1 otherwise, 2 usage.")
    show.add_argument("run", nargs="?", default="latest", help="run ID or latest (default)")
    show.add_argument("--base", required=True)
    show.add_argument("--head", required=True)
    show.add_argument("--branch", required=True)
    show.add_argument("--json", action="store_true")
    cf = csub.add_parser("config")
    cf.add_argument("--root")

    st = sub.add_parser("selftest", help="run the shared policy cases against this engine")
    st.add_argument("--cases", default=str(POLICY_HOME / "tests" / "policy-cases.tsv"))
    st.add_argument("--policy-dir", default=str(POLICY_HOME))
    st.add_argument("--quiet", action="store_true")

    s = sub.add_parser("status", help="inspect one worktree or a whole project without running providers",
                       allow_abbrev=False)
    s.add_argument("--all", action="store_true", help="show all Git registrations for this clone")
    s.add_argument("--role", action=_Selector, help="find one assigned role among linked worktrees")
    s.add_argument("--harness", action=_Selector, help="select an installed harness when no role is assigned")
    s.add_argument("--require", action=_Selector, metavar="canary", help="exit 1 unless both operations were observed")

    ui = sub.add_parser("dashboard", aliases=["ui"], help="browse worktrees and edit personal role models",
                        allow_abbrev=False)
    ui.set_defaults(all=True, role=None, harness=None, require=None)
    ui.add_argument("--once", action="store_true", help="print one snapshot without prompting")
    ui.add_argument("--plain", action="store_true", help="use numbered prompts without terminal styling")
    ui.add_argument("--read-only", action="store_true", help="disable personal settings changes")
    for view in (s, ui):
        view.add_argument("--root", action=_Selector, help="inspect from this worktree root")
        view.add_argument("--cockpit", action=_Selector, metavar="NAME", help="inspect receipts for this label only")
        view.add_argument("--json", action="store_true", help="emit a versioned status record")

    d = sub.add_parser("doctor", help="show which protections are verified on this machine", allow_abbrev=False)
    d.add_argument("--root", help="project root (default: the current directory)")
    d.add_argument("--json", action="store_true", help="the same result as JSON")
    d.add_argument("--remote", action="store_true", help="also check branch protection and code-owner review on GitHub")
    d.add_argument("--canary", action="store_true", help="print the canary prompt for each harness and its receipts")
    d.add_argument("--cockpit", default="", metavar="NAME",
                   help="the cockpit you will paste the canary prompt into (terminal, t3code, vscode...); implies --canary")
    d.add_argument("--ascii", action="store_true", help="plain-text markers (+ ? ! -) instead of symbols")
    d.add_argument("--no-hook-run", action="store_true", help="do not run the installed hook commands")
    d.add_argument("--verify-sandbox", action="store_true", help="verify this Codex profile with live sandbox probes")

    from . import orchestration
    orchestration.arguments(sub)
    from .install import add_arguments, has_policy_double_dash
    add_arguments(sub, from_kit=False)

    if args and args[0] == "--":
        ap.error("unexpected '--' before subcommand")
    if has_policy_double_dash(args):
        ap.error("unexpected '--' before 'policy' action")
    if len(args) >= 2 and args[0] in ("worktree", "check", "evidence") and args[1] == "--":
        ap.error(f"unexpected '--' before '{args[0]}' action")
    a = ap.parse_args(args)
    if a.cmd in ("status", "dashboard", "ui"):
        from . import status
        return status.run(a)
    if a.cmd in ("orchestration", "exchange", "roles", "set-roles", "worktree", "launch"):
        return orchestration.run(a)
    if a.cmd == "doctor":
        from . import doctor
        return doctor.run(a.root, a.json, a.remote, a.canary, True if a.ascii else None, not a.no_hook_run, a.cockpit, a.verify_sandbox)
    if a.cmd in ("add", "upgrade"):
        return _from_kit(a, args)
    if a.cmd in ("remove", "uninstall", "policy"):
        from . import install
        return install.run(a, None)
    if a.cmd == "guard":
        return guard(a.policy_dir, a.timeout)
    if a.cmd == "hook":
        from .harness import STOP_EVENTS
        default = STOP_TIMEOUT if a.event in STOP_EVENTS else _tool_timeout()
        return hook(a.harness, a.event, default if a.timeout is None else a.timeout)
    if a.cmd == "explain":
        from . import explain
        try:
            args = json.loads(a.arguments) if a.arguments else None
            sub = json.loads(a.subagent) if a.subagent else None
        except ValueError as exc:
            ap.error(f"invalid JSON: {exc}")
        if sub is not None and not isinstance(sub, dict):
            ap.error("--subagent must be a JSON object")
        return explain.run(a.root, a.cwd, a.write, a.command, a.mcp, a.json, arguments=args, subagent=sub)
    if a.cmd == "set-scope":
        from .scope_cmd import set_scope
        if not a.clear and not a.scope:
            ap.error("set-scope needs a scope name, or --clear")
        return set_scope(a.scope, a.root, a.branch, a.clear)
    if a.cmd == "evidence":
        from . import evidence
        return evidence.show(a.run, a.base, a.head, a.branch, a.json)
    if a.cmd == "check":
        from . import checks
        if a.check == "pre-commit":
            return checks.pre_commit()
        if a.check == "commit-msg":
            return checks.commit_msg(a.file)
        if a.check == "ci":
            if a.record:
                from . import evidence
                if a.policy_dir is not None or a.repo is not None:
                    ap.error("--record uses the current checkout only. Omit --policy-dir and --repo.")
                return evidence.record(a.base, a.head, a.branch)
            return checks.ci(a.base, a.head, a.branch, a.policy_dir, a.repo)
        return checks.config(a.root)
    if a.cmd == "selftest":
        import tempfile
        from .selftest import run_cases
        folder = tempfile.gettempdir()
        if "{" in folder or "}" in folder:
            print(f"Cannot run selftest. The temp path contains braces: {folder}\n"
                  "Point TMPDIR (TEMP and TMP on Windows) at a plain folder without braces.", file=sys.stderr)
            return 2
        n, failures = run_cases(Path(a.cases), Path(a.policy_dir), a.quiet)
        for f in failures:
            print(f"  FAIL {f}")
        if failures:
            print(f"HALLGOOSE SELFTEST FAILED: {len(failures)} of {n} cases.")
            return 1
        print(f"Hallgoose selftest passed: {n} cases.")
        return 0
    return 2
