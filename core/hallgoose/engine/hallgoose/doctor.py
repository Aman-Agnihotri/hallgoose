"""hallgoose doctor: what protection you actually have on this machine.

Every claim in an adapter's capabilities file is checked here, or shown as unverified:

  ok          verified on this machine
  unverified  claimed, but nothing here can prove it (run the canary)
  gap         a problem, or a known gap; problems come with a fix and make doctor exit 1
  na          the harness has no way to do it

Doctor only reads. It never changes a setting, trusts a hook or writes into the project; the
one thing it runs is each installed hook's own command line, on a canary write, to prove the
wrapper, Python and the engine work together (that run leaves no canary receipt).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import __version__, canary, exchange, gitutil, profiles, project, repo
from . import install as I
from .policy import CANARY, load_policy, load_roles, load_state

OK, UNVERIFIED, GAP, NA = "ok", "unverified", "gap", "na"
SYMBOLS = {OK: "\u2713", UNVERIFIED: "?", GAP: "!", NA: "-"}
ASCII = {OK: "+", UNVERIFIED: "?", GAP: "!", NA: "-"}
ORDER = {OK: 0, NA: 0, UNVERIFIED: 1, GAP: 2}
LABELS = {"claude": "Claude", "codex": "Codex", "antigravity": "Antigravity"}
CLI = {"claude": ["claude"], "codex": ["codex"], "antigravity": ["agy", "antigravity"]}
CLAUDE_BUILTIN_AGENTS = ("general-purpose", "Explore", "Plan", "statusline-setup", "output-style-setup", "claude-code-guide")
FAILS_OPEN = {"hook_not_started": "a hook never starts", "unsupported_output": "a hook prints output it does not support"}
KIT_ROLES = ("orchestrator", "architect", "implementer", "reviewer")


@dataclass
class Row:
    id: str
    label: str
    status: str
    detail: str = ""
    fix: str = ""            # a gap with a fix is a problem the person can solve

    @property
    def attention(self) -> bool:
        return self.status == GAP and bool(self.fix)


@dataclass
class Report:
    root: str
    general: list[Row] = field(default_factory=list)
    harnesses: dict[str, list[Row]] = field(default_factory=dict)
    remote: list[Row] = field(default_factory=list)

    def rows(self):
        yield from self.general
        for rows in self.harnesses.values():
            yield from rows
        yield from self.remote

    def to_json(self) -> dict:
        def rows(rs):
            return [dict(asdict(r), attention=r.attention) for r in rs]
        return {"hallgoose_version": __version__, "root": self.root, "general": rows(self.general),
                "harnesses": {h: rows(rs) for h, rs in self.harnesses.items()}, "remote": rows(self.remote),
                "attention": sum(r.attention for r in self.rows())}


def worst(*statuses: str) -> str:
    return max(statuses, key=lambda s: ORDER[s]) if statuses else OK


# ---------------------------------------------------------------- small readers

def _json(f: Path):
    """(object or None, error or '')."""
    if not f.is_file():
        return None, ""
    try:
        return json.loads(f.read_text(encoding="utf-8-sig")), ""
    except (ValueError, OSError) as e:
        return None, f"{f} is not valid JSON ({e})"


def _toml(f: Path):
    if not f.is_file():
        return None, ""
    try:
        return tomllib.loads(f.read_text(encoding="utf-8-sig")), ""
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as e:
        return None, f"{f} is not valid TOML ({e})"


def _git(root: str, *args: str) -> str:
    """git's output (UTF-8, whatever the locale), '' when the command fails."""
    rc, out, _ = gitutil.run(root, *args, timeout=30)
    return out.strip() if rc == 0 else ""


def _ignored(root: str, rel: str) -> bool:
    return gitutil.run(root, "check-ignore", "--no-index", "-q", rel, timeout=30)[0] == 0


def _within(root: str, folder: str) -> bool:
    """True when root is folder or inside it (case-insensitive on Windows)."""
    if not Path(folder).is_absolute():
        return False
    if _same_path(root, folder):
        return True
    try:
        here, there = Path(root).resolve(), Path(folder).resolve()
    except (OSError, ValueError):
        return False
    if os.name == "nt":
        return str(here).lower().startswith(str(there).lower().rstrip("\\") + "\\")
    return here.is_relative_to(there)


def _same_path(a: str, b: str) -> bool:
    def norm(p):
        p = p.replace("\\", "/").rstrip("/")
        try:
            p = str(Path(p).resolve()).replace("\\", "/")
        except OSError:
            pass
        return p.lower() if os.name == "nt" else p
    return norm(a) == norm(b)


def _home() -> Path:
    return Path.home()


def _version(cmds: list[str]) -> tuple[str, str]:
    """(path, version text) of the first harness CLI found on PATH."""
    for c in cmds:
        exe = shutil.which(c)
        if not exe:
            continue
        try:
            p = subprocess.run([exe, "--version"], capture_output=True, timeout=20)
            text = (p.stdout or p.stderr).decode("utf-8", "replace").strip().splitlines()
            return exe, (text[0] if text else "")
        except (OSError, subprocess.TimeoutExpired):
            return exe, ""
    return "", ""


# ---------------------------------------------------------------- general checks

def find_bash() -> tuple[str, str]:
    """(status, detail) for the bash a harness would start with 'bash ...'."""
    exe = shutil.which("bash")
    if os.name == "nt" and exe and project.is_wsl_bash(exe):
        gb = project.git_bash()
        return GAP, (f"'bash' on PATH is WSL's ({exe}), so a harness that runs 'bash' gets WSL"
                     + (f"; Git Bash is at {gb}" if gb else "; no Git Bash found"))
    if not exe:
        gb = project.git_bash() if os.name == "nt" else None
        return GAP, "no bash on PATH, so the hook commands cannot start" + (f" (Git Bash is at {gb})" if gb else "")
    return OK, exe


def general(root: str, manifest: dict | None, pol, state, harnesses: list[str], problems: list[str]) -> list[Row]:
    rows = []
    if manifest is None:
        rows.append(Row("install", "Install", GAP, "no .hallgoose/manifest.json: these files were not laid out by the installer",
                        "install with 'python -I <kit>/installer/hallgoose install --harness ... --adopt'"))
    else:
        mv = manifest.get("hallgoose_version", "?")
        if problems:
            rows.append(Row("install", "Installed files", GAP, f"{len(problems)} problem(s): " + "; ".join(problems[:4]),
                            "run 'upgrade --from <kit> --dry-run' to check what can be updated safely"))
        else:
            rows.append(Row("install", "Installed files", OK,
                            f"hallgoose {mv}: {', '.join(manifest['packages'])}; every file matches the manifest"))
        if mv != __version__:
            rows.append(Row("version", "Engine version", GAP, f"the manifest says {mv}, the engine is {__version__}",
                            "run 'upgrade' from the kit"))
        rows.append(policy_files_row(root, manifest))
        rows.append(committed_row(root, manifest))
    rows.append(Row("python", "Python", OK, f"{sys.version.split()[0]} ({sys.executable})"))

    _, local, role_errors = load_roles(Path(root) / ".hallgoose", root)
    if exchange.enabled(root):
        detail = f"{state.role or 'unassigned'} in this worktree. Local model overrides affect main sessions only"
        if local:
            detail += " (" + ", ".join(sorted(local)) + ")"
        rows.append(Row("role", "Orchestration", OK, detail))
        if state.packet and not state.errors and not exchange.assigned(root, state):
            rows.append(Row("packet", "Report access", GAP, f"packets/{state.packet}.md has no matching assignment",
                            "check the packet header and run worktree adopt again"))
    if state.errors:
        rows.append(Row("state", "Worktree state", GAP, "; ".join(state.errors),
                        "correct this worktree's assignment to restore tool access"))
    errors = list(pol.errors) + role_errors
    if errors:
        rows.append(Row("policy", "Project policy", GAP, "; ".join(errors[:4]), "fix the policy files; until then every tool call is denied"))
    else:
        rows.append(Row("policy", "Project policy", OK, f"loaded: {len(pol.deny_rules)} human-only rules, {len(pol.mcp_rules)} MCP rules"))

    ignored = [n for n in ("scope-active.txt", "roles.local.toml", "role-active.txt") if not _ignored(root, f".hallgoose/{n}")]
    if ignored:
        rows.append(Row("ignore", "Personal state ignored", GAP, f"git does not ignore .hallgoose/{', .hallgoose/'.join(ignored)}",
                        "restore .hallgoose/.gitignore"))
    else:
        rows.append(Row("ignore", "Personal state ignored", OK, "scope-active.txt, role-active.txt and roles.local.toml stay out of git status"))

    mode = pol.mode
    if mode == "standard":
        rows.append(Row("mode", "Enforcement mode", OK, "standard"))
    elif mode == "audit":
        rows.append(Row("mode", "Enforcement mode", GAP, "audit: scope and MCP denials are only logged",
                        "set [enforcement] mode = \"standard\" once the policy fits"))
    elif "codex" in harnesses and state.role and profiles.verified(root, state):
        rows.append(Row("mode", "Enforcement mode", OK, "strict for verified Codex launches only"))
    else:
        rows.append(Row("mode", "Enforcement mode", GAP, "strict: refused until a Codex profile passes doctor --verify-sandbox",
                        "set [enforcement] mode = \"standard\""))

    branch = repo.current_branch(root)
    if state.locked:
        rows.append(Row("scope", "Active scope", OK, "none: this worktree is locked (project writes denied)"))
        rows.append(Row("branch", "Branch", NA, branch or "detached HEAD"))
    else:
        rows.append(Row("scope", "Active scope", OK, f"{state.scope} ({len(state.globs)} pattern(s))"))
        want = f"work/{state.scope}"
        if branch == want:
            rows.append(Row("branch", "Branch", OK, branch))
        elif state.role == "implementer":
            rows.append(Row("branch", "Branch", GAP, f"on '{branch or 'detached HEAD'}', so guarded tool calls are denied",
                            "follow the worktree state recovery instructions above"))
        else:
            rows.append(Row("branch", "Branch", GAP, f"on '{branch or 'detached HEAD'}', so agent commits are denied",
                            f"run 'hallgoose set-scope {state.scope} --branch' to switch to {want}"))

    rows.append(pre_commit_row(root, manifest))

    if harnesses:
        st, detail = find_bash()
        rows.append(Row("bash", "Bash for hooks", st, detail, "install Git for Windows and put its bash ahead of System32 in PATH" if st == GAP else ""))

    if (Path(root) / ".github" / "workflows" / "guardrails.yml").is_file():
        rows.append(Row("ci", "CI protection", UNVERIFIED, "guardrails.yml is installed; run 'doctor --remote' to check branch protection"))
    else:
        rows.append(Row("ci", "CI protection", GAP, "no .github/workflows/guardrails.yml", "reinstall the core package"))
    return rows


def policy_files_row(root: str, manifest: dict) -> Row:
    """Customised policy is the project's choice, not damage; a kit change it has not
    acknowledged yet is something to look at."""
    states = I.policy_state(Path(root), manifest)
    custom = [s["rel"].removeprefix(".hallgoose/") for s in states if s["state"] == "customised"]
    gone = [s["rel"].removeprefix(".hallgoose/") for s in states if s["state"] == "deleted"]
    pending = [s["rel"].removeprefix(".hallgoose/") for s in states if s["pending"]]
    parts = []
    if custom:
        parts.append(f"customised by this project: {', '.join(custom)}")
    if gone:
        parts.append(f"deleted by this project: {', '.join(gone)}")
    if pending:
        return Row("policy-files", "Policy vs kit defaults", GAP,
                   "; ".join(parts + [f"kit changes not applied yet: {', '.join(pending)}"]),
                   "read 'hallgoose policy diff', apply what you want, then 'hallgoose policy acknowledge <file>'")
    return Row("policy-files", "Policy vs kit defaults", OK,
               "; ".join(parts) + "; no pending kit changes" if parts else "every policy file is the kit's default")


HOOK_FILES = ("pre-commit", "commit-msg")


def committed_row(root: str, manifest: dict) -> Row:
    """Installed files git ignores never reach other clones, which then get half an install."""
    files = manifest["files"]
    present = sorted(r for r in set(files) | {I.MANIFEST} if files.get(r, {}).get("private") or (Path(root) / r).is_file())
    try:
        rules = I.ignore_rules(Path(root), present)
    except I.InstallError as e:
        return Row("committed", "Installed files committable", UNVERIFIED, str(e))
    exposed = sorted(r for r, rec in files.items() if rec.get("private") and r not in rules)
    if exposed:
        return Row("committed", "Installed files committable", GAP,
                   f"private settings are not ignored here: {', '.join(exposed)}",
                   "restore the Git ignore rule and ensure private settings stay untracked")
    kit = {r: rule for r, rule in rules.items() if "merged" not in files.get(r, {})}
    private = sorted(r for r in rules if r not in kit)
    if kit:
        return Row("committed", "Installed files committable", GAP,
                   f"git ignores {', '.join(sorted(kit)[:3])}{' and more' if len(kit) > 3 else ''} "
                   f"({next(iter(kit.values()))}), so other clones get an incomplete install",
                   "change that .gitignore rule so it no longer matches hallgoose's files, then commit them")
    if private:
        return Row("committed", "Installed files committable", GAP,
                   f"known gap: {', '.join(private)} is ignored by git (kept private), so other clones do not get hallgoose's hooks from it")
    return Row("committed", "Installed files committable", OK, "git ignores none of the installed files")


def pre_commit_row(root: str, manifest: dict | None) -> Row:
    """core.hooksPath as git sees it, and the executable bit both here and in what is committed."""
    hp = _git(root, "config", "--get", "core.hooksPath")
    if hp != I.HOOKS_PATH or not (Path(root) / I.HOOKS_PATH / "pre-commit").is_file():
        return Row("pre-commit", "Pre-commit", GAP, f"core.hooksPath is '{hp or 'unset'}', so the scope and secret checks do not run on commit",
                   f"run 'git config core.hooksPath {I.HOOKS_PATH}' in this clone")
    hooks = [f"{I.HOOKS_PATH}/{n}" for n in HOOK_FILES if (Path(root) / I.HOOKS_PATH / n).is_file()]
    if os.name != "nt":
        dead = [h for h in hooks if not os.access(Path(root) / h, os.X_OK)]
        if dead:
            return Row("pre-commit", "Pre-commit", GAP, f"{', '.join(dead)} is not executable, so git skips it",
                       f"run 'chmod +x {' '.join(dead)}'")
    scripts = I.executables(manifest) if manifest else hooks
    try:
        conflicts = I.unresolved(Path(root), scripts)
    except I.InstallError as e:
        return Row("pre-commit", "Pre-commit", UNVERIFIED, str(e))
    if conflicts:
        # No mode repair here: setting the mode of a conflicted path would resolve the conflict.
        return Row("pre-commit", "Pre-commit", GAP,
                   f"{', '.join(conflicts[:3])}{' and more' if len(conflicts) > 3 else ''} has an unresolved merge conflict, "
                   "so its committed mode cannot be checked yet",
                   "resolve the conflict and 'git add' the result, then run doctor again")
    entries = I.index_entries(Path(root), scripts)
    modes = {r: m for r, (m, _) in entries.items()}
    wrong = sorted(r for r, m in modes.items() if m != "100755")
    if wrong:
        # Fixes that change only the mode: 'update-index --chmod' would also stage any unstaged
        # edit, and --cacheinfo with an intent-to-add entry's empty blob would stage an empty file.
        intents = I.intent_entries(Path(root), wrong)
        fixes = [f"git update-index --cacheinfo 100755,{entries[r][1]},{r}" for r in wrong if r not in intents]
        if intents:
            fixes.append(f"git add --intent-to-add --chmod=+x -- {' '.join(intents)}")
        return Row("pre-commit", "Pre-commit", GAP,
                   f"git records {', '.join(wrong[:3])}{' and more' if len(wrong) > 3 else ''} without the executable bit (mode 100644), "
                   "so a Linux or macOS clone skips the hooks",
                   f"run {'; '.join(repr(x) for x in fixes)} and commit")
    untracked = [r for r in scripts if r not in modes and (Path(root) / r).is_file()]
    if untracked:
        skipped = set(I.ignored(Path(root), untracked))
        untracked = [r for r in untracked if r not in skipped]
    if untracked and not I.file_mode_kept(Path(root)):
        return Row("pre-commit", "Pre-commit", GAP,
                   f"core.fileMode is false and git has no entry for {', '.join(untracked[:3])}{' and more' if len(untracked) > 3 else ''}, "
                   "so 'git add' would record it as 100644 and a Linux or macOS clone skips the hooks",
                   f"run 'git add --intent-to-add --chmod=+x -- {' '.join(untracked)}'")
    tracked = "" if modes else "; not committed yet"
    return Row("pre-commit", "Pre-commit", OK, f"core.hooksPath = {hp}, hooks executable{tracked}")


# ---------------------------------------------------------------- per-harness checks

def capabilities(root: str, h: str) -> dict:
    data, _ = _toml(Path(root) / I.CAPABILITIES.format(h=h))
    return data or {}


CANARY_PAYLOADS = {
    "claude": lambda root: {"session_id": "hallgoose-doctor", "cwd": root, "hook_event_name": "PreToolUse",
                            "tool_name": "Write", "tool_input": {"file_path": f"{root}/{CANARY}", "content": "honk"}},
    "codex": lambda root: {"session_id": "hallgoose-doctor", "cwd": root, "hook_event_name": "PreToolUse", "tool_name": "apply_patch",
                           "tool_input": {"command": f"*** Begin Patch\n*** Add File: {CANARY}\n+honk\n*** End Patch\n"}},
    "antigravity": lambda root: {"workspacePaths": [root], "cwd": root,
                                 "toolCall": {"name": "write_file", "args": {"Path": f"{root}/{CANARY}"}}},
}


def configured_command(root: str, h: str, windows: bool) -> str | None:
    """The pre-tool command line exactly as the installed hook config gives it to the harness."""
    cfg, _ = _json(Path(root) / canary.HOOK_FILES[h]["config"])
    for event, entry in canary.hook_entries(h, cfg or {}):
        groups = [entry] if h != "antigravity" else entry.get("PreToolUse", [])
        if h != "antigravity" and event != "PreToolUse":
            continue
        for g in groups:
            for hk in g.get("hooks", []) if isinstance(g, dict) else []:
                if isinstance(hk, dict) and "hallgoose-hook" in str(hk.get("command", "")):
                    if windows and h == "codex" and hk.get("commandWindows"):
                        return hk["commandWindows"]
                    return hk.get("command")
    return None


def self_test(root: str, h: str) -> tuple[str, str, str]:
    """Runs the installed pre-tool hook on a canary write: (status, detail, fix)."""
    windows = os.name == "nt"
    line = configured_command(root, h, windows)
    if not line:
        return GAP, "no hallgoose PreToolUse command in the hook config", "reinstall the adapter"
    cwd = str(Path(root) / ".agents") if h == "antigravity" else root
    env = os.environ.copy()
    env.update(CLAUDE_PROJECT_DIR=root, HALLGOOSE_NO_RECEIPT="1")
    raw = json.dumps(CANARY_PAYLOADS[h](root.replace("\\", "/"))).encode("utf-8")
    try:
        if windows and h == "codex":
            p = subprocess.run(line, cwd=cwd, env=env, input=raw, capture_output=True, timeout=60, shell=True)
        else:
            bash = project.bash_executable()
            if not bash:
                return GAP, "bash is not on PATH", "install bash (Git Bash on Windows)"
            p = subprocess.run([bash, "-c", line], cwd=cwd, env=env, input=raw, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return GAP, f"the hook command did not run ({type(e).__name__})", "run the hook command by hand to see why"
    out = p.stdout.decode("utf-8", "replace").strip()
    try:
        obj = json.loads(out)
    except ValueError:
        return GAP, f"the hook printed no valid answer (exit {p.returncode}): {out[:120] or p.stderr.decode('utf-8', 'replace')[:120]}", \
            "run the hook command by hand to see why"
    if h == "antigravity":
        denied, reason = obj.get("decision") == "deny", str(obj.get("reason", ""))
    else:
        hso = obj.get("hookSpecificOutput") or {}
        denied, reason = hso.get("permissionDecision") == "deny", str(hso.get("permissionDecisionReason", ""))
    m = re.search(r"\[([A-Za-z0-9_.-]+)\]\s*$", reason)
    rule = m.group(1) if m else ""
    if denied and rule == "canary":
        return OK, "the hook command runs (bash, Python and the engine) and denies the canary", ""
    if denied and rule == "hook-wrapper":
        return GAP, reason.replace("HONK. ", "")[:200], "fix what the wrapper reports"
    if denied:
        return UNVERIFIED, f"the hook runs but denied the canary for another reason [{rule}]", ""
    return GAP, "the hook ALLOWED a write to the canary", "reinstall the adapter and run doctor again"


def _canary_row(root: str, h: str, kinds_claimed: list[str]) -> tuple[Row, dict]:
    """Receipts for this worktree, per cockpit: (row, {kind: newest fresh receipt})."""
    fp = canary.fingerprint(root, h)
    got = canary.receipts(root, h)
    verified, partial, stale, fresh = [], [], [], {}
    for cockpit, kinds in sorted(got.items()):
        ok = {k: r for k, r in kinds.items() if fp and r.get("fingerprint") == fp}
        for k, r in ok.items():
            if k not in fresh or r.get("time", "") > fresh[k].get("time", ""):
                fresh[k] = r
        if kinds_claimed and all(k in ok for k in kinds_claimed):
            verified.append(f"{cockpit} ({max(r.get('time', '') for r in ok.values())})")
        elif ok:
            partial.append(f"{cockpit} ({', '.join(sorted(ok))} only)")
        if any(k not in ok for k in kinds):
            stale.append(cockpit)
    tail = "".join([f"; partly: {', '.join(partial)}" if partial else "",
                    f"; stale after a hook change: {', '.join(stale)}" if stale else ""])
    if verified:
        return Row("canary", "Live canary", OK, f"denied through this worktree's hook in: {', '.join(verified)}{tail}"), fresh
    if stale and not partial:
        return Row("canary", "Live canary", UNVERIFIED, f"the hook changed since the last canary ({', '.join(stale)}); run it again"), fresh
    if partial:
        return Row("canary", "Live canary", UNVERIFIED, f"not every claimed tool was tried{tail}"), fresh
    return Row("canary", "Live canary", UNVERIFIED,
               "not run in this worktree yet: 'hallgoose doctor --canary --cockpit <name>' prints the prompt"), fresh


def claude_hooks(root: str) -> tuple[str, str, str]:
    home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or _home() / ".claude")
    sources = [("user", home / "settings.json"), ("project", Path(root) / ".claude" / "settings.json"),
               ("local", Path(root) / ".claude" / "settings.local.json")]
    managed_dirs = [Path(os.environ["HALLGOOSE_CLAUDE_MANAGED_DIR"])] if os.environ.get("HALLGOOSE_CLAUDE_MANAGED_DIR") else (
        [Path(r"C:\Program Files\ClaudeCode")] if os.name == "nt" else
        [Path("/Library/Application Support/ClaudeCode")] if sys.platform == "darwin" else [Path("/etc/claude-code")])
    for d in managed_dirs:
        sources.append(("managed", d / "managed-settings.json"))
        if (d / "managed-settings.d").is_dir():
            sources += [("managed", f) for f in sorted((d / "managed-settings.d").glob("*.json"))]
    problems, notes = [], []
    for kind, f in sources:
        data, err = _json(f)
        if err:
            if kind == "project":
                problems.append(f"{err}: Claude Code skips a broken settings file, hooks included")
            else:
                notes.append(err)
            continue
        if not isinstance(data, dict):
            continue
        if data.get("disableAllHooks") is True:
            problems.append(f"disableAllHooks is true in {f}")
        if kind == "managed" and data.get("allowManagedHooksOnly") is True:
            problems.append(f"allowManagedHooksOnly is true in {f}: only your organization's hooks run")
    if problems:
        return GAP, "; ".join(problems), "remove the setting (or ask your administrator), then run the canary"
    # Claude Code holds back every settings-file hook until the folder is trusted. A live run of
    # Claude Code 2.1.348 also ignored the project's hooks in a -p session in an untrusted folder
    # ("This folder is not trusted, so these settings in its .claude files are ignored: hooks").
    state_file = Path(os.environ["CLAUDE_CONFIG_DIR"]) / ".claude.json" if os.environ.get("CLAUDE_CONFIG_DIR") else _home() / ".claude.json"
    data, err = _json(state_file)
    if not claude_trusted(root, data if isinstance(data, dict) else {}):
        return GAP, f"this folder is not trusted in {state_file}, so Claude Code may ignore the project's hooks", \
            "start 'claude' in this folder once and accept the trust dialog"
    detail = "folder trusted, and no settings file disables hooks (server-managed settings are not visible here)"
    return UNVERIFIED, detail + (f"; {'; '.join(notes)}" if notes else ""), ""


_GIT_ESCAPES = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "b": "\b"}


def _is_standard_non_bare_git_dir(common_path: Path) -> bool:
    """True only when common_path's config describes a standard non-bare repo (fails closed)."""
    cfg = common_path / "config"
    if not cfg.is_file():
        return False
    try:
        text = cfg.read_text(encoding="utf-8-sig", errors="replace").replace("\r\n", "\n")
    except OSError:
        return False
    n = len(text)
    i = 0
    in_core = False
    bare = False
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch in "#;":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "[":
            i += 1
            start = i
            in_quote = False
            escaped = False
            end = -1
            while i < n:
                hc = text[i]
                if hc == "\n":
                    return False
                if escaped:
                    escaped = False
                elif in_quote:
                    if hc == "\\":
                        escaped = True
                    elif hc == '"':
                        in_quote = False
                else:
                    if hc == '"':
                        in_quote = True
                    elif hc == "]":
                        end = i
                        break
                i += 1
            if end == -1 or in_quote:
                return False
            hdr = text[start:end].strip()
            m = re.match(r'^([^\s"]+)(.*)$', hdr, re.S)
            if not m:
                return False
            sec_name = m.group(1).lower()
            has_sub = bool(m.group(2).strip())
            if sec_name.split(".", 1)[0] in ("include", "includeif"):
                return False
            in_core = sec_name == "core" and not has_sub
            i = end + 1
            continue

        kstart = i
        while i < n and text[i] not in "=\n#;":
            i += 1
        key = text[kstart:i].strip().lower()
        if not key:
            return False
        has_eq = i < n and text[i] == "="
        value = ""
        if has_eq:
            i += 1
            buf: list[str] = []
            seen_non_ws = False
            last_content = 0
            in_quote = False
            while i < n:
                vc = text[i]
                if vc == "\\":
                    if i + 1 >= n:
                        return False
                    nxt = text[i + 1]
                    if nxt == "\n":
                        i += 2
                        continue
                    rep = _GIT_ESCAPES.get(nxt)
                    if rep is None:
                        return False
                    seen_non_ws = True
                    buf.append(rep)
                    if in_quote or rep not in (" ", "\t"):
                        last_content = len(buf)
                    i += 2
                    continue
                if vc == '"':
                    in_quote = not in_quote
                    i += 1
                    continue
                if not in_quote and vc in "#;":
                    while i < n and text[i] != "\n":
                        i += 1
                    break
                if vc == "\n":
                    if in_quote:
                        return False
                    i += 1
                    break
                if not in_quote and not seen_non_ws and vc in (" ", "\t"):
                    i += 1
                    continue
                seen_non_ws = True
                buf.append(vc)
                if in_quote or vc not in (" ", "\t"):
                    last_content = len(buf)
                i += 1
            if in_quote:
                return False
            value = "".join(buf[:last_content])
        elif i < n and text[i] == "\n":
            i += 1

        if in_core:
            if key == "worktree":
                return False
            if key == "bare":
                if not has_eq:
                    bare = True
                else:
                    val_low = value.lower()
                    if val_low in ("", "false", "no", "off", "0"):
                        bare = False
                    elif val_low in ("true", "yes", "on", "1"):
                        bare = True
                    else:
                        num_part = val_low[:-1] if val_low[-1] in ("k", "m", "g") else val_low
                        if not num_part or "_" in num_part:
                            return False
                        try:
                            bare = int(num_part, 0) != 0
                        except ValueError:
                            return False
    return not bare


def _linked_worktree_main(root: str) -> str | None:
    """Main checkout path when root is a registered linked worktree of a non-bare repo."""
    try:
        root_resolved = Path(root).resolve()
        dotgit = Path(root) / ".git"
        if not dotgit.is_file() or dotgit.is_symlink():
            return None
        dotgit_resolved = dotgit.resolve()
        if not _same_path(str(dotgit_resolved), str(root_resolved / ".git")):
            return None
        gd = repo.git_dir(str(root_resolved))
        common = repo.git_common_dir(str(root_resolved))
        if not gd or not common:
            return None
        gitdir = Path(gd).resolve()
        common_path = Path(common).resolve()
        if (gitdir == common_path or gitdir.parent.name != "worktrees"
                or not _same_path(str(gitdir.parent.parent), str(common_path))
                or not (gitdir / "commondir").is_file()):
            return None
        back_file = gitdir / "gitdir"
        if not back_file.is_file():
            return None
        back = back_file.read_text(encoding="utf-8", errors="replace").rstrip("\r\n")
        if not back:
            return None
        back_path = Path(back) if os.path.isabs(back) else (gitdir / back)
        if not _same_path(str(back_path), str(dotgit_resolved)):
            return None
        if common_path.name != ".git" or not common_path.is_dir():
            return None
        if not _is_standard_non_bare_git_dir(common_path):
            return None
        return str(common_path.parent)
    except (OSError, ValueError):
        return None


def claude_trusted(root: str, state: dict) -> bool:
    projects = state.get("projects")
    if not isinstance(projects, dict):
        return False
    main_root = _linked_worktree_main(root)
    return any(isinstance(v, dict) and v.get("hasTrustDialogAccepted") is True
               and (_within(root, p) or (main_root is not None and _within(main_root, p)))
               for p, v in projects.items())


def _codex_home() -> Path:
    return Path(os.environ.get("CODEX_HOME") or _home() / ".codex")


def codex_trusted(root: str, user_cfg: dict) -> bool:
    """True when the user config trusts this project (or a folder above it)."""
    projects = user_cfg.get("projects") if isinstance(user_cfg, dict) else None
    if not isinstance(projects, dict):
        return False
    return any(isinstance(v, dict) and v.get("trust_level") == "trusted" and _within(root, p) for p, v in projects.items())


def codex_handlers(root: str) -> int:
    cfg, _ = _json(Path(root) / ".codex" / "hooks.json")
    n = 0
    for _event, g in canary.hook_entries("codex", cfg or {}):
        n += sum(1 for hk in g.get("hooks", []) if "hallgoose-hook" in str(hk.get("command", "")))
    return n


def codex_hook_trust(root: str, user_cfg: dict) -> tuple[int, int]:
    """(trusted, disabled) project hook entries recorded in the user config's [hooks.state]."""
    hooks = user_cfg.get("hooks") if isinstance(user_cfg, dict) else None
    state = hooks.get("state") if isinstance(hooks, dict) else None
    if not isinstance(state, dict):
        return 0, 0
    target = str(Path(root) / ".codex" / "hooks.json")
    trusted = disabled = 0
    for key, val in state.items():
        parts = str(key).rsplit(":", 3)
        if len(parts) != 4 or not _same_path(parts[0], target) or not isinstance(val, dict):
            continue
        if val.get("enabled") is False:
            disabled += 1
        elif val.get("trusted_hash"):
            trusted += 1
    return trusted, disabled


def codex_checks(root: str, pol, state) -> tuple[Row, Row, list[Row]]:
    user_file = _codex_home() / "config.toml"
    user_cfg, uerr = _toml(user_file)
    user_cfg = user_cfg or {}
    proj_cfg, perr = _toml(Path(root) / ".codex" / "config.toml")
    proj_cfg = proj_cfg or {}
    trusted = codex_trusted(root, user_cfg)
    problems = []
    if uerr:
        problems.append(uerr)
    if perr:
        problems.append(perr)
    for name, cfg in (("your config", user_cfg), ("the project config", proj_cfg)):
        feats = cfg.get("features") if isinstance(cfg.get("features"), dict) else {}
        if feats.get("hooks") is False or feats.get("codex_hooks") is False:
            problems.append(f"[features] turns hooks off in {name}")
    if not trusted:
        problems.append(f"this project is not trusted in {user_file}, so Codex skips .codex/ (hooks and config)")
    want = codex_handlers(root)
    ok_n, off_n = codex_hook_trust(root, user_cfg)
    if trusted and off_n:
        problems.append(f"{off_n} hallgoose hook(s) are disabled in /hooks")
    elif trusted and ok_n < want:
        problems.append(f"{want - ok_n} of {want} hallgoose hooks have no recorded trust")
    if problems:
        hooks = Row("hooks", "Hooks enabled", GAP, "; ".join(problems),
                    "open Codex in this project, trust the project, then review and trust the hallgoose hooks in /hooks")
    else:
        hooks = Row("hooks", "Hooks enabled", UNVERIFIED,
                    f"project trusted, trust recorded for all {want} hooks; Codex re-checks each hook's hash, which only the canary confirms")

    # Effective permissions: what Codex would actually run with.
    layers = [("your config", user_cfg)] + ([("the project config", proj_cfg)] if trusted else [])
    legacy = [n for n, c in layers if "sandbox_mode" in c]
    effective = None
    for _n, c in layers:
        if isinstance(c.get("default_permissions"), str):
            effective = c["default_permissions"]
    extra = []
    if legacy:
        sandbox = Row("sandbox", "Sandbox isolation", GAP,
                      f"sandbox_mode is set in {' and '.join(legacy)}, so Codex ignores default_permissions",
                      f"remove sandbox_mode from {' and '.join(legacy)}")
    elif not trusted:
        sandbox = Row("sandbox", "Sandbox isolation", GAP, "the project layer is not loaded, so the :workspace profile does not apply",
                      "trust the project in Codex")
    elif effective == ":workspace":
        sandbox = Row("sandbox", "Sandbox isolation", UNVERIFIED,
                      "effective profile :workspace (writes anywhere in the workspace; .git, .agents and .codex read-only); "
                      "hooks narrow writes to the scope")
    elif effective == ":danger-full-access":
        sandbox = Row("sandbox", "Sandbox isolation", GAP, "effective profile :danger-full-access: no sandbox",
                      "remove the override so the project's :workspace applies")
    else:
        sandbox = Row("sandbox", "Sandbox isolation", UNVERIFIED, f"effective profile {effective or '(Codex default)'}; doctor does not verify custom profiles yet")
    if exchange.enabled(root) and state.role:
        if state.errors:
            extra.append(Row("profile", "Worktree profile", UNVERIFIED, "check again after restoring the worktree state"))
            return hooks, sandbox, extra
        try:
            expected, writes, wider = profiles.compile_profile(root, state, pol.mode == "strict")
            dest = profiles.path(root)
            if dest.is_symlink() or dest.read_bytes() != expected:
                raise I.InstallError("profile contents differ from the active role and scope")
            detail = f"hallgoose launch selects {profiles.name(root)}. Writable roots: " + ", ".join(map(str, writes))
            if wider:
                detail += ". Broader than these globs: " + ", ".join(wider)
            checked = not legacy and trusted and profiles.verified(root, state)
            if not legacy and trusted:
                sandbox = Row("sandbox", "Sandbox isolation", OK if checked else UNVERIFIED, detail)
            if pol.mode == "strict":
                extra.append(Row("strict", "Strict mode", OK if checked else GAP,
                                 "verified for hallgoose launch" if checked else "refused. " + detail,
                                 "" if checked else "run doctor --verify-sandbox"))
        except (I.InstallError, ValueError, OSError) as e:
            extra.append(Row("profile", "Worktree profile", GAP, str(e), "run worktree adopt again"))
    elif pol.mode == "strict":
        bad = [g for g in state.globs if not exact_for_codex(g)]
        why = (f"the active scope cannot be represented exactly ({', '.join(bad[:3])}), so it would be refused even with a profile"
               if bad else "no scope-compiled profile exists yet. Enable orchestration and adopt a worktree")
        extra.append(Row("strict", "Strict mode", GAP, f"refused: {why}", "use standard mode"))
    return hooks, sandbox, extra


def exact_for_codex(pattern: str) -> bool:
    """True when a permission profile can grant exactly this glob: a plain folder (dir/ or dir/**) or one file."""
    return profiles.exact(pattern)


def _frontmatter_name(f: Path) -> str:
    try:
        text = f.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = re.match(r"\A---\s*\n(.*?)\n---", text, re.S)
    if m:
        n = re.search(r"(?m)^name:\s*['\"]?([^'\"\n]+?)['\"]?\s*$", m.group(1))
        if n:
            return n.group(1).strip()
    return f.stem


def subagent_row(root: str, h: str, pol) -> Row:
    allowed = pol.subagents_for(h)
    opt_ins = [t for t in allowed if t not in pol.allowed_subagents]
    if h == "claude":
        home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or _home() / ".claude")
        agents = {}
        for d in (home / "agents", Path(root) / ".claude" / "agents"):
            if d.is_dir():
                for f in sorted(d.rglob("*.md")):
                    agents[_frontmatter_name(f)] = f
        shadows = [n for n in agents if n in CLAUDE_BUILTIN_AGENTS]
        allowed_shadows = [n for n in shadows if n in allowed]
        found = ", ".join(sorted(agents)) or "none"
        if allowed_shadows:
            return Row("subagent", "Subagent guard", GAP,
                       f"a custom agent takes the built-in name {', '.join(allowed_shadows)} ({agents[allowed_shadows[0]]}), and that name is allowed, "
                       "so the custom agent runs with its own tools", "rename the custom agent, or take the name out of [subagents.claude] allowed")
        builtins = [t for t in allowed if t in CLAUDE_BUILTIN_AGENTS]
        if builtins:
            return Row("subagent", "Subagent guard", UNVERIFIED,
                       f"built-in {', '.join(builtins)} allowed by [subagents.claude]; doctor cannot read a built-in's tools; custom agents: {found}")
        note = f"; custom agents taking built-in names (denied): {', '.join(shadows)}" if shadows else ""
        return Row("subagent", "Subagent guard", OK, f"allowed: {', '.join(allowed) or 'none'}; built-ins denied; custom agents: {found}{note}")
    if h == "codex":
        names = []
        for d in (_codex_home() / "agents", Path(root) / ".codex" / "agents"):
            if d.is_dir():
                for f in sorted(d.glob("*.toml")):
                    data, _ = _toml(f)
                    names.append(str((data or {}).get("name") or f.stem))
        return Row("subagent", "Subagent guard", GAP,
                   f"spawn_agent and Agent are refused until their permissions can be verified. Use separate threads. Agents found: {', '.join(names) or 'none'}")
    return Row("subagent", "Subagent guard", OK,
               f"define_subagent denied; invoke_subagent allows {', '.join(allowed) or 'none'}"
               + (f" (opt-ins: {', '.join(opt_ins)})" if opt_ins else "") + ". Workspace overrides require a verified role worktree")


def harness_rows(root: str, h: str, manifest: dict | None, pol, state, problems: list[str], run_self_test: bool = True) -> list[Row]:
    caps = capabilities(root, h)
    intercept = caps.get("intercept", {})
    not_impl = caps.get("not_implemented", {})
    rows = []
    exe, ver = _version(CLI[h])
    rows.append(Row("cli", "CLI", OK if exe else UNVERIFIED, f"{ver or 'found'} ({exe})" if exe else "not on PATH here"))

    pkg_problems = []
    if manifest is not None:
        mine = {rel for rel, rec in manifest["files"].items() if rec.get("owner") == h}
        pkg_problems = [p for p in problems if any(p.startswith(r) for r in mine)]
    if not caps:
        pkg_problems.append(f"{I.CAPABILITIES.format(h=h)} is missing")
    fp = canary.fingerprint(root, h)
    if fp is None:
        pkg_problems.append(f"no hallgoose hook entries in {canary.HOOK_FILES[h]['config']}")
    if pkg_problems:
        config = canary.HOOK_FILES[h]["config"]
        fix = f"run 'upgrade --from <kit> --dry-run' to check the {h} adapter"
        if any(p.startswith(f"{config} is missing.") for p in pkg_problems):
            fix = I.missing_config_fix(h)
        rows.append(Row("installed", "Hooks installed", GAP, "; ".join(pkg_problems[:3]), fix))
    else:
        rows.append(Row("installed", "Hooks installed", OK, f"{canary.HOOK_FILES[h]['config']} and the wrapper match the manifest"))

    if run_self_test:
        st, detail, fix = self_test(root, h)
        rows.append(Row("wrapper", "Hook command runs", st, detail, fix))

    if h == "claude":
        st, detail, fix = claude_hooks(root)
        hooks = Row("hooks", "Hooks enabled", st, detail, fix)
        sandbox = Row("sandbox", "Sandbox isolation", UNVERIFIED, "not claimed yet: Claude Code's sandbox needs a live check before hallgoose relies on it")
        extra = [Row("strict", "Strict mode", GAP, "refused: no verified sandbox", "use standard mode")] if pol.mode == "strict" else []
    elif h == "codex":
        hooks, sandbox, extra = codex_checks(root, pol, state)
    else:
        hooks = Row("hooks", "Hooks enabled", UNVERIFIED, "Antigravity keeps no hook setting doctor can read; the canary proves the hooks run")
        sandbox = Row("sandbox", "Sandbox isolation", NA, "Antigravity offers no sandbox hallgoose can use")
        extra = [Row("strict", "Strict mode", GAP, "refused: no sandbox", "use standard mode")] if pol.mode == "strict" else []
    rows.append(hooks)

    claimed = [k for k in canary.KINDS if intercept.get(k)]
    can, fresh = _canary_row(root, h, claimed)
    if can.status == OK and hooks.status == UNVERIFIED:
        hooks.status, hooks.detail = OK, hooks.detail + "; the canary shows they run"
    rows.append(can)
    broken = any(r.attention for r in rows if r.id in ("installed", "wrapper", "hooks"))

    def interception(kind, label):
        if not intercept.get(kind):
            if kind in not_impl:
                return Row(kind, label, GAP, f"not implemented: {not_impl[kind]}")
            return Row(kind, label, NA, str(caps.get("unsupported", {}).get(kind, "the harness offers no way to do it")))
        if broken:
            return Row(kind, label, GAP, "claimed, but the hooks are not loading here (see above)")
        if kind in fresh:
            return Row(kind, label, OK, f"verified by the canary ({fresh[kind].get('time', '')})")
        return Row(kind, label, UNVERIFIED, "claimed; the canary verifies it" if kind in canary.KINDS else
                   "claimed; covered by the same hook entry, not verified per tool")

    rows.append(interception("shell", "Shell interception"))
    rows.append(interception("write", "File interception"))
    rows.append(interception("mcp", "MCP interception"))
    sub = interception("subagent", "Subagent guard")
    named = subagent_row(root, h, pol)
    if not intercept.get("subagent"):
        sub.detail = named.detail
    elif broken:
        pass
    elif named.attention:
        sub = named
    else:
        sub.detail = f"{named.detail}" + ("" if sub.status == OK else "; not verified live")
        sub.status = worst(sub.status, named.status)
    rows.append(sub)
    rows.append(sandbox)
    rows += extra
    failure = caps.get("failure", {})
    opens = [k for k, v in failure.items() if v == "fails-open"]
    beyond = [k for k in opens if k != "hook_not_started"]
    if beyond:
        rows.append(Row("failure", "Hook failure safety", GAP,
                        f"known gap: {LABELS[h]} lets a call through when {' or '.join(FAILS_OPEN.get(k, k.replace('_', ' ')) for k in opens)}; "
                        "the wrappers deny every failure they can see"))
    else:
        rows.append(Row("failure", "Hook failure safety", UNVERIFIED,
                        "every wrapper and engine failure denies; a hook the harness never starts fails open, which the canary catches"))
    return rows


# ---------------------------------------------------------------- output

def _symbols(ascii_only: bool | None) -> dict:
    if ascii_only is None:
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        try:
            "\u2713".encode(enc)
            ascii_only = False
        except (UnicodeEncodeError, LookupError):
            ascii_only = True
    return ASCII if ascii_only else SYMBOLS


def render(report: Report, ascii_only: bool | None = None) -> str:
    sym = _symbols(ascii_only)
    out = ["", f"  Hallgoose {__version__}   {report.root}", ""]
    w = 22
    for r in report.general:
        out.append(f"  {r.label:<{w}} {sym[r.status]} {r.detail}")
    hs = list(report.harnesses)
    if hs:
        out.append("")
        cols = [max(len(LABELS[h]), 6) for h in hs]
        out.append("  " + " " * w + " " + "  ".join(f"{LABELS[h]:^{c}}" for h, c in zip(hs, cols)))
        labels = []
        for h in hs:
            for r in report.harnesses[h]:
                if r.label not in labels:
                    labels.append(r.label)
        for label in labels:
            cells = []
            for h, c in zip(hs, cols):
                r = next((x for x in report.harnesses[h] if x.label == label), None)
                cells.append(f"{(sym[r.status] if r else ' '):^{c}}")
            out.append(f"  {label:<{w}} " + "  ".join(cells))
        for h in hs:
            out.append("")
            out.append(f"  {LABELS[h]}")
            for r in report.harnesses[h]:
                out.append(f"    {sym[r.status]} {r.label}: {r.detail}" + (f"\n        fix: {r.fix}" if r.attention else ""))
    if report.remote:
        out.append("")
        out.append("  Remote")
        for r in report.remote:
            out.append(f"    {sym[r.status]} {r.label}: {r.detail}" + (f"\n        fix: {r.fix}" if r.attention else ""))
    fixes = [r for r in report.general if r.attention]
    if fixes:
        out.append("")
        for r in fixes:
            out.append(f"  fix ({r.label}): {r.fix}")
    n = sum(r.attention for r in report.rows())
    out.append("")
    words = {1: "One protection needs", 2: "Two protections need", 3: "Three protections need"}
    if n:
        out.append(f"  HONK. {words.get(n, f'{n} protections need')} your attention.")
    else:
        unverified = sum(r.status == UNVERIFIED for r in report.rows())
        out.append("  Nothing needs your attention." + (f" {unverified} claim(s) are unverified; 'doctor --canary' checks the hooks live."
                                                       if unverified else ""))
    sym_note = "  Legend: " + ", ".join(f"{sym[s]} {t}" for s, t in ((OK, "verified"), (UNVERIFIED, "unverified"),
                                                                      (GAP, "known gap or problem"), (NA, "not available")))
    out.append(sym_note)
    return "\n".join(out) + "\n"


def canary_text(root: str, harnesses: list[str], label: str = "") -> str:
    name = label or canary.UNLABELLED
    lines = ["", "  hallgoose canary: proves each harness really runs the hook, in the cockpit you use.", "",
             f"  Cockpit: {name}" + ("" if label else " (name it: 'doctor --canary --cockpit terminal', 't3code', 'vscode', ...)"),
             "  Start each harness in this worktree from that cockpit, paste its prompt, then run",
             "  'hallgoose doctor' again. Only a deny by the canary rule leaves a receipt, kept for this",
             "  worktree and cockpit, and it counts until the hook changes. The cockpit name is the one you",
             "  chose here; doctor cannot prove which program started the harness.", ""]
    for h in harnesses:
        lines.append(f"  {LABELS[h]}:")
        lines.append(f"    {canary.prompt(h, label)}")
        got = canary.receipts(root, h).get(name, {})
        fp = canary.fingerprint(root, h)
        for k in canary.KINDS:
            r = got.get(k)
            state = "not run" if not r else ("verified " + r.get("time", "") if r.get("fingerprint") == fp else "stale (the hook changed)")
            lines.append(f"      {k}: {state}")
        lines.append("")
    lines.append("  If a canary write is NOT denied, that harness and cockpit pair runs with only pre-commit and CI")
    lines.append("  behind it until you fix it.")
    return "\n".join(lines) + "\n"


def run(root_arg: str | None, json_out: bool = False, remote: bool = False, show_canary: bool = False,
        ascii_only: bool | None = None, self_test_hooks: bool = True, cockpit: str = "", verify_sandbox: bool = False) -> int:
    root = os.path.abspath(root_arg or os.getcwd())
    top = _git(root, "rev-parse", "--show-toplevel")
    if top:
        root = os.path.abspath(top)
    try:
        manifest = I.read_manifest(Path(root))
    except I.InstallError as e:
        print(f"ERROR: {e}")
        return 1
    if manifest is None and not (Path(root) / ".hallgoose").is_dir():
        print(f"hallgoose is not installed in {root}.")
        return 1
    harnesses = [h for h in I.HARNESSES if (manifest and h in manifest["packages"]) or
                 (manifest is None and (Path(root) / I.CAPABILITIES.format(h=h)).is_file())]
    if cockpit and not canary.CANARY_LABEL.fullmatch(cockpit):
        print(f"ERROR: a cockpit name is 1 to 32 lowercase letters, digits or '-' (got '{cockpit}')")
        return 2
    if show_canary or cockpit:
        sys.stdout.write(canary_text(root, harnesses, cockpit))
        return 0
    pol = load_policy(Path(root) / ".hallgoose")
    state = load_state(root)
    report = Report(root)
    problems = I.integrity(Path(root), manifest) if manifest is not None else []
    probe = None
    if verify_sandbox:
        try:
            # A failed recheck must invalidate any previous success, including failed preconditions.
            profiles.receipt(root).unlink(missing_ok=True)
            if problems or pol.errors or not exchange.enabled(root) or not state.role or "codex" not in harnesses:
                raise I.InstallError("a clean Codex install and an assigned role are required")
            hooks, _, _ = codex_checks(root, pol, state)
            if hooks.status == GAP:
                raise I.InstallError(hooks.detail)
            profiles.verify(root, state)
            probe = Row("probe", "Codex sandbox probe", OK, "effective roots and live write checks passed")
        except (ValueError, OSError, I.InstallError, subprocess.SubprocessError) as e:
            probe = Row("probe", "Codex sandbox probe", GAP, str(e), "resolve the failure before using strict mode")
    report.general = general(root, manifest, pol, state, harnesses, problems)
    if probe:
        report.general.append(probe)
    for h in harnesses:
        report.harnesses[h] = harness_rows(root, h, manifest, pol, state, problems, run_self_test=self_test_hooks)
    if remote:
        from . import remote as R
        report.remote = R.check(root)
    if json_out:
        sys.stdout.write(json.dumps(report.to_json(), indent=2) + "\n")
    else:
        text = render(report, ascii_only)
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:
            sys.stdout.write(render(report, True))
    return 1 if any(r.attention for r in report.rows()) else 0
