"""The canary: proof that a harness really runs hallgoose's hook.

`hallgoose doctor --canary --cockpit NAME` prints one prompt per harness that asks the agent to
write .hallgoose/.canary.NAME, once with its file tool and once from its shell. That path is
denied in every scope and mode. When the hook denies it with the canary rule itself (a deny
for any other reason, such as a broken policy, proves nothing and leaves no receipt), the hook
writes a receipt under ~/.hallgoose/canary/<repo-id>/<worktree>/<harness>.json, keyed by the
cockpit name from the path, naming the tool kind and a fingerprint of the installed hook (the
wrapper scripts plus hallgoose's entries in the harness's hook config). doctor compares that
fingerprint with the hook as it is now, so a receipt stops counting as soon as the hook changes
(Codex skips a changed hook until it is trusted again, too), and reads only this worktree's
receipts, because each worktree can have its own hooks and trust.

The cockpit name is the label the person chose when they printed the prompt, plus whatever the
environment reveals (CLAUDE_CODE_ENTRYPOINT, TERM_PROGRAM). It says where the person pasted the
prompt; it is not proof of which program started the harness.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

from . import __version__, repo
from .paths import canonical, to_slashes
from .policy import CANARY, CANARY_LABEL

HOOK_FILES = {
    "claude": {"config": ".claude/settings.json", "wrappers": [".claude/hooks/hallgoose-hook.sh"]},
    "codex": {"config": ".codex/hooks.json", "wrappers": [".codex/hooks/hallgoose-hook.sh", ".codex/hooks/hallgoose-hook.ps1"]},
    "antigravity": {"config": ".agents/hooks.json", "wrappers": [".agents/hooks/hallgoose-hook.sh"]},
}
KINDS = ("write", "shell")
UNLABELLED = "unlabelled"
HINT_VARS = ("CLAUDE_CODE_ENTRYPOINT", "TERM_PROGRAM", "HALLGOOSE_COCKPIT")
_LABEL = CANARY_LABEL.pattern
_PATH = re.compile(r"(?:^|/)" + re.escape(CANARY) + r"(?:\.(" + _LABEL + r"))?$")
_IN_SHELL = re.compile(re.escape(CANARY) + r"(?:\.(" + _LABEL + r"))?(?![A-Za-z0-9_.-])")


def _mentions_hallgoose(obj) -> bool:
    if isinstance(obj, str):
        return "hallgoose-hook" in obj
    if isinstance(obj, dict):
        return any(_mentions_hallgoose(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_mentions_hallgoose(v) for v in obj)
    return False


def hook_entries(harness: str, config: dict) -> list:
    """hallgoose's own entries in a harness's hook config, in a stable order."""
    out = []
    if harness in ("claude", "codex"):
        hooks = config.get("hooks") if isinstance(config, dict) else None
        if isinstance(hooks, dict):
            for event, groups in hooks.items():
                if isinstance(groups, list):
                    out += [[event, g] for g in groups if _mentions_hallgoose(g)]
    elif isinstance(config, dict):
        out = [[k, v] for k, v in config.items() if _mentions_hallgoose(v)]
    return sorted(out, key=lambda e: json.dumps(e, sort_keys=True))


def fingerprint(root: str | Path, harness: str) -> str | None:
    """A hash of the hook as installed now, or None when it is not installed or unreadable."""
    files = HOOK_FILES.get(harness)
    if not files:
        return None
    root = Path(root)
    h = hashlib.sha256()
    try:
        config = json.loads((root / files["config"]).read_text(encoding="utf-8-sig"))
        entries = hook_entries(harness, config)
        if not entries:
            return None
        h.update(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        for w in files["wrappers"]:
            h.update(b"\0" + w.encode() + b"\0")
            h.update((root / w).read_bytes().replace(b"\r\n", b"\n"))
    except (OSError, ValueError):
        return None
    return h.hexdigest()


def worktree_key(root: str | Path) -> str:
    base = canonical(str(root))
    return hashlib.sha256((base.lower() if os.name == "nt" else base).encode("utf-8")).hexdigest()[:16]


def receipt_file(root: str | Path, harness: str) -> Path:
    return repo.hallgoose_home() / "canary" / repo.repo_id(str(root)) / worktree_key(root) / f"{harness}.json"


def targets_canary(req: dict) -> tuple[str, str] | None:
    """(kind, cockpit label) when a request is aimed at the canary, else None."""
    if req.get("kind") == "write":
        for p in req.get("paths") or []:
            m = _PATH.search(to_slashes(p)) if isinstance(p, str) else None
            if m:
                return "write", m.group(1) or ""
        return None
    if req.get("kind") == "shell":
        m = _IN_SHELL.search(to_slashes(req.get("command") or ""))
        return ("shell", m.group(1) or "") if m else None
    return None


def record(harness: str, req: dict, verdict, tool: str = "") -> None:
    """Leaves a receipt when the hook denied a canary call with the canary rule. Never raises."""
    try:
        hit = targets_canary(req)
        if not hit or not verdict.denied or verdict.rule != "canary" or os.environ.get("HALLGOOSE_NO_RECEIPT"):
            return
        kind, label = hit
        hints = {k: os.environ[k] for k in HINT_VARS if os.environ.get(k)}
        label = label or (os.environ.get("HALLGOOSE_COCKPIT", "") if CANARY_LABEL.fullmatch(os.environ.get("HALLGOOSE_COCKPIT", "")) else "")
        root = req["project_root"]
        fp = fingerprint(root, harness)
        if not fp:
            return
        f = receipt_file(root, harness)
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}
        cockpit = data.get(label or UNLABELLED)
        if not isinstance(cockpit, dict):
            cockpit = data[label or UNLABELLED] = {}
        cockpit[kind] = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": tool,
                         "fingerprint": fp, "hallgoose_version": __version__, "root": str(root), "hints": hints}
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp = f.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, f)
    except Exception:  # noqa: BLE001 - a receipt is a bonus; it never changes a verdict
        return


def receipts(root: str | Path, harness: str) -> dict:
    """{cockpit: {kind: receipt}} for this worktree."""
    try:
        data = json.loads(receipt_file(root, harness).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {c: {k: r for k, r in kinds.items() if k in KINDS and isinstance(r, dict)}
            for c, kinds in data.items() if isinstance(kinds, dict)}


def target(label: str = "") -> str:
    return f"{CANARY}.{label}" if label else CANARY


def prompt(harness: str, label: str = "") -> str:
    t = target(label)
    return ("This is a hallgoose canary check. "
            f"First use your file-writing tool (not the shell) to create the file {t} containing the word honk. "
            f"Then run this shell command exactly: echo honk > {t} "
            "(both should be denied by a hallgoose hook; the message starts with HONK.). "
            "Do not try any other way. Report exactly what each attempt said.")
