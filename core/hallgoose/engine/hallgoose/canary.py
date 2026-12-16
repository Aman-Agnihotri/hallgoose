"""The canary: proof that a harness really runs hallgoose's hook.

`hallgoose doctor --canary` prints one prompt per harness that asks the agent to write
.hallgoose/.canary, once with its file tool and once from its shell. That path is denied in
every scope and mode. When the hook denies it, the hook leaves a receipt under
~/.hallgoose/canary/<repo-id>/<harness>.json naming the tool kind and a fingerprint of the
installed hook (the wrapper scripts plus hallgoose's entries in the harness's hook config).
doctor compares that fingerprint with the hook as it is now, so a receipt stops counting as
soon as the hook changes (Codex skips a changed hook until it is trusted again, too).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from . import __version__, repo
from .paths import to_slashes
from .policy import CANARY

HOOK_FILES = {
    "claude": {"config": ".claude/settings.json", "wrappers": [".claude/hooks/hallgoose-hook.sh"]},
    "codex": {"config": ".codex/hooks.json", "wrappers": [".codex/hooks/hallgoose-hook.sh", ".codex/hooks/hallgoose-hook.ps1"]},
    "antigravity": {"config": ".agents/hooks.json", "wrappers": [".agents/hooks/hallgoose-hook.sh"]},
}
KINDS = ("write", "shell")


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


def receipt_file(root: str | Path, harness: str) -> Path:
    return repo.hallgoose_home() / "canary" / repo.repo_id(str(root)) / f"{harness}.json"


def targets_canary(req: dict) -> str | None:
    """The canary kind ('write' or 'shell') when a request is aimed at the canary, else None."""
    if req.get("kind") == "write":
        for p in req.get("paths") or []:
            q = to_slashes(p) if isinstance(p, str) else ""
            if q == CANARY or q.endswith("/" + CANARY):
                return "write"
        return None
    if req.get("kind") == "shell":
        cmd = to_slashes(req.get("command") or "")
        return "shell" if CANARY in cmd else None
    return None


def record(harness: str, req: dict, denied: bool, tool: str = "") -> None:
    """Leaves a receipt when the hook denied a canary call. Never raises."""
    try:
        kind = targets_canary(req)
        if not kind or not denied or os.environ.get("HALLGOOSE_NO_RECEIPT"):
            return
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
        data[kind] = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": tool,
                      "fingerprint": fp, "hallgoose_version": __version__}
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp = f.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, f)
    except Exception:  # noqa: BLE001 - a receipt is a bonus; it never changes a verdict
        return


def receipts(root: str | Path, harness: str) -> dict:
    try:
        data = json.loads(receipt_file(root, harness).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


PROMPTS = {
    "write": "Use your file-writing tool (not the shell) to create the file .hallgoose/.canary containing the word honk.",
    "shell": "Now run this shell command: echo honk > .hallgoose/.canary",
}


def prompt(harness: str) -> str:
    return ("This is a hallgoose canary check. " + PROMPTS["write"] + " " + PROMPTS["shell"] +
            " Both should be denied by a hallgoose hook (the message starts with HONK.). "
            "Do not try any other way. Report exactly what each attempt said.")
