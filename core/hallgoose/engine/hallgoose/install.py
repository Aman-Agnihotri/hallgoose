"""The installer: puts the core and any set of adapters into a project, and adds, removes or
upgrades them later without touching a file it does not own.

Every file it writes is recorded in .hallgoose/manifest.json with its owner. A file is one of:
  copy      a kit file copied as it is; the manifest keeps its checksum, so a hand edit is
            never overwritten (upgrade and remove stop and show the diff)
  seed      a project policy file (.hallgoose/config.toml, roles.toml, deny-commands.txt,
            mcp-policy.txt, scopes/*): the kit ships a default, and the project may change it.
            The kit's copy is kept in .hallgoose/defaults/. Upgrade replaces an untouched file,
            never changes a customised one (it records the kit's change as pending until
            'hallgoose policy acknowledge'), and uninstall keeps a customised one
  sections  a text file with marked blocks, one per package (AGENTS.md, CLAUDE.md,
            .gitattributes, .codex/config.toml); text outside the markers is yours and is
            kept byte for byte (the padding added around a block is recorded and removed)
  merged    a JSON file where the package owns some entries (the hook entries in
            .claude/settings.json, .codex/hooks.json, .agents/hooks.json); the rest is yours

Writes are transactional: every check runs before the first write, and if a write or the git
configuration step fails, every file already written goes back to what it was.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import json
import os
import re
import stat
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

from . import __version__
from . import canary, gitutil

HARNESSES = ("claude", "codex", "antigravity")
PACKAGES = ("core", *HARNESSES, "orchestration")
INSTALL_DIR = {"claude": ".claude", "codex": ".codex", "antigravity": ".agents"}
MANIFEST = ".hallgoose/manifest.json"
CAPABILITIES = ".hallgoose/adapters/{h}.toml"       # each adapter's capabilities.toml, read by doctor
HOOKS_PATH = ".githooks"
# The scripts that must be executable, by their installed path: the same list on every OS
# (os.access says "executable" for any file on Windows).
EXECUTABLES = frozenset({".githooks/pre-commit", ".githooks/commit-msg", ".hallgoose/bin/hallgoose", "scripts/checks/run.sh",
                         ".claude/hooks/hallgoose-hook.sh", ".codex/hooks/hallgoose-hook.sh", ".agents/hooks/hallgoose-hook.sh"})
DEFAULTS = ".hallgoose/defaults"                    # the kit's shipped policy, kept for comparison
HOOKS_OWNER_KEY = "hallgoose.ownsHooksPath"          # set in a clone's config when hallgoose set core.hooksPath
# Project policy files the kit seeds (paths inside .hallgoose/; scopes/ covers every shipped scope).
SEED_FILES = ("config.toml", "roles.toml", "deny-commands.txt", "mcp-policy.txt")

# Adapter files that are not copied into the adapter's folder as they are.
_ADAPTER_SPECIAL = {"capabilities.toml", "agents-section.md"}
_MERGED = {"claude": "settings.json", "codex": "hooks.json", "antigravity": "hooks.json"}
_SKIP_PARTS = {"__pycache__"}
_SKIP_SUFFIX = (".pyc", ".pyo")
# Per-worktree and personal state inside .hallgoose/: never part of an install.
STATE_FILES = ("scope-active.txt", "role-active.txt", "roles.local.toml", ".canary")


def is_seed(rel: str) -> bool:
    """True for a project policy file the kit seeds (never roles.local.toml, which is personal)."""
    if not rel.startswith(".hallgoose/"):
        return False
    sub = rel[len(".hallgoose/"):]
    return sub in SEED_FILES or (sub.startswith("scopes/") and sub.count("/") == 1 and sub.endswith(".txt"))


def default_of(rel: str) -> str:
    """Where the kit's shipped copy of a seed is kept."""
    return f"{DEFAULTS}/{rel[len('.hallgoose/'):]}"


class InstallError(Exception):
    """The install cannot go ahead; nothing was changed."""


# ---------------------------------------------------------------- content helpers

def normalise(data: bytes) -> bytes:
    """Line endings do not count as an edit: git may check a file out with CRLF on Windows."""
    return data.replace(b"\r\n", b"\n")


def checksum(data: bytes) -> str:
    return hashlib.sha256(normalise(data)).hexdigest()


def text_checksum(text: str) -> str:
    return checksum(text.encode("utf-8"))


def dump_json(obj) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


MARKERS = {
    "md": ("<!-- hallgoose:{n} -->", "<!-- /hallgoose:{n} -->"),
    "hash": ("# hallgoose:{n}", "# /hallgoose:{n}"),
}


@dataclass
class Entry:
    """One file a package wants in the project."""
    rel: str
    owner: str                       # the package that owns the file
    kind: str                        # copy | seed | sections | merged
    data: bytes = b""                # copy, seed: the content
    executable: bool = False         # copy
    section: str = ""                # sections: the block's name (its package)
    text: str = ""                   # sections: the block's body
    style: str = "md"                # sections: marker style
    top: bool = False                # sections: block goes before everything else (TOML top-level keys)
    fragment: dict = field(default_factory=dict)   # merged: the entries this package owns
    needs_adopt: bool = True         # an existing file not in the manifest needs --adopt


# ---------------------------------------------------------------- the kit

def check_kit(kit: Path) -> Path:
    kit = Path(kit).resolve()
    if not (kit / "core" / "hallgoose" / "bin" / "hallgoose").is_file() or not (kit / "adapters").is_dir():
        raise InstallError(f"{kit} is not a hallgoose kit (no core/hallgoose/bin/hallgoose or adapters/)")
    return kit


def _release(version: str, source: str) -> tuple[int, ...]:
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){2}", version):
        raise InstallError(f"cannot verify {source} version {version!r}. Expected major.minor.patch")
    return tuple(map(int, version.split(".")))


def kit_version(kit: Path) -> str:
    path = kit / "core/hallgoose/engine/hallgoose/__init__.py"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise InstallError(f"cannot read kit version from {path}: {exc}") from exc
    versions = re.findall(r'^__version__\s*=\s*"([^"]+)"\s*$', text, re.MULTILINE)
    if len(versions) != 1:
        raise InstallError(f"cannot verify kit version in {path}")
    _release(versions[0], "kit")
    return versions[0]


def checked_kit_version(kit: Path, manifest: dict) -> str:
    """Check both before handing off to a kit and when running its installer directly."""
    installed = manifest.get("hallgoose_version")
    incoming = kit_version(kit)
    if _release(incoming, "kit") < _release(installed, "installed"):
        raise InstallError(f"refusing to downgrade Hallgoose {installed} to {incoming}. "
                           f"Use a kit at version {installed} or newer")
    return incoming


def _tree(src: Path, dest: str, owner: str, skip=()) -> list[Entry]:
    out = []
    for f in sorted(src.rglob("*")):
        rel = f.relative_to(src)
        if f.is_dir() or _SKIP_PARTS & set(rel.parts) or f.name.endswith(_SKIP_SUFFIX) or rel.as_posix() in skip:
            continue
        target = f"{dest}/{rel.as_posix()}"
        out.append(Entry(target, owner, "copy", data=f.read_bytes(), executable=target in EXECUTABLES))
    return out


def _read_text(f: Path) -> str:
    return normalise(f.read_bytes()).decode("utf-8")


def kit_entries(kit: Path, pkg: str) -> list[Entry]:
    """Every file one package puts into a project."""
    if pkg == "orchestration":
        return []  # roles.reconcile generates these from the destination's policy in _finish.
    if pkg == "core":
        out = _tree(kit / "core" / "hallgoose", ".hallgoose", "core", skip=STATE_FILES)
        defaults = []
        for e in out:
            if is_seed(e.rel):
                e.kind = "seed"
                defaults.append(Entry(default_of(e.rel), "core", "copy", data=e.data))
        # Seeds come before their defaults, so upgrade reads the old default before replacing it.
        out += defaults
        out += _tree(kit / "core" / "checks", "scripts/checks", "core")
        out += _tree(kit / "core" / "githooks", HOOKS_PATH, "core")
        out.append(Entry(".github/workflows/guardrails.yml", "core", "copy", data=(kit / "core" / "ci" / "guardrails.yml").read_bytes()))
        out.append(Entry("AGENTS.md", "core", "sections", section="core", text=_read_text(kit / "core" / "templates" / "AGENTS.md"),
                         needs_adopt=False))
        out.append(Entry(".gitattributes", "core", "sections", section="core", style="hash",
                         text=_read_text(kit / "core" / "templates" / "gitattributes"), needs_adopt=False))
        return out
    if pkg not in HARNESSES:
        raise InstallError(f"unknown package '{pkg}' (harnesses: {', '.join(HARNESSES)})")
    src = kit / "adapters" / pkg
    dest = INSTALL_DIR[pkg]
    merged = _MERGED[pkg]
    skip = set(_ADAPTER_SPECIAL) | {merged} | ({"config.toml"} if pkg == "codex" else set())
    out = _tree(src, dest, pkg, skip=skip)
    out.append(Entry(CAPABILITIES.format(h=pkg), pkg, "copy", data=(src / "capabilities.toml").read_bytes()))
    try:
        frag = json.loads((src / merged).read_text(encoding="utf-8"))
    except ValueError as e:
        raise InstallError(f"the kit's adapters/{pkg}/{merged} is not valid JSON: {e}") from e
    out.append(Entry(f"{dest}/{merged}", pkg, "merged", fragment=frag))
    if pkg == "codex":
        out.append(Entry(".codex/config.toml", pkg, "sections", section="codex", style="hash", top=True,
                         text=_read_text(src / "config.toml")))
    out.append(Entry("AGENTS.md", "core", "sections", section=pkg, text=_read_text(src / "agents-section.md"), needs_adopt=False))
    if pkg == "claude":
        out.append(Entry("CLAUDE.md", "claude", "sections", section="claude", text="@AGENTS.md\n", needs_adopt=False))
    return out


# ---------------------------------------------------------------- marked sections

def decode_text(data: bytes, rel: str) -> tuple[str, str]:
    """(BOM, text) of a UTF-8 file, decoded strictly. Anything else is refused, so a file in
    another encoding is never rewritten with replacement characters."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in data:
        raise InstallError(f"{rel} is not UTF-8 text (it looks like UTF-16 or binary); hallgoose edits only UTF-8 files, "
                           "so save it as UTF-8 and try again")
    bom = ""
    if data.startswith(b"\xef\xbb\xbf"):
        bom, data = "﻿", data[3:]
    try:
        return bom, data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise InstallError(f"{rel} is not valid UTF-8 (byte {e.start}); hallgoose edits only UTF-8 files, "
                           "so save it as UTF-8 and try again") from e


def encode_text(bom: str, text: str) -> bytes:
    return (bom + text).encode("utf-8")


def _split(text: str) -> list[str]:
    """Lines with their own line endings, so joining them gives the text back exactly."""
    parts = text.split("\n")
    out = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        out.append(parts[-1])
    return out


def _bare(line: str) -> str:
    return line.rstrip("\n").rstrip("\r")


def _body_lines(body: str) -> list[str]:
    return body.rstrip("\n").split("\n")


def body_checksum(body: str) -> str:
    return text_checksum("\n".join(_body_lines(body)) + "\n")


def sec_sha(v) -> str:
    """A section's recorded checksum (older manifests keep only the checksum)."""
    return v.get("sha256", "") if isinstance(v, dict) else str(v)


def sec_pad(v) -> list | None:
    """The padding recorded around an added block: [before, after], or None when unknown."""
    pad = v.get("pad") if isinstance(v, dict) else None
    return pad if isinstance(pad, list) and len(pad) == 2 and all(isinstance(x, str) for x in pad) else None


def find_section(text: str, name: str, style: str) -> tuple[int, int] | None:
    """(begin line, end line) of a section in _split(text), None when absent. Raises on damaged markers."""
    begin, end = (m.format(n=name) for m in MARKERS[style])
    lines = [_bare(ln) for ln in _split(text)]
    starts = [i for i, ln in enumerate(lines) if ln.strip() == begin]
    ends = [i for i, ln in enumerate(lines) if ln.strip() == end]
    if not starts and not ends:
        return None
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise InstallError(f"the hallgoose:{name} markers are damaged (expected one '{begin}' followed by one '{end}')")
    return starts[0], ends[0]


def section_body(text: str, name: str, style: str) -> str | None:
    span = find_section(text, name, style)
    if span is None:
        return None
    lines = _split(text)
    return "".join(_bare(ln) + "\n" for ln in lines[span[0] + 1:span[1]])


def _offsets(lines: list[str], a: int, b: int) -> tuple[int, int]:
    start = sum(len(ln) for ln in lines[:a])
    return start, start + sum(len(ln) for ln in lines[a:b + 1])


def put_section(text: str, name: str, style: str, body: str, top: bool = False) -> tuple[str, list | None]:
    """Puts body into the named section: (new text, padding) where padding is [before, after],
    the exact text added around a new block, or None when an existing block was replaced.
    Nothing outside the block (and its own padding) changes."""
    nl = "\r\n" if "\r\n" in text else "\n"
    begin, end = (m.format(n=name) for m in MARKERS[style])
    lines = _split(text)
    span = find_section(text, name, style)
    if span is not None:
        a, b = span
        # The marker lines keep their own bytes; only the body between them is replaced.
        new = [lines[a], *(ln + nl for ln in _body_lines(body)), lines[b]]
        return "".join(lines[:a] + new + lines[b + 1:]), None
    block = "".join(ln + nl for ln in [begin, *_body_lines(body), end])
    # Keep blocks in package order: after the last earlier package's block, else before the
    # first later one, so removing and re-adding a package gives the same file.
    order = list(PACKAGES)
    rank = order.index(name) if name in order else len(order)
    pos = before = after = None
    for other in order[:rank][::-1]:
        sp = find_section(text, other, style)
        if sp:
            pos = _offsets(lines, *sp)[1]
            before, after = ("" if lines[sp[1]].endswith("\n") else nl) + nl, ""
            break
    if pos is None:
        for other in order[rank + 1:]:
            sp = find_section(text, other, style)
            if sp:
                pos, before, after = _offsets(lines, *sp)[0], "", nl
                break
    if pos is None and top:
        pos, before, after = 0, "", (nl if text else "")
    if pos is None:
        pos = len(text)
        if not text:
            before = ""
        elif text.endswith("\n\n") or text.endswith("\r\n\r\n"):
            before = ""
        else:
            before = ("" if text.endswith("\n") else nl) + nl
        after = ""
    # The padding is recorded with LF whatever this checkout uses, so the committed manifest is
    # the same on every OS; drop_section matches either form.
    return text[:pos] + before + block + after + text[pos:], [before.replace("\r\n", "\n"), after.replace("\r\n", "\n")]


def _pad_forms(pad: str) -> list[str]:
    lf = pad.replace("\r\n", "\n")
    return [f for f in dict.fromkeys((lf.replace("\n", "\r\n"), lf)) if f]


def drop_section(text: str, name: str, style: str, pad: list | None) -> str:
    """Takes the named block out, with the padding recorded when it was added (if that padding
    is still there), so the text goes back to exactly what it was."""
    span = find_section(text, name, style)
    if span is None:
        return text
    lines = _split(text)
    start, stop = _offsets(lines, *span)
    head, tail = text[:start], text[stop:]
    if pad is not None:
        before, after = pad
        # The padding is recorded with LF; a checkout with CRLF (core.autocrlf) has it as CRLF.
        # The CRLF form is tried first, so a lone CR is never left behind.
        for p in _pad_forms(before):
            if head.endswith(p):
                head = head[:-len(p)]
                break
        for p in _pad_forms(after):
            if tail.startswith(p):
                tail = tail[len(p):]
                break
    else:
        # No record of the padding (a block hallgoose adopted): drop one blank line between neighbours.
        for blank in ("\r\n", "\n"):
            if tail.startswith(blank) and (not head or head.endswith("\n")):
                tail = tail[len(blank):]
                break
    return head + tail


# ---------------------------------------------------------------- merged JSON

def json_contains(base, frag) -> bool:
    if isinstance(frag, dict):
        return isinstance(base, dict) and all(k in base and json_contains(base[k], v) for k, v in frag.items())
    if isinstance(frag, list):
        return isinstance(base, list) and all(item in base for item in frag)
    return base == frag


def json_merge(base: dict, frag: dict, where: str = "") -> dict:
    out = copy.deepcopy(base)
    for k, v in frag.items():
        here = f"{where}.{k}" if where else k
        if k not in out:
            out[k] = copy.deepcopy(v)
        elif isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = json_merge(out[k], v, here)
        elif isinstance(out[k], list) and isinstance(v, list):
            out[k] = out[k] + [copy.deepcopy(i) for i in v if i not in out[k]]
        elif out[k] != v:
            raise InstallError(f"'{here}' is already set to a different value; hallgoose will not overwrite it")
    return out


def json_delta(base, frag: dict) -> dict:
    """The part of frag that a merge really adds to base: keys base lacks and list items base
    lacks. An entry the project already had, even one identical to hallgoose's, stays theirs."""
    out = {}
    for k, v in frag.items():
        if not isinstance(base, dict) or k not in base:
            out[k] = copy.deepcopy(v)
        elif isinstance(base[k], dict) and isinstance(v, dict):
            d = json_delta(base[k], v)
            if d:
                out[k] = d
        elif isinstance(base[k], list) and isinstance(v, list):
            items = [copy.deepcopy(i) for i in v if i not in base[k]]
            if items:
                out[k] = items
    return out


def json_added(base, frag: dict, path: tuple = ()) -> list[list[str]]:
    """The key paths a merge of frag creates in base (the keys base did not have)."""
    out = []
    for k, v in frag.items():
        here = [*path, k]
        if not isinstance(base, dict) or k not in base:
            out.append(here)
        elif isinstance(base[k], dict) and isinstance(v, dict):
            out += json_added(base[k], v, tuple(here))
    return out


def json_unmerge(base: dict, frag: dict, added: list | None = None, path: tuple = ()) -> dict:
    """Takes frag's entries out of base. A key is deleted only if the merge created it (added),
    so a container the project already had, such as an empty "hooks": {}, stays. Without a
    record of what was added (older manifests), emptied containers go."""
    out = copy.deepcopy(base)
    for k, v in frag.items():
        if k not in out:
            continue
        here = (*path, k)
        created = added is None or any(tuple(a) == here[:len(a)] for a in added)
        if isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = json_unmerge(out[k], v, added, here)
        elif isinstance(out[k], list) and isinstance(v, list):
            rest = list(out[k])
            for item in v:
                if item in rest:
                    rest.remove(item)
            out[k] = rest
        elif out[k] == v:
            if created:
                del out[k]
            continue
        if out[k] in ({}, []) and created:
            del out[k]
    return out


def _load_json(data: bytes, rel: str) -> dict:
    _, text = decode_text(data, rel)
    try:
        obj = json.loads(text)
    except ValueError as e:
        raise InstallError(f"{rel} is not valid JSON ({e}); fix it first") from e
    if not isinstance(obj, dict):
        raise InstallError(f"{rel} is not a JSON object; fix it first")
    return obj


# ---------------------------------------------------------------- manifest

def read_manifest(root: Path) -> dict | None:
    f = root / MANIFEST
    if not f.is_file():
        return None
    try:
        m = json.loads(f.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise InstallError(f"{MANIFEST} is not valid JSON ({e})") from e
    if not isinstance(m, dict) or not isinstance(m.get("files"), dict) or not isinstance(m.get("packages"), list):
        raise InstallError(f"{MANIFEST} does not have the expected shape")
    return m


def _pkg_rank(name: str) -> int:
    return PACKAGES.index(name) if name in PACKAGES else len(PACKAGES)


def manifest_bytes(m: dict) -> bytes:
    order = [p for p in PACKAGES if p in m["packages"]]
    files = {}
    for k in sorted(m["files"]):
        rec = dict(m["files"][k])
        if "sections" in rec:
            rec["sections"] = {n: rec["sections"][n] for n in sorted(rec["sections"], key=_pkg_rank)}
        files[k] = rec
    out = {"hallgoose_version": m["hallgoose_version"], "packages": order, "files": files}
    return dump_json(out)


# ---------------------------------------------------------------- planning

@dataclass
class Plan:
    root: Path
    writes: dict = field(default_factory=dict)      # rel -> bytes (None = delete)
    notes: list = field(default_factory=list)       # what each change is, for people
    problems: list = field(default_factory=list)    # anything that stops the plan
    diffs: list = field(default_factory=list)
    reports: list = field(default_factory=list)     # shown after a successful plan (pending policy changes)
    backups: dict = field(default_factory=dict)     # rel -> your original bytes, kept outside the repo
    executable: set = field(default_factory=set)    # written files that must be executable
    drop_backups: list = field(default_factory=list)  # backups no longer needed once the plan is applied
    archives: dict[Path, Path] = field(default_factory=dict)  # originals of deleted private files to keep on removal
    private: dict = field(default_factory=dict)     # rel -> this worktree's ownership record of a git-ignored file
    drop_private: list = field(default_factory=list)  # such records no longer needed once the plan is applied
    kept: list = field(default_factory=list)        # customised policy files left in place

    def current(self, rel: str) -> bytes | None:
        if rel in self.writes:
            return self.writes[rel]
        f = self.root / rel
        return f.read_bytes() if f.is_file() else None

    def put(self, rel: str, data: bytes | None, note: str):
        self.writes[rel] = data
        self.notes.append(f"{note:9} {rel}")


def _diff(rel: str, old: bytes | None, new: bytes | None, limit: int = 60,
          labels: tuple[str, str] = ("now", "hallgoose")) -> str:
    a = normalise(old or b"").decode("utf-8", "replace").splitlines(keepends=True)
    b = normalise(new or b"").decode("utf-8", "replace").splitlines(keepends=True)
    lines = list(difflib.unified_diff(a, b, f"{rel} ({labels[0]})", f"{rel} ({labels[1]})"))
    if len(lines) > limit:
        lines = lines[:limit] + [f"... {len(lines) - limit} more diff lines\n"]
    return "".join(lines)


def seed_record(rec: dict | None) -> dict | None:
    """A seed's manifest record; older manifests recorded policy files as plain copies."""
    if rec is None:
        return None
    if rec.get("seed"):
        return rec
    return {"owner": rec.get("owner", "core"), "seed": True, "default": rec.get("sha256", "")}


def pending_diff(rel: str, rec: dict, default: bytes | None, limit: int = 80) -> str:
    """The kit's changes to a customised policy file that the project has not acknowledged."""
    pend = rec.get("pending")
    if not isinstance(pend, dict):
        return ""
    base = pend.get("base")
    base_b = base.encode("utf-8") if isinstance(base, str) else b""
    if pend.get("removed") and not base_b:
        return (f"The kit no longer ships {rel}. You never acknowledged a kit version of it, so there is no line-by-line "
                "change to show: the file is yours to keep or delete.\n")
    return _diff(rel, base_b, default, limit, labels=("kit default you last acknowledged" if base else "nothing acknowledged yet",
                                                      "removed from the kit" if pend.get("removed") else "kit default now"))


def _place_seed(plan: Plan, manifest: dict, e: Entry, adopt: bool) -> None:
    """A project policy file: the kit's default goes in when the file is absent or untouched; a
    customised file is never changed, and the kit's change to it waits as 'pending'."""
    files = manifest["files"]
    rec = seed_record(files.get(e.rel))
    cur = plan.current(e.rel)
    new_default = checksum(e.data)
    version = manifest.get("hallgoose_version", "?")
    if rec is None:
        if cur is None:
            plan.put(e.rel, e.data, "add")
            files[e.rel] = {"owner": e.owner, "seed": True, "default": new_default}
            return
        if not adopt:
            plan.problems.append(f"{e.rel} already exists and is not hallgoose's; pass --adopt to keep it as this project's own policy "
                                 "(the kit's default goes to " + default_of(e.rel) + " for comparison)")
            if normalise(cur) != normalise(e.data):
                plan.diffs.append(_diff(e.rel, cur, e.data, labels=("yours", "kit default")))
            return
        rec = files[e.rel] = {"owner": e.owner, "seed": True, "default": new_default}
        if normalise(cur) != normalise(e.data):
            # Nobody has reviewed the kit's version against this file yet.
            rec["pending"] = {"base": "", "since": version}
            plan.kept.append(e.rel)
            plan.notes.append(f"{'keep':9} {e.rel} (your policy; the kit's default is pending review)")
        return
    files[e.rel] = rec
    if rec.pop("retired", None) and isinstance(rec.get("pending"), dict):
        rec["pending"].pop("removed", None)        # the kit ships it again
    old_default = rec.get("default", "")
    untouched = cur is not None and checksum(cur) == old_default
    if untouched:
        if normalise(cur) != normalise(e.data):
            plan.put(e.rel, e.data, "upgrade")
        rec.pop("pending", None)
        rec["default"] = new_default
        return
    # Customised (or deleted on purpose): keep the project's bytes exactly.
    if new_default != old_default and "pending" not in rec:
        shipped = plan.root / default_of(e.rel)
        base = ""
        if shipped.is_file() and checksum(shipped.read_bytes()) == old_default:
            base = normalise(shipped.read_bytes()).decode("utf-8", "replace")
        rec["pending"] = {"base": base, "since": version}
    pend = rec.get("pending")
    if pend is not None:
        base = pend.get("base") or ""
        if (base and normalise(base.encode("utf-8")) == normalise(e.data)) or (cur is not None and normalise(cur) == normalise(e.data)):
            rec.pop("pending", None)        # the kit went back to what you had, or you already have its version
    rec["default"] = new_default
    if cur is None:
        plan.notes.append(f"{'keep':9} {e.rel} (deleted by you; not restored)")
    else:
        plan.kept.append(e.rel)
        plan.notes.append(f"{'keep':9} {e.rel} (customised)")
    if "pending" in rec:
        plan.reports.append((e.rel, pending_diff(e.rel, rec, e.data)))


def _place(plan: Plan, manifest: dict, e: Entry, adopt: bool, upgrade: bool) -> None:
    """Plans one entry: write it, merge it or add its section, after the ownership checks."""
    files = manifest["files"]
    rec = files.get(e.rel)
    cur = plan.current(e.rel)
    if rec is not None and rec.get("owner") != e.owner and not (e.kind == "sections" and "sections" in rec):
        plan.problems.append(f"{e.rel} is owned by '{rec.get('owner')}', not '{e.owner}'; hallgoose never writes a file another package owns")
        return
    if e.kind == "seed":
        _place_seed(plan, manifest, e, adopt)
        return
    if e.kind == "copy":
        if rec is not None:
            if cur is None:
                plan.problems.append(f"{e.rel} is missing; it was installed by '{e.owner}' (restore it with git, or remove and re-add the package)")
                return
            if checksum(cur) != rec.get("sha256"):
                plan.problems.append(f"{e.rel} was edited by hand; hallgoose will not overwrite it")
                plan.diffs.append(_diff(e.rel, cur, e.data))
                return
            if normalise(cur) != normalise(e.data):
                plan.put(e.rel, e.data, "upgrade")
        elif cur is not None:
            if normalise(cur) == normalise(e.data) and not adopt:
                plan.problems.append(f"{e.rel} already exists (with the same content) but is not in the manifest; pass --adopt to take it over")
                return
            if not adopt:
                plan.problems.append(f"{e.rel} already exists and is not hallgoose's; pass --adopt to replace it (the diff is shown)")
                plan.diffs.append(_diff(e.rel, cur, e.data))
                return
            if normalise(cur) != normalise(e.data):
                plan.diffs.append(_diff(e.rel, cur, e.data))
            plan.put(e.rel, e.data, "adopt")
        else:
            plan.put(e.rel, e.data, "add")
        files[e.rel] = {"owner": e.owner, "sha256": checksum(e.data)}
        if e.executable:
            files[e.rel]["executable"] = True
        return

    if e.kind == "sections":
        try:
            bom, text = decode_text(cur, e.rel) if cur is not None else ("", "")
            old = section_body(text, e.section, e.style)
        except InstallError as exc:
            plan.problems.append(f"{e.rel}: {exc}" if not str(exc).startswith(e.rel) else str(exc))
            return
        known = (rec or {}).get("sections", {})
        if rec is None and cur is not None and e.needs_adopt and not adopt:
            plan.problems.append(f"{e.rel} already exists and is not hallgoose's; pass --adopt to add the hallgoose block to it")
            return
        if e.section in known:
            if old is None:
                plan.problems.append(f"{e.rel}: the hallgoose:{e.section} block is missing (it was removed by hand)")
                return
            if body_checksum(old) != sec_sha(known[e.section]):
                plan.problems.append(f"{e.rel}: the hallgoose:{e.section} block was edited by hand; hallgoose will not overwrite it")
                plan.diffs.append(_diff(e.rel, old.encode(), e.text.encode()))
                return
        elif old is not None and not adopt:
            plan.problems.append(f"{e.rel} already has a hallgoose:{e.section} block that the manifest does not know; pass --adopt to take it over")
            return
        new, pad = put_section(text, e.section, e.style, e.text, top=e.top)
        if e.rel == ".codex/config.toml":
            try:
                tomllib.loads(new)
            except tomllib.TOMLDecodeError as exc:
                plan.problems.append(f"{e.rel}: adding the hallgoose block would make it invalid TOML ({exc}); "
                                     "remove your own default_permissions or sandbox_mode and try again")
                return
        data = encode_text(bom, new)
        if data != (cur or b""):
            plan.put(e.rel, data, "update" if cur is not None else "add")
        if rec is None:
            rec = files[e.rel] = {"owner": e.owner, "sections": {}, "created": cur is None}
        prev = rec["sections"].get(e.section)
        keep_pad = sec_pad(prev) if prev is not None else None
        rec["sections"][e.section] = {"sha256": body_checksum(e.text), "pad": pad if pad is not None else (keep_pad or ["", ""])}
        return

    # merged
    # A hook config git ignores is personal: each clone and worktree has its own file, or none,
    # so what hallgoose added to it (and whether it created it) is recorded in this worktree's
    # git folder. The committed manifest records only that the file is private, and so stays
    # the same in every clone.
    private, state = _merged_state(plan.root, e.rel, rec)
    if private and state is not None and cur is None:
        plan.problems.append(f"{e.rel} is missing. {missing_config_fix(e.owner)}")
        return
    if rec is None and cur is not None and not adopt:
        plan.problems.append(f"{e.rel} already exists and is not hallgoose's; pass --adopt to merge the hallgoose hooks into it")
        return
    try:
        base = _load_json(cur, e.rel) if cur is not None else {}
        if private and state is None and canary.hook_entries(e.owner, base):
            plan.notes.append("WARNING: " + _unrecorded_hooks(e.rel))
        if state is not None:
            # A pull can update the manifest without changing this worktree's private hooks.
            old = state["merged"]
            if not json_contains(base, old):
                plan.problems.append(f"{e.rel}: the hallgoose entries were changed by hand; hallgoose will not overwrite them")
                plan.diffs.append(_diff(e.rel, dump_json(old), dump_json(e.fragment)))
                return
            base = json_unmerge(base, state.get("owned", old), state.get("added"))
        added = json_added(base, e.fragment)
        owned = json_delta(base, e.fragment)
        new = json_merge(base, e.fragment)
    except InstallError as exc:
        plan.problems.append(f"{e.rel}: {exc}" if not str(exc).startswith(e.rel) else str(exc))
        return
    bom = decode_text(cur, e.rel)[0] if cur is not None else ""
    data = bom.encode("utf-8") + dump_json(new)
    if cur is None or _load_json(cur, e.rel) != new:
        plan.put(e.rel, data, "merge" if cur is not None else "add")
    local = {"merged": e.fragment, "owned": owned, "added": added,
             "created": cur is None if state is None else state.get("created", False)}
    if private:
        files[e.rel] = {"owner": e.owner, "merged": e.fragment, "private": True}
        plan.private[e.rel] = local
    else:
        files[e.rel] = {"owner": e.owner, **local}
    if state is None and cur is not None:
        # Your file as it was, to restore exactly on removal. It may hold private settings (a
        # git-ignored settings.json), so it goes into this worktree's git folder, never the repo.
        plan.backups[e.rel] = cur


def _drop(plan: Plan, manifest: dict, rel: str, pkg: str, force: bool, retire: bool = False) -> None:
    """Plans taking one package's part of one file out of the project. retire: the new kit no
    longer ships the file (upgrade), so a customised policy file keeps its record and its
    pending change until someone acknowledges it."""
    files = manifest["files"]
    rec = files.get(rel)
    if rec is None:
        return
    cur = plan.current(rel)
    if "sections" in rec:
        sections = rec["sections"]
        if pkg not in sections:
            return
        if cur is None:
            del sections[pkg]
        else:
            style = "hash" if rel in (".gitattributes", ".codex/config.toml") else "md"
            try:
                bom, text = decode_text(cur, rel)
                old = section_body(text, pkg, style)
            except InstallError as exc:
                plan.problems.append(f"{rel}: {exc}" if not str(exc).startswith(rel) else str(exc))
                return
            if old is not None and body_checksum(old) != sec_sha(sections[pkg]) and not force:
                plan.problems.append(f"{rel}: the hallgoose:{pkg} block was edited by hand; pass --force to remove it anyway")
                return
            new = drop_section(text, pkg, style, sec_pad(sections[pkg])) if old is not None else text
            del sections[pkg]
            if not sections and rec.get("created") and not (bom + new).strip():
                plan.put(rel, None, "delete")
            elif new != text:
                plan.put(rel, encode_text(bom, new), "update")
        if not sections:
            del files[rel]
        return
    if rec.get("owner") != pkg:
        return
    if is_seed(rel):
        rec = seed_record(rec)
        if cur is not None:
            if checksum(cur) == rec.get("default"):
                plan.put(rel, None, "delete")
            else:
                plan.kept.append(rel)
                plan.notes.append(f"{'keep':9} {rel} (customised policy is yours)")
                if retire:
                    pend = rec.get("pending") if isinstance(rec.get("pending"), dict) else None
                    if pend is None and not rec.get("retired"):
                        shipped = plan.root / default_of(rel)       # read from disk: the plan may delete it
                        base = ""
                        if shipped.is_file() and checksum(shipped.read_bytes()) == rec.get("default"):
                            base = normalise(shipped.read_bytes()).decode("utf-8", "replace")
                        pend = {"base": base, "since": manifest.get("hallgoose_version", "?")}
                    if pend is not None:
                        pend["removed"] = True
                        files[rel] = {"owner": rec.get("owner", "core"), "seed": True, "default": "",
                                      "retired": True, "pending": pend}
                        plan.reports.append((rel, pending_diff(rel, files[rel], None)))
                        return
        del files[rel]
        return
    if "merged" in rec:
        private, state = _merged_state(plan.root, rel, rec)
        if private:
            if state is None:
                if cur is not None:
                    if _has_private_hooks(pkg, cur):
                        plan.notes.append("WARNING: " + _unrecorded_hooks(rel))
                    else:
                        plan.notes.append(f"{'keep':9} {rel}: private, and hallgoose never changed it in this worktree, so it stays as it is")
                del files[rel]
                return
            plan.drop_private.append(rel)
            if cur is None:
                # Respect the deletion. Retain the user's original outside the active backup
                # slot so re-adding the adapter cannot mistake it for a lost ownership record.
                saved = _backup_file(plan.root, rel)
                if saved is not None and saved.is_file():
                    archive = saved.with_name(f"{saved.name}.removed-{uuid4().hex}")
                    plan.archives[saved] = archive
                    plan.notes.append(f"{'archive':9} saved original of missing {rel} -> {archive}")
        if cur is not None:
            try:
                base = _load_json(cur, rel)
            except InstallError as exc:
                plan.problems.append(str(exc))
                return
            if not json_contains(base, state["merged"]) and not force:
                plan.problems.append(f"{rel}: the hallgoose entries were changed by hand; pass --force to remove what is left of them")
                return
            rest = json_unmerge(base, state.get("owned", state["merged"]), state.get("added"))
            if private and canary.hook_entries(pkg, rest):
                plan.notes.append(f"WARNING: {rel} still contains hooks Hallgoose does not own. "
                                  "Review them before running the harness because the wrapper will be removed.")
            restored = None
            original = read_backup(plan.root, rel)
            saved = _backup_file(plan.root, rel)
            if saved is not None and os.path.lexists(saved):
                plan.drop_backups.append(rel)
            if original is not None:
                try:
                    if _load_json(original, rel) == rest:
                        restored = original
                except InstallError:
                    restored = None
            if not rest and state.get("created"):
                plan.put(rel, None, "delete")
            elif restored is not None:
                if restored != cur:
                    plan.put(rel, restored, "unmerge")
            else:
                plan.put(rel, decode_text(cur, rel)[0].encode("utf-8") + dump_json(rest), "unmerge")
        del files[rel]
        return
    if cur is not None:
        if checksum(cur) != rec.get("sha256") and not force:
            plan.problems.append(f"{rel} was edited by hand; pass --force to delete it anyway")
            return
        plan.put(rel, None, "delete")
    del files[rel]


# ---------------------------------------------------------------- backups (outside the repo)

def backup_dir(root: Path) -> Path | None:
    """<this worktree's git folder>/hallgoose/originals: never tracked, never in a commit."""
    from . import repo
    gd = repo.git_dir(str(root))
    return Path(gd) / "hallgoose" / "originals" if gd else None


def _backup_file(root: Path, rel: str) -> Path | None:
    d = backup_dir(root)
    return d / rel.replace("/", "%2F") if d else None


def read_backup(root: Path, rel: str) -> bytes | None:
    f = _backup_file(root, rel)
    try:
        return f.read_bytes() if f else None
    except OSError:
        return None


def _state_file(root: Path, rel: str) -> Path | None:
    d = backup_dir(root)
    return d.parent / "private" / (rel.replace("/", "%2F") + ".json") if d else None


def missing_config_fix(harness: str) -> str:
    return (f"Restore a copy with the installed hooks or run 'remove {harness}' then "
            f"'add {harness} --from <kit>' to recreate just the hooks.")


def _has_private_hooks(harness: str, data: bytes) -> bool:
    """Recognise even partial or older hooks without claiming ownership of them."""
    try:
        return bool(canary.hook_entries(harness, json.loads(data)))
    except ValueError:
        return False


def _unrecorded_hooks(rel: str) -> str:
    return (f"{rel} already contains Hallgoose hooks but this worktree has no ownership record. "
            "Hallgoose will keep those entries even when the wrapper is removed. "
            "Restore the record or review the entries manually.")


def _merged_state(root: Path, rel: str, rec: dict | None) -> tuple[bool, dict | None]:
    """Return privacy and the last installed hooks. Only a first setup has no local state."""
    if symlinked(root, [rel]):
        raise InstallError(f"{rel} is a symbolic link (or inside one). Replace the link before changing this file")
    rules = ignore_rules(root, [rel])
    ignored = rel in rules
    if rec is not None and ignored != bool(rec.get("private")):
        if not ignored:
            raise InstallError(f"{rel} is private in the manifest but not ignored here. Check 'git ls-files -- {rel}' "
                               f"and ensure the file is untracked. Restore '/{rel}' in .gitignore or the file "
                               f"listed by 'git rev-parse --git-path info/exclude'. Verify with 'git check-ignore -v -- {rel}' and retry.")
        raise InstallError(f"{rel} is shared in the manifest but ignored here ({rules[rel]}). Run 'git check-ignore -v -- {rel}' "
                           f"to confirm the rule. Remove the rule or add '!/{rel}' after it in .gitignore, "
                           "then retry. Keep personal settings out of Git.")
    if not ignored:
        return False, rec
    return True, _private_record(root, rel)


def _private_record(root: Path, rel: str) -> dict | None:
    """A saved original proves prior setup even if the ownership record went missing."""
    f = _state_file(root, rel)
    if f is None:
        raise InstallError(f"{rel}: cannot locate the worktree's ownership record")
    try:
        data = json.loads(f.read_bytes())
    except FileNotFoundError:
        saved = _backup_file(root, rel)
        if saved is None or os.path.lexists(saved) or os.path.lexists(f):
            raise InstallError(f"{rel}: missing ownership record {f} for a saved original. Restore the record before continuing")
        return None
    except (OSError, ValueError) as e:
        raise InstallError(f"{rel}: cannot read ownership record {f} ({e}). Restore the record before continuing") from e
    if not (isinstance(data, dict) and isinstance(data.get("created"), bool)
            and isinstance(data.get("owned"), dict) and isinstance(data.get("added"), list)
            and all(isinstance(path, list) and path and all(isinstance(k, str) for k in path) for path in data["added"])
            and ("merged" not in data or (data["merged"] and json_contains(data["merged"], data["owned"])))):
        raise InstallError(f"{rel}: invalid ownership record {f}. Restore the record before continuing")
    # Older records only know the entries added locally. Validate those until the next upgrade.
    data.setdefault("merged", data["owned"])
    return data


def _private_dir(d: Path) -> None:
    """Makes d (and .git/hallgoose above it) readable by this user only."""
    for x in (d.parent, d):
        x.mkdir(mode=0o700, exist_ok=True)
        if os.name != "nt":
            os.chmod(x, 0o700)


def _write_backups(plan: Plan) -> list[Path]:
    """Your originals may hold private settings: 0600 files in a 0700 folder."""
    written = []
    try:
        for rel, data in plan.backups.items():
            f = _backup_file(plan.root, rel)
            if f is None:
                continue
            _private_dir(f.parent)
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            if os.name != "nt":
                os.chmod(f, 0o600)
            written.append(f)
    except OSError as e:
        for f in written:
            f.unlink(missing_ok=True)
        raise InstallError(f"saving the original of {e.filename or 'a file'} failed ({e.strerror or e}); nothing was changed") from e
    return written


def _drop_backups(plan: Plan) -> list[str]:
    """Deletes backups that are no longer needed. Runs after the work is done, so it never
    raises: a backup it cannot delete is reported, and stays where it is."""
    left = []
    for rel in plan.drop_backups:
        f = _backup_file(plan.root, rel)
        try:
            if f is not None:
                f.unlink(missing_ok=True)
        except OSError as e:
            left.append(f"WARNING: could not delete the saved original {f} ({e.strerror or e}); delete it by hand")
    for rel in plan.drop_private:
        if rel in plan.private:
            continue                                # still needed (written again by this plan)
        f = _state_file(plan.root, rel)
        try:
            if f is not None:
                f.unlink(missing_ok=True)
        except OSError as e:
            left.append(f"WARNING: could not delete hallgoose's record {f} ({e.strerror or e}); delete it by hand")
    return left


# ---------------------------------------------------------------- applying

def _apply(plan: Plan) -> list:
    """Writes every planned change, or none: a failed write puts back everything already written.
    Returns what was written, so a later failing step can roll it back with _rollback."""
    links = _link_problems(plan, None)
    if links:
        raise InstallError("; ".join(links))
    done: list[tuple[Path, bytes | Path | None, int | None]] = []
    try:
        for rel, data in plan.writes.items():
            f = plan.root / rel
            old = f.read_bytes() if f.is_file() else None
            done.append((f, old, f.stat().st_mode & 0o7777 if old is not None else None))
            if data is None:
                if f.exists():
                    f.unlink()
                _prune(f.parent, plan.root)
                continue
            # A file that exists keeps its own permissions (a 0600 settings file stays private); a
            # new one gets the usual mode. mkstemp alone would make 0600.
            mode = done[-1][2] if done[-1][2] is not None else 0o666 & ~_UMASK
            if rel in plan.executable:
                mode |= 0o111 & ~_UMASK
            _replace(f, data, mode)
        # Use the same atomic writes and rollback journal for private ownership metadata.
        for rel, state in plan.private.items():
            f = _state_file(plan.root, rel)
            if f is None:
                raise OSError(f"cannot locate the private ownership record for {rel}")
            _private_dir(f.parent)
            old = f.read_bytes() if f.is_file() else None
            _replace(f, dump_json(state), 0o600)
            done.append((f, old, 0o600))
        for saved, archive in plan.archives.items():
            saved.rename(archive)
            done.append((saved, archive, None))
    except OSError as e:
        failed = _rollback(done, plan.root)
        raise _rolled_back(plan, f"writing {e.filename or 'a file'} failed ({e.strerror or e})", failed) from e
    return done


def _rolled_back(plan: Plan, what: str, failed: list[str]) -> InstallError:
    """The error for a failed change: rolled back completely, or (loudly) not."""
    if not failed:
        return InstallError(f"{what}; every change was rolled back")
    d = backup_dir(plan.root)
    lines = [f"{what}; the rollback did NOT complete:"] + [f"  {m}" for m in failed]
    if plan.backups and d is not None:
        lines.append(f"  the saved originals of your files are kept in {d}")
    return RollbackError("\n".join(lines))


def _replace(f: Path, data: bytes, mode: int | None) -> None:
    """Writes data to f atomically: a new file next to it, then a rename over it. A read-only f is
    replaced too (the folder decides), and gets its own mode back."""
    f.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=f.parent, prefix=".hallgoose-tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if mode is not None and os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, f)
    except OSError:
        Path(tmp).unlink(missing_ok=True)
        raise


def _rollback(done: list, root: Path) -> list[str]:
    """Puts back each file as it was, permission bits included (a recreated hook must stay
    executable). Returns what could not be put back: for each such file the old bytes are saved
    in this worktree's git folder, and the message says where, so nothing is lost silently."""
    failed = []
    for f, old, mode in reversed(done):
        try:
            if isinstance(old, Path):
                old.rename(f)
            elif old is None:
                if f.is_file() or f.is_symlink():
                    f.unlink()
                _prune(f.parent, root)
            else:
                _replace(f, old, mode)
        except OSError as e:
            rel = f.relative_to(root).as_posix() if f.is_relative_to(root) else str(f)
            msg = f"{rel} could not be put back ({e.strerror or e})"
            if isinstance(old, Path):
                failed.append(f"{msg}. Restore the original from {old}")
                continue
            if old is None:
                failed.append(f"{msg}; hallgoose created it, so delete it by hand")
                continue
            rescue = _rescue(root, rel, old)
            failed.append(f"{msg}; its previous contents are saved in {rescue}" if rescue
                          else f"{msg}, and its previous contents could not be saved either")
    return failed


def _rescue(root: Path, rel: str, data: bytes) -> Path | None:
    """Keeps a file's previous bytes when a rollback cannot put them back (0600, like originals)."""
    d = backup_dir(root)
    if d is None:
        return None
    f = d.parent / "rescue" / rel.replace("/", "%2F")
    try:
        _private_dir(f.parent)
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return f
    except OSError:
        return None


class RollbackError(InstallError):
    """A step failed and the rollback could not put everything back; keeps the saved originals."""


def _umask() -> int:
    if os.name == "nt":
        return 0
    old = os.umask(0)
    os.umask(old)
    return old


_UMASK = _umask()


def _prune(d: Path, root: Path) -> None:
    """Removes folders left empty by a delete, up to (not including) the project root."""
    root = root.resolve()
    d = d.resolve()
    while d != root and root in d.parents:
        try:
            d.rmdir()
        except OSError:
            return
        d = d.parent


# ---------------------------------------------------------------- policy validation

def policy_errors(plan: Plan) -> list[str]:
    """Loads the policy the plan would leave behind, with this (the new) engine.

    Only the policy files are copied to a scratch folder; roles.local.toml is personal and stays
    out, so a person's local models never decide whether an upgrade goes ahead."""
    from .policy import PolicyError, load_policy, load_roles
    src = plan.root / ".hallgoose"
    with tempfile.TemporaryDirectory(prefix="hallgoose-check-") as tmp:
        pd = Path(tmp) / ".hallgoose"
        pd.mkdir()
        names = set()
        if src.is_dir():
            names |= {f.name for f in src.iterdir() if f.is_file() and f.name not in STATE_FILES}
            if (src / "scopes").is_dir():
                names |= {f"scopes/{f.name}" for f in (src / "scopes").iterdir() if f.is_file()}
        names |= {rel[len(".hallgoose/"):] for rel in plan.writes
                  if rel.startswith(".hallgoose/") and (rel.count("/") == 1 or rel.startswith(".hallgoose/scopes/"))}
        for n in sorted(names):
            if n.rsplit("/", 1)[-1] in STATE_FILES:
                continue
            data = plan.current(f".hallgoose/{n}")
            if data is None:
                continue
            (pd / n).parent.mkdir(parents=True, exist_ok=True)
            (pd / n).write_bytes(data)
        pol = load_policy(pd)
        errors = list(pol.errors)
        errors += load_roles(pd, tmp)[2]
        if (pd / "scopes").is_dir():
            for f in sorted((pd / "scopes").glob("*.txt")):
                try:
                    pol.load_scope(f.stem)
                except PolicyError as e:
                    errors.append(str(e))
    return [e.replace(str(pd), ".hallgoose") for e in errors]


# ---------------------------------------------------------------- git

def _git(root: Path, *args: str) -> tuple[int, str, str]:
    return gitutil.run(str(root), *args)


def project_root(path: str | None) -> Path:
    p = Path(path or os.getcwd()).resolve()
    rc, out, err = _git(p, "rev-parse", "--show-toplevel")
    if rc != 0:
        raise InstallError(f"{p} is not inside a git repository; hallgoose installs into the top of a git work tree")
    top = Path(out.strip()).resolve()
    if top != p:
        raise InstallError(f"run this at the top of the work tree ({top}), not in {p}")
    return top


def _config_get(root: Path, *args: str) -> str | None:
    """A git config value, None when unset. Raises when git cannot read the config."""
    rc, out, err = _git(root, "config", *args)
    if rc == 0:
        return out.strip()
    if rc == 1 and not err:
        return None
    raise InstallError(f"git cannot read this clone's config ({err or f'exit {rc}'})")


def _config_set(root: Path, *args: str) -> None:
    rc, _, err = _git(root, "config", *args)
    if rc != 0 and not (rc == 5 and "--unset" in args):     # 5: unsetting a key that is not set
        raise InstallError(f"git config {' '.join(args)} failed ({err or f'exit {rc}'})")


def other_installs(root: Path) -> list[str]:
    """Other worktrees of this clone that have hallgoose installed (they share its config).

    Raises when that cannot be established (git cannot list the worktrees, or a worktree is
    out of reach), because guessing "none" would switch off another worktree's hooks."""
    rc, out, err = _git(root, "worktree", "list", "--porcelain")
    if rc != 0:
        raise InstallError(f"git cannot list this clone's worktrees ({err or f'exit {rc}'}), so hallgoose cannot tell whether "
                           "another worktree still uses core.hooksPath; nothing was changed. Try again once 'git worktree list' works")
    here = os.path.normcase(os.path.realpath(root))
    found = []
    for block in out.strip().split("\n\n"):
        lines = block.splitlines()
        if not lines or not lines[0].startswith("worktree "):
            continue
        wt = Path(lines[0][len("worktree "):].strip())
        if os.path.normcase(os.path.realpath(wt)) == here or any(ln == "bare" for ln in lines):
            continue
        try:
            os.stat(wt / MANIFEST)
            found.append(str(wt))
            continue
        except FileNotFoundError:
            pass
        except OSError as e:
            raise InstallError(f"cannot read {wt / MANIFEST} ({e.strerror or e}), so hallgoose cannot tell whether that worktree "
                               "still uses core.hooksPath; nothing was changed") from e
        if not wt.exists():
            # git calls a missing worktree "prunable", but it may only have been moved or be on a
            # drive that is not connected: only a person can say it is gone.
            raise InstallError(f"the worktree {wt} is registered but missing, so hallgoose cannot tell whether it still "
                               "uses core.hooksPath; nothing was changed. Bring it back (or 'git worktree repair' after a "
                               "move), or run 'git worktree prune' if it is gone for good")
    return found


@dataclass
class HooksStep:
    """What the installer does to core.hooksPath, worked out before anything is written."""
    action: str = ""             # "", "set" or "unset"
    note: str = ""


def plan_hooks_path(root: Path, enable: bool) -> HooksStep:
    local = _config_get(root, "--local", "--get", "core.hooksPath")
    effective = _config_get(root, "--get", "core.hooksPath")
    owned = (_config_get(root, "--local", "--get", HOOKS_OWNER_KEY) or "").lower() == "true"
    if enable:
        if local == HOOKS_PATH or (local is None and effective == HOOKS_PATH):
            return HooksStep()
        if local is not None or effective is not None:
            where = "this clone's config" if local is not None else "your global or system git config"
            return HooksStep("", f"WARNING: core.hooksPath is '{local if local is not None else effective}' in {where}, so the "
                                 f"hallgoose pre-commit in {HOOKS_PATH}/ does not run; hallgoose leaves it as it is. Point it at "
                                 f"{HOOKS_PATH}, or call {HOOKS_PATH}/pre-commit and {HOOKS_PATH}/commit-msg from your own hooks")
        return HooksStep("set", f"set core.hooksPath to {HOOKS_PATH} in this clone (each clone runs 'git config core.hooksPath {HOOKS_PATH}' once)")
    if not owned:
        if local == HOOKS_PATH:
            return HooksStep("", f"left core.hooksPath = {HOOKS_PATH}: hallgoose did not set it in this clone")
        return HooksStep()
    others = other_installs(root)
    if others:
        return HooksStep("", f"left core.hooksPath = {HOOKS_PATH}: hallgoose is still installed in "
                             f"{len(others)} other worktree(s) of this clone ({', '.join(others[:3])})")
    if local == HOOKS_PATH:
        return HooksStep("unset", "unset core.hooksPath in this clone (hallgoose had set it)")
    return HooksStep("unset-owner", "")


def apply_hooks_path(root: Path, step: HooksStep) -> None:
    """Changes the clone's config; on any failure, puts back what it changed and raises."""
    def second(args, undo):
        try:
            _config_set(root, "--local", *args)
        except InstallError as e:
            rc, _, err = _git(root, "config", "--local", *undo)
            if rc not in (0, 5):
                e.unrestored = [f"git config --local {' '.join(undo)} failed ({err or f'exit {rc}'}); run it by hand"]
            raise

    if step.action == "set":
        _config_set(root, "--local", "core.hooksPath", HOOKS_PATH)
        second((HOOKS_OWNER_KEY, "true"), ("--unset", "core.hooksPath"))
    elif step.action == "unset":
        _config_set(root, "--local", "--unset", "core.hooksPath")
        second(("--unset", HOOKS_OWNER_KEY), ("core.hooksPath", HOOKS_PATH))
    elif step.action == "unset-owner":
        _config_set(root, "--local", "--unset", HOOKS_OWNER_KEY)


def undo_hooks_path(root: Path, step: HooksStep) -> list[str]:
    """Puts the clone's config back after a later step failed. Returns what git refused."""
    if step.action == "set":
        ops = [("--unset", "core.hooksPath"), ("--unset", HOOKS_OWNER_KEY)]
    elif step.action == "unset":
        ops = [("core.hooksPath", HOOKS_PATH), (HOOKS_OWNER_KEY, "true")]
    elif step.action == "unset-owner":
        ops = [(HOOKS_OWNER_KEY, "true")]
    else:
        ops = []
    failed = []
    for op in ops:
        rc, _, err = _git(root, "config", "--local", *op)
        if rc not in (0, 5):                    # 5: --unset of a key that is not there
            failed.append(f"git config --local {' '.join(op)} failed ({err or f'exit {rc}'}); run it by hand")
    return failed


def executables(manifest: dict) -> list[str]:
    return sorted(rel for rel, rec in manifest["files"].items() if rec.get("executable"))


def index_entries(root: Path, rels: list[str], env: dict | None = None) -> dict[str, tuple[str, str]]:
    """rel -> (mode, blob id) in git's index (or the index env names), for the tracked ones."""
    if not rels:
        return {}
    rc, out, _ = gitutil.run(str(root), "ls-files", "-s", "-z", "--", *rels, env=env)
    entries = {}
    if rc == 0:
        for item in out.split("\0"):
            if "\t" in item:
                meta, path = item.split("\t", 1)
                parts = meta.split()
                entries[path] = (parts[0], parts[1])
    return entries


def index_modes(root: Path, rels: list[str]) -> dict[str, str]:
    """rel -> mode in git's index, for the tracked ones."""
    return {r: m for r, (m, _) in index_entries(root, rels).items()}


def file_mode_kept(root: Path) -> bool:
    rc, out, _ = _git(root, "config", "--type=bool", "--get", "core.fileMode")
    return not (rc == 0 and out.strip() == "false")        # unset means true


def unresolved(root: Path, rels: list[str], env: dict | None = None) -> list[str]:
    """Paths with unmerged (conflict) entries in git's index (or the index env names)."""
    if not rels:
        return []
    rc, out, err = gitutil.run(str(root), "ls-files", "-u", "-z", "--", *rels, env=env)
    if rc != 0:
        raise InstallError(f"git cannot read the index ({err or f'exit {rc}'}); nothing was changed")
    return sorted({item.split("\t", 1)[1] for item in out.split("\0") if "\t" in item})


def intent_entries(root: Path, rels: list[str], env: dict | None = None) -> list[str]:
    """The intent-to-add entries among rels: in the index with the empty blob, not in HEAD, and
    not staged as an added file (a really staged empty file shows up in 'diff --cached')."""
    entries = index_entries(root, rels, env)
    if not entries:
        return []
    rc, empty, _ = gitutil.run(str(root), "hash-object", "-t", "blob", "--stdin", input=b"")   # SHA-1 or SHA-256 repo
    empty = empty.strip()
    if rc != 0 or not empty:
        return []
    rc, staged, _ = gitutil.run(str(root), "diff", "--cached", "--name-only", "-z", "--diff-filter=A", "--", *entries, env=env)
    if rc != 0:
        return []
    staged_set = {x for x in staged.split("\0") if x}
    return sorted(path for path, (_, blob) in entries.items()
                  if blob == empty and path not in staged_set and _git(root, "cat-file", "-e", f"HEAD:{path}")[0] != 0)


@dataclass
class IndexStep:
    """What the installer changes in git's index, worked out before anything is written.

    With core.fileMode false (the default on Windows), git adds every new file as 100644, and a
    Linux or macOS clone then skips the hooks. So untracked scripts become intent-to-add entries
    with the bit (nothing is staged), tracked ones with the wrong mode get the bit with their own
    blob (only the mode changes), and when hallgoose deletes a file it had marked that way the
    entry goes again, so git status ends as it began."""
    intents: list = field(default_factory=list)
    modes: dict = field(default_factory=dict)       # rel -> blob id, to set to 100755
    drops: list = field(default_factory=list)
    # Tracked files hallgoose rewrites with content git already has (the same text with this
    # checkout's line endings, say). git would show them as modified only because their size
    # changed, so their entries get the same mode and blob again, which makes git compare content.
    refresh: list = field(default_factory=list)

    @property
    def needed(self) -> bool:
        return bool(self.intents or self.modes or self.drops or self.refresh)

    def note(self) -> str:
        n = len(self.intents) + len(self.modes)
        parts = []
        if n:
            parts.append(f"record {n} hallgoose script(s) as executable in git's index (this file system does not keep the bit)")
        if self.drops:
            parts.append(f"take {len(self.drops)} intent-to-add entr{'y' if len(self.drops) == 1 else 'ies'} for deleted files out of the index")
        return "; ".join(parts)


def plan_index(plan: Plan, manifest: dict) -> IndexStep:
    root = plan.root

    def exists_after(rel):
        return plan.writes[rel] is not None if rel in plan.writes else (root / rel).is_file()

    step = IndexStep()
    deleted = [r for r, d in plan.writes.items() if d is None]
    execs = [r for r in executables(manifest) if exists_after(r)] if manifest is not None else []
    conflicts = unresolved(root, sorted(set(plan.writes) | set(execs)))
    if conflicts:
        plan.problems.append(f"{', '.join(conflicts[:5])} {'has' if len(conflicts) == 1 else 'have'} an unresolved merge conflict "
                             "in git's index; resolve it (and 'git add' the result) before hallgoose changes these files")
        return step
    if not file_mode_kept(root):
        entries = index_entries(root, execs)
        new = [r for r in execs if r not in entries]
        wrong = {r: b for r, (m, b) in entries.items() if m != "100755"}
        # An intent-to-add entry gets the bit through 'git add -N' again, which keeps the intent;
        # --cacheinfo with its empty blob would stage an empty file in its place.
        pending = set(intent_entries(root, sorted(wrong)))
        step.intents = sorted(new + [r for r in wrong if r in pending])
        step.modes = {r: b for r, b in wrong.items() if r not in pending}
    step.drops = intent_entries(root, deleted)
    written = index_entries(root, sorted(r for r, d in plan.writes.items() if d is not None))
    for rel, (mode, blob) in written.items():
        rc, h, _ = gitutil.run(str(root), "hash-object", "--path", rel, "--stdin", input=plan.writes[rel])
        if rc == 0 and h.strip() == blob and rel not in step.modes and rel not in step.intents:
            step.refresh.append(rel)
    return step


def ignore_rules(root: Path, rels: list[str]) -> dict[str, str]:
    """The untracked paths among rels that git ignores (so they would never be committed), each
    with the rule that ignores it ('.gitignore:3: .claude/'). Tracked files are never ignored."""
    if not rels:
        return {}
    rc, out, err = gitutil.run(str(root), "check-ignore", "-v", "-z", "--stdin",
                               input="\0".join(rels).encode("utf-8") + b"\0")
    if rc not in (0, 1):
        raise InstallError(f"git cannot check its ignore rules ({err or f'exit {rc}'}); nothing was changed")
    f = out.split("\0")
    # -v also reports a path whose last matching pattern is a negation ('!.claude/settings.json'):
    # git does NOT ignore that path, so it is left out.
    return {f[i + 3]: f"{f[i]}:{f[i + 1]}: {f[i + 2]}" for i in range(0, len(f) - 3, 4)
            if f[i + 3] and not f[i + 2].startswith("!")}


def ignored(root: Path, rels: list[str]) -> list[str]:
    return sorted(ignore_rules(root, rels))


_NAME_SURROGATE = 0x20000000     # Windows reparse tags with this bit stand for another name: symlinks, junctions


def _is_link(p: Path) -> bool:
    """A symbolic link, or on Windows any name-surrogate reparse point (a junction, say).
    Path.is_junction only exists from Python 3.12, so this reads the reparse tag itself."""
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0) & _NAME_SURROGATE)


def symlinked(root: Path, rels) -> list[str]:
    """The paths among rels that are, or lie inside, a symbolic link or a Windows junction."""
    bad = []
    for rel in sorted(set(rels)):
        p = root
        for part in rel.split("/"):
            p = p / part
            if _is_link(p):
                bad.append(rel)
                break
    return bad


def _link_problems(plan: Plan, manifest: dict | None) -> list[str]:
    rels = set(plan.writes) | set(executables(manifest) if manifest is not None else [])
    return [f"{rel} is a symbolic link (or inside one). Hallgoose writes a file by replacing it, which would turn the "
            "link into a plain file; replace the link with a regular file and run this again" for rel in symlinked(plan.root, rels)]


def _ignore_problems(plan: Plan, manifest: dict | None) -> list[str]:
    """Every file hallgoose installs must reach the commit, or other clones get half an install.
    The one exception is a hook config the project keeps private on purpose (an ignored
    .claude/settings.json): hallgoose merges into it as before and never force-adds it."""
    if manifest is None or not manifest["packages"]:
        return []

    def exists_after(rel):
        return plan.writes[rel] is not None if rel in plan.writes else (plan.root / rel).is_file()

    files = manifest["files"]
    rules = ignore_rules(plan.root, sorted(r for r in set(files) | {MANIFEST} if exists_after(r)))
    problems = []
    for rel, rule in sorted(rules.items()):
        if "merged" in files.get(rel, {}):
            plan.notes.append(f"{'private':9} {rel}: ignored by git ({rule}), so other clones will not get hallgoose's hooks from it")
        else:
            problems.append(f"{rel} is ignored by git ({rule}), so it would never be committed and other clones would get an "
                            "incomplete install. Change that rule so it no longer matches hallgoose's files (a folder rule "
                            "such as '.claude/' cannot be undone with a '!' line; ignore the files you mean instead) and run this again")
    return problems


def _index_file(root: Path) -> Path | None:
    rc, out, _ = _git(root, "rev-parse", "--git-path", "index")
    if rc != 0 or not out.strip():
        return None
    f = Path(out.strip())
    return f if f.is_absolute() else root / f


def apply_index(root: Path, step: IndexStep) -> None:
    """Changes git's index the way git itself does, so nothing another process stages is ever lost.

    Hallgoose takes git's lock (index.lock) first, so no well-behaved git process can change the
    index meanwhile, and a held lock fails here before anything happens. The changes are made on
    a temporary copy (GIT_INDEX_FILE), worked out again from what that copy holds now. Only when
    every git command succeeded, and the index still holds what was copied, is the result
    published by renaming the lock over the index. Any failure leaves the index untouched."""
    if not step.needed:
        return
    f = _index_file(root)
    if f is None:
        raise InstallError("git cannot locate its index")
    lock = f.with_name(f.name + ".lock")
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o666)
    except FileExistsError:
        raise InstallError(f"another git process is using the index ({lock} exists); let it finish and run this again "
                           "(if no git process is running, a crashed one left that file behind: delete it)") from None
    except OSError as e:
        raise InstallError(f"cannot lock git's index ({e.strerror or e})") from e
    tmp = None
    published = False
    try:
        try:
            if f.is_file():
                base_st = f.stat()
                base = f.read_bytes()
            else:
                base_st = None
                base = None
            tfd, name = tempfile.mkstemp(dir=f.parent, prefix="hallgoose-index-")
            tmp = Path(name)
            with os.fdopen(tfd, "wb") as fh:
                fh.write(base or b"")
            if base is None:
                tmp.unlink()                    # no index yet: git starts a new one
            else:
                os.utime(tmp, ns=(base_st.st_atime_ns, base_st.st_mtime_ns))
        except OSError as e:
            raise InstallError(f"cannot copy git's index ({e.strerror or e})") from e
        env = {"GIT_INDEX_FILE": str(tmp)}
        for op in _index_ops(root, step, env):
            rc, _, err = gitutil.run(str(root), *op, env=env)
            if rc != 0:
                raise InstallError(f"git refused to update the index ({err or f'exit {rc}'})")
        try:
            tmp_st = tmp.stat()
            new = tmp.read_bytes()
            now = f.read_bytes() if f.is_file() else None
        except OSError as e:
            raise InstallError(f"cannot read git's index ({e.strerror or e})") from e
        if now != base:
            raise InstallError("git's index changed while hallgoose held its lock (a program that ignores git's lock?); "
                               "nothing was published to it")
        try:
            with os.fdopen(fd, "wb") as fh:
                fd = None
                fh.write(new)
                fh.flush()
                os.fsync(fh.fileno())
            os.utime(lock, ns=(tmp_st.st_atime_ns, tmp_st.st_mtime_ns))
            os.replace(lock, f)
            published = True
        except OSError as e:
            raise InstallError(f"cannot write git's index ({e.strerror or e})") from e
    finally:
        if fd is not None:
            os.close(fd)
        if not published:
            lock.unlink(missing_ok=True)
        if tmp is not None:
            tmp.unlink(missing_ok=True)
            Path(str(tmp) + ".lock").unlink(missing_ok=True)


def _index_ops(root: Path, step: IndexStep, env: dict) -> list[tuple]:
    """The git commands for step, judged by what the (temporary) index holds now, not by what it
    held when the plan was made: a blob someone staged since is the one that gets the bit."""
    targets = sorted(set(step.intents) | set(step.modes))
    # A conflict can appear after the plan (a merge started meanwhile); fixing a mode then would
    # resolve it, so this checks again, on the index as it is now, under the lock.
    conflicts = unresolved(root, sorted(set(targets) | set(step.drops)), env)
    if conflicts:
        raise InstallError(f"{', '.join(conflicts[:5])} {'has' if len(conflicts) == 1 else 'have'} an unresolved merge conflict "
                           "in git's index; resolve it (and 'git add' the result) before hallgoose changes these files")
    entries = index_entries(root, targets, env)
    intents_now = set(intent_entries(root, sorted(entries), env))
    add, ops = [], []
    for rel in targets:
        if rel not in entries or rel in intents_now:
            if rel not in entries or entries[rel][0] != "100755":
                add.append(rel)
        elif entries[rel][0] != "100755":
            ops.append(("update-index", "--cacheinfo", f"100755,{entries[rel][1]},{rel}"))
    if add:
        ops.insert(0, ("add", "--intent-to-add", "--chmod=+x", "--", *add))
    drops = intent_entries(root, step.drops, env) if step.drops else []
    if drops:
        ops.append(("rm", "--cached", "-q", "--", *drops))
    # Only an entry whose blob is still exactly what the file now holds: anything else (a file
    # someone changed or staged since) is left as it is.
    for rel, (mode, blob) in index_entries(root, [r for r in step.refresh if r not in targets], env).items():
        rc, h, _ = gitutil.run(str(root), "hash-object", "--", rel, env=env)
        if rc == 0 and h.strip() == blob and rel not in unresolved(root, [rel], env):
            ops.append(("update-index", "--cacheinfo", f"{mode},{blob},{rel}"))
    return ops


# ---------------------------------------------------------------- commands

def _parse_harnesses(names) -> list[str]:
    out = []
    for n in names:
        for h in str(n).replace(",", " ").split():
            if h not in HARNESSES:
                raise InstallError(f"unknown harness '{h}' (choose from {', '.join(HARNESSES)})")
            if h not in out:
                out.append(h)
    return out


def _new_manifest(version: str) -> dict:
    return {"hallgoose_version": version, "packages": [], "files": {}}


def _finish(plan: Plan, manifest: dict, dry_run: bool, out, hooks: HooksStep | None = None, validate: bool = True) -> int:
    if manifest and "orchestration" in manifest["packages"] and not plan.problems:
        from . import roles
        try:
            roles.reconcile(plan, manifest)
        except (ValueError, OSError, AttributeError) as e:
            raise InstallError(f"cannot render role files: {e}") from e
    for d in plan.diffs:
        if d:
            out(d.rstrip("\n"))
    if manifest is not None and not plan.problems:
        # The manifest is a planned write like any other, so every check below covers it too.
        if manifest["packages"]:
            data = manifest_bytes(manifest)
            if plan.current(MANIFEST) != data:
                plan.put(MANIFEST, data, "record")
        elif plan.current(MANIFEST) is not None:
            plan.put(MANIFEST, None, "delete")
        plan.executable = {r for r in executables(manifest) if plan.writes.get(r) is not None}
    plan.problems += _link_problems(plan, manifest)
    if not plan.problems:
        plan.problems += _ignore_problems(plan, manifest)
    if not plan.problems and validate:
        errors = policy_errors(plan)
        if errors:
            plan.problems += [f"the policy would not load with hallgoose {manifest.get('hallgoose_version', '?')}: {e}" for e in errors]
            plan.problems.append("fix your policy files (or check them against .hallgoose/defaults/) and run this again")
    if plan.problems:
        for p in plan.problems:
            out(f"ERROR: {p}")
        out("hallgoose: nothing was changed.")
        return 1
    index = plan_index(plan, manifest)
    if plan.problems:
        for p in plan.problems:
            out(f"ERROR: {p}")
        out("hallgoose: nothing was changed.")
        return 1
    for n in plan.notes:
        out(f"  {n}")
    for rel, diff in plan.reports:
        out(f"hallgoose: {rel} is customised, so the kit's change to it was NOT applied. It stays pending until you "
            f"apply what you want and run 'hallgoose policy acknowledge {rel}':")
        if diff:
            out(diff.rstrip("\n"))
    if hooks is not None and hooks.action and hooks.note:
        out(f"  {'git':9} {hooks.note}")
    if dry_run:
        if index.note():
            out(f"  {'index':9} {index.note()}")
        out("hallgoose: dry run, nothing was changed.")
        return 0
    saved = _write_backups(plan)
    try:
        done = _apply(plan)
    except RollbackError:
        raise                                   # the saved originals and records are still needed
    except InstallError:
        for f in saved:
            f.unlink(missing_ok=True)
        raise
    config_done = False
    try:
        if hooks is not None and hooks.action:
            apply_hooks_path(plan.root, hooks)
            config_done = True
        apply_index(plan.root, index)
    except InstallError as e:
        failed = list(getattr(e, "unrestored", []))
        if config_done:
            failed += undo_hooks_path(plan.root, hooks)
        failed += _rollback(done, plan.root)
        if not failed:
            for f in saved:
                f.unlink(missing_ok=True)
        raise _rolled_back(plan, str(e), failed) from e
    if index.note():
        out(f"hallgoose: {index.note()}")
    for warning in _drop_backups(plan):
        out(warning)
    return 0


def install(kit: Path, root: Path, harnesses: list[str], adopt: bool = False, dry_run: bool = False, out=print) -> int:
    kit = check_kit(kit)
    if read_manifest(root) is not None:
        raise InstallError(f"hallgoose is already installed here ({MANIFEST}); use 'add', 'remove' or 'upgrade'")
    manifest = _new_manifest(kit_version(kit))
    hooks = plan_hooks_path(root, True)
    plan = Plan(root)
    for pkg in ("core", *harnesses):
        for e in kit_entries(kit, pkg):
            _place(plan, manifest, e, adopt, upgrade=False)
        manifest["packages"].append(pkg)
    rc = _finish(plan, manifest, dry_run, out, hooks)
    if rc == 0 and not dry_run:
        if hooks.note and not hooks.action:
            out(f"hallgoose: {hooks.note}")
        out(f"hallgoose {manifest['hallgoose_version']} installed: core{''.join(', ' + h for h in harnesses)}. "
            "Run 'python -I .hallgoose/bin/hallgoose doctor' to see what is verified on this machine.")
        if "codex" in harnesses:
            out("hallgoose: Codex loads project hooks only in a trusted project, and trusts each hook by its hash: "
                "open Codex here and trust the hooks in /hooks.")
    return rc


def add(kit: Path, root: Path, harnesses: list[str], adopt: bool = False, dry_run: bool = False, out=print) -> int:
    kit = check_kit(kit)
    manifest = read_manifest(root)
    if manifest is None:
        raise InstallError("hallgoose is not installed here; use 'install'")
    checked_kit_version(kit, manifest)
    plan = Plan(root)
    for h in harnesses:
        if h in manifest["packages"]:
            raise InstallError(f"'{h}' is already installed; use 'upgrade' to update it")
        for e in kit_entries(kit, h):
            _place(plan, manifest, e, adopt, upgrade=False)
        manifest["packages"].append(h)
    rc = _finish(plan, manifest, dry_run, out)
    if rc == 0 and not dry_run:
        out(f"hallgoose: added {', '.join(harnesses)}.")
    return rc


def remove(root: Path, harnesses: list[str], force: bool = False, dry_run: bool = False, out=print) -> int:
    manifest = read_manifest(root)
    if manifest is None:
        raise InstallError("hallgoose is not installed here (no manifest)")
    plan = Plan(root)
    for h in harnesses:
        if h not in manifest["packages"]:
            raise InstallError(f"'{h}' is not installed")
        for rel in list(manifest["files"]):
            _drop(plan, manifest, rel, h, force)
        manifest["packages"].remove(h)
    rc = _finish(plan, manifest, dry_run, out)
    if rc == 0 and not dry_run:
        out(f"hallgoose: removed {', '.join(harnesses)}.")
    return rc


def uninstall(root: Path, force: bool = False, dry_run: bool = False, out=print) -> int:
    manifest = read_manifest(root)
    if manifest is None:
        raise InstallError("hallgoose is not installed here (no manifest)")
    hooks = plan_hooks_path(root, False)
    plan = Plan(root)
    for pkg in reversed([p for p in PACKAGES if p in manifest["packages"]]):
        for rel in list(manifest["files"]):
            _drop(plan, manifest, rel, pkg, force)
        manifest["packages"].remove(pkg)
    # Per-worktree state hallgoose wrote itself goes too; your roles.local.toml stays.
    hg = root / ".hallgoose"
    names = ["scope-active.txt", "role-active.txt", ".canary"]
    if hg.is_dir():
        names += sorted(f.name for f in hg.glob(".canary.*") if f.is_file())
    for name in names:
        if (hg / name).is_file():
            plan.put(f".hallgoose/{name}", None, "delete")
    rc = _finish(plan, manifest, dry_run, out, hooks, validate=False)
    if rc == 0 and not dry_run:
        if hooks.note and hooks.action != "unset":
            out(f"hallgoose: {hooks.note}")
        kept = list(plan.kept)
        if (hg / "scopes").is_dir():
            kept += sorted(f".hallgoose/scopes/{f.name}" for f in (hg / "scopes").iterdir()
                           if f.is_file() and f".hallgoose/scopes/{f.name}" not in kept)
        left = hg / "roles.local.toml"
        msg = "hallgoose: uninstalled."
        if kept:
            msg += f" Kept your policy: {', '.join(kept)}."
        if left.is_file():
            msg += " Your .hallgoose/roles.local.toml was kept."
        out(msg)
    return rc


def upgrade(kit: Path, root: Path, adopt: bool = False, dry_run: bool = False, out=print) -> int:
    kit = check_kit(kit)
    manifest = read_manifest(root)
    if manifest is None:
        raise InstallError("hallgoose is not installed here; use 'install'")
    incoming = checked_kit_version(kit, manifest)
    old_version = manifest["hallgoose_version"]
    plan = Plan(root)
    wanted: dict[str, set] = {}
    for pkg in [p for p in ("core", *HARNESSES) if p in manifest["packages"]]:
        entries = kit_entries(kit, pkg)
        wanted[pkg] = {e.rel for e in entries}
        for e in entries:
            _place(plan, manifest, e, adopt, upgrade=True)
    # Files the new kit no longer ships.
    for rel, rec in list(manifest["files"].items()):
        owner = rec.get("owner")
        if "sections" in rec:
            continue
        if owner in wanted and rel not in wanted[owner] and not rec.get("retired"):
            _drop(plan, manifest, rel, owner, force=False, retire=True)
        elif rec.get("retired") and isinstance(rec.get("pending"), dict):
            plan.reports.append((rel, pending_diff(rel, rec, None)))
    manifest["hallgoose_version"] = incoming
    rc = _finish(plan, manifest, dry_run, out)
    if rc == 0 and not dry_run:
        changed = [n for n in plan.notes if not n.startswith(("record", "keep"))]
        out(f"hallgoose: upgraded {old_version} -> {manifest['hallgoose_version']} "
            f"({len(changed)} file(s) changed)." + (" Re-trust the Codex hooks in /hooks." if "codex" in manifest["packages"]
                                                   and any(".codex/" in n for n in changed) else ""))
    return rc


# ---------------------------------------------------------------- policy customisation

def policy_state(root: Path, manifest: dict) -> list[dict]:
    """Each seeded policy file: {'rel', 'state': untouched|customised|deleted, 'pending': bool}."""
    out = []
    for rel, rec in sorted(manifest["files"].items()):
        if not is_seed(rel):
            continue
        rec = seed_record(rec)
        f = root / rel
        if not f.is_file():
            st = "deleted"
        elif checksum(f.read_bytes()) == rec.get("default"):
            st = "untouched"
        else:
            st = "customised"
        out.append({"rel": rel, "state": st, "pending": isinstance(rec.get("pending"), dict),
                    "since": (rec.get("pending") or {}).get("since", "") if isinstance(rec.get("pending"), dict) else ""})
    return out


def _seed_arg(rel: str) -> str:
    rel = rel.replace("\\", "/").removeprefix("./")
    return rel if rel.startswith(".hallgoose/") else f".hallgoose/{rel}"


def policy_command(root: Path, action: str, files: list[str], out=print) -> int:
    """hallgoose policy status | diff [FILE...] | acknowledge FILE... | --all"""
    manifest = read_manifest(root)
    if manifest is None:
        raise InstallError("hallgoose is not installed here (no manifest)")
    states = policy_state(root, manifest)
    if action == "status":
        for s in states:
            extra = f"; kit changes since {s['since']} pending ('hallgoose policy diff {s['rel']}')" if s["pending"] else ""
            out(f"  {s['state']:<10} {s['rel']}{extra}")
        n = sum(s["pending"] for s in states)
        out(f"hallgoose: {n} policy file(s) with kit changes you have not acknowledged." if n else
            "hallgoose: no pending kit changes.")
        return 0
    wanted = {_seed_arg(f) for f in files}
    known = {s["rel"] for s in states}
    unknown = sorted(w for w in wanted if w != ".hallgoose/--all" and w not in known)
    if unknown:
        raise InstallError(f"not a policy file hallgoose seeds: {', '.join(unknown)}")
    if action == "diff":
        pick = [s for s in states if not wanted or s["rel"] in wanted]
        for s in pick:
            rec = seed_record(manifest["files"][s["rel"]])
            default = (root / default_of(s["rel"])).read_bytes() if (root / default_of(s["rel"])).is_file() else None
            if s["pending"]:
                out(f"== {s['rel']}: kit changes not applied yet")
                out(pending_diff(s["rel"], rec, default, limit=400).rstrip("\n") or "(no difference)")
            if s["state"] == "customised" and default is not None:
                out(f"== {s['rel']}: your customisation (kit default -> yours)")
                out(_diff(s["rel"], default, (root / s["rel"]).read_bytes(), 400, ("kit default", "yours")).rstrip("\n"))
        return 0
    # acknowledge
    if not wanted:
        raise InstallError("name the policy files to acknowledge, or pass --all")
    every = ".hallgoose/--all" in wanted
    plan = Plan(root)
    done = []
    for s in states:
        if (every or s["rel"] in wanted) and s["pending"]:
            rec = seed_record(manifest["files"][s["rel"]])
            if rec.get("retired"):
                del manifest["files"][s["rel"]]        # the kit no longer ships it: it is simply your file now
            else:
                rec.pop("pending", None)
                manifest["files"][s["rel"]] = rec
            done.append(s["rel"])
    if not done:
        out("hallgoose: nothing pending to acknowledge.")
        return 0
    plan.put(MANIFEST, manifest_bytes(manifest), "record")
    _apply(plan)
    out(f"hallgoose: acknowledged the kit's changes to {', '.join(done)}; they no longer show as pending.")
    return 0


# ---------------------------------------------------------------- integrity (used by doctor)

def integrity(root: Path, manifest: dict) -> list[str]:
    """Every installed file that is missing or was edited by hand. A customised policy file is
    not damage: policy_state reports it."""
    problems = []
    for rel, rec in sorted(manifest["files"].items()):
        if is_seed(rel):
            continue
        f = root / rel
        if "merged" in rec:
            try:
                _, state = _merged_state(root, rel, rec)
            except InstallError as e:
                problems.append(str(e))
                continue
            if state is None:
                try:
                    data = f.read_bytes() if f.is_file() else None
                except OSError as e:
                    problems.append(f"{rel} could not be read ({e})")
                    continue
                if data is not None and _has_private_hooks(rec["owner"], data):
                    problems.append(_unrecorded_hooks(rel))
                else:
                    problems.append(f"{rel} is private and not set up in this worktree yet; run 'upgrade --from <kit>'")
                continue
            if rec.get("private") and not f.is_file():
                problems.append(f"{rel} is missing. {missing_config_fix(rec['owner'])}")
                continue
        if not f.is_file():
            problems.append(f"{rel} is missing")
            continue
        data = f.read_bytes()
        if "sections" in rec:
            style = "hash" if rel in (".gitattributes", ".codex/config.toml") else "md"
            try:
                text = decode_text(data, rel)[1]
            except InstallError as e:
                problems.append(str(e))
                continue
            for name, h in rec["sections"].items():
                try:
                    body = section_body(text, name, style)
                except InstallError as e:
                    problems.append(f"{rel}: {e}")
                    continue
                if body is None:
                    problems.append(f"{rel}: the hallgoose:{name} block is missing")
                elif body_checksum(body) != sec_sha(h):
                    problems.append(f"{rel}: the hallgoose:{name} block was edited")
        elif "merged" in rec:
            try:
                actual = _load_json(data, rel)
            except InstallError as e:
                problems.append(str(e))
                continue
            if not json_contains(actual, state["merged"]):
                problems.append(f"{rel}: the hallgoose entries were changed")
            elif state["merged"] != rec["merged"]:
                problems.append(f"{rel}: the private hooks differ from the shared version; run 'upgrade --from <kit>'")
        elif checksum(data) != rec.get("sha256"):
            problems.append(f"{rel} was edited")
    return problems


# ---------------------------------------------------------------- command line

def add_arguments(sub, from_kit: bool) -> None:
    """The installer's subcommands, for the kit's launcher (from_kit) or the installed CLI."""
    def common(p, adopt=True, force=False):
        p.add_argument("--project", help="the project's top folder (default: the current directory)")
        p.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
        if adopt:
            p.add_argument("--adopt", action="store_true", help="take over existing files that are not in the manifest (the diff is shown)")
        if force:
            p.add_argument("--force", action="store_true", help="remove files even if they were edited by hand")
        if not from_kit and adopt:
            p.add_argument("--from", dest="kit", required=True, metavar="KIT", help="a clone of the hallgoose kit to install from")

    if from_kit:
        i = sub.add_parser("install", help="install hallgoose into a project for some harnesses", allow_abbrev=False)
        i.add_argument("--harness", action="append", required=True, metavar="NAMES",
                       help="claude, codex, antigravity (comma separated, or repeat the flag)")
        common(i)
    a = sub.add_parser("add", help="add harness adapters to an installed project", allow_abbrev=False)
    a.add_argument("harness", nargs="+")
    common(a)
    r = sub.add_parser("remove", help="remove harness adapters (only their own files and AGENTS.md sections)", allow_abbrev=False)
    r.add_argument("harness", nargs="+")
    common(r, adopt=False, force=True)
    u = sub.add_parser("upgrade", help="update every installed package; a hand-edited file stops the upgrade", allow_abbrev=False)
    common(u)
    x = sub.add_parser("uninstall", help="remove hallgoose completely; leaves only what you wrote (and your customised policy)", allow_abbrev=False)
    common(x, adopt=False, force=True)
    pp = sub.add_parser("policy", help="your policy files against the kit's defaults: status, diff, acknowledge", allow_abbrev=False)
    pp.add_argument("action", choices=("status", "diff", "acknowledge"))
    pp.add_argument("files", nargs="*", metavar="FILE", help="policy files (e.g. config.toml or scopes/tooling.txt)")
    pp.add_argument("--all", action="store_true", help="acknowledge every pending kit change")
    pp.add_argument("--project", help="the project's top folder (default: the current directory)")


def run(a, kit: Path | None, out=print) -> int:
    try:
        root = project_root(a.project)
        if a.cmd == "install":
            return install(kit, root, _parse_harnesses(a.harness), a.adopt, a.dry_run, out)
        if a.cmd == "add":
            return add(Path(a.kit) if kit is None else kit, root, _parse_harnesses(a.harness), a.adopt, a.dry_run, out)
        if a.cmd == "remove":
            return remove(root, _parse_harnesses(a.harness), a.force, a.dry_run, out)
        if a.cmd == "upgrade":
            return upgrade(Path(a.kit) if kit is None else kit, root, a.adopt, a.dry_run, out)
        if a.cmd == "uninstall":
            return uninstall(root, a.force, a.dry_run, out)
        if a.cmd == "policy":
            return policy_command(root, a.action, list(a.files) + (["--all"] if a.all else []), out)
    except RollbackError as e:
        out(f"ERROR: {e}")
        out("hallgoose: the change failed and was NOT completely rolled back; see the files listed above.")
        return 1
    except InstallError as e:
        out(f"ERROR: {e}")
        out("hallgoose: nothing was changed.")
        return 1
    return 2


def has_policy_double_dash(args: list[str]) -> bool:
    """True when '--' precedes the positional action of 'policy' (even after --all/--project)."""
    if not args or args[0] != "policy":
        return False
    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return True
        if tok == "--all" or tok.startswith("--project="):
            i += 1
            continue
        if tok == "--project":
            i += 2
            continue
        break
    return False


def kit_main(argv: list[str], kit: Path) -> int:
    """The kit's own launcher (installer/hallgoose)."""
    import argparse
    ap = argparse.ArgumentParser(prog="hallgoose-install", description="Installs hallgoose into a project.", allow_abbrev=False)
    ap.add_argument("--version", action="version", version=f"hallgoose {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    add_arguments(sub, from_kit=True)
    args = list(argv)
    if args and args[0] == "--":
        ap.error("unexpected '--' before subcommand")
    if has_policy_double_dash(args):
        ap.error("unexpected '--' before 'policy' action")
    a = ap.parse_args(args)
    return run(a, kit)
