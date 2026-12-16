"""The installer: puts the core and any set of adapters into a project, and adds, removes or
upgrades them later without touching a file it does not own.

Every file it writes is recorded in .hallgoose/manifest.json with its owner. A file is one of:
  copy      a kit file copied as it is; the manifest keeps its checksum, so a hand edit is
            never overwritten (upgrade and remove stop and show the diff)
  sections  a text file with marked blocks, one per package (AGENTS.md, CLAUDE.md,
            .gitattributes, .codex/config.toml); text outside the markers is yours and is kept
  merged    a JSON file where the package owns some entries (the hook entries in
            .claude/settings.json, .codex/hooks.json, .agents/hooks.json); the rest is yours

Writes are transactional: every check runs before the first write, and if a write fails,
every file already written goes back to what it was.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import json
import os
import re
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__

HARNESSES = ("claude", "codex", "antigravity")
PACKAGES = ("core", *HARNESSES)
INSTALL_DIR = {"claude": ".claude", "codex": ".codex", "antigravity": ".agents"}
MANIFEST = ".hallgoose/manifest.json"
CAPABILITIES = ".hallgoose/adapters/{h}.toml"       # each adapter's capabilities.toml, read by doctor
HOOKS_PATH = ".githooks"

# Adapter files that are not copied into the adapter's folder as they are.
_ADAPTER_SPECIAL = {"capabilities.toml", "agents-section.md"}
_MERGED = {"claude": "settings.json", "codex": "hooks.json", "antigravity": "hooks.json"}
_SKIP_PARTS = {"__pycache__"}
_SKIP_SUFFIX = (".pyc", ".pyo")
# Per-worktree and personal state inside .hallgoose/: never part of an install.
STATE_FILES = ("scope-active.txt", "role-active.txt", "roles.local.toml", ".canary")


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
    kind: str                        # copy | sections | merged
    data: bytes = b""                # copy: the content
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


def kit_version(kit: Path) -> str:
    text = (kit / "core" / "hallgoose" / "engine" / "hallgoose" / "__init__.py").read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    return m.group(1) if m else "unknown"


def _tree(src: Path, dest: str, owner: str, skip=()) -> list[Entry]:
    out = []
    for f in sorted(src.rglob("*")):
        rel = f.relative_to(src)
        if f.is_dir() or _SKIP_PARTS & set(rel.parts) or f.name.endswith(_SKIP_SUFFIX) or rel.as_posix() in skip:
            continue
        out.append(Entry(f"{dest}/{rel.as_posix()}", owner, "copy", data=f.read_bytes(),
                         executable=os.access(f, os.X_OK) or f.suffix == ".sh" or rel.parts[0] in ("githooks", "bin")))
    return out


def _read_text(f: Path) -> str:
    return normalise(f.read_bytes()).decode("utf-8")


def kit_entries(kit: Path, pkg: str) -> list[Entry]:
    """Every file one package puts into a project."""
    if pkg == "core":
        out = _tree(kit / "core" / "hallgoose", ".hallgoose", "core", skip=STATE_FILES)
        for e in out:
            if e.rel.endswith("/bin/hallgoose"):
                e.executable = True
        out += _tree(kit / "core" / "checks", "scripts/checks", "core")
        out += _tree(kit / "core" / "githooks", HOOKS_PATH, "core")
        for e in out:
            if e.rel.startswith(HOOKS_PATH + "/") or e.rel.endswith(".sh"):
                e.executable = True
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

def _lines(text: str) -> list[str]:
    return text.split("\n")


def find_section(text: str, name: str, style: str) -> tuple[int, int] | None:
    """(begin line, end line) of a section, None when absent. Raises on damaged markers."""
    begin, end = (m.format(n=name) for m in MARKERS[style])
    lines = [ln.rstrip("\r") for ln in _lines(text)]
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
    lines = [ln.rstrip("\r") for ln in _lines(text)]
    return "\n".join(lines[span[0] + 1:span[1]]) + "\n"


def set_section(text: str, name: str, style: str, body: str | None, top: bool = False) -> str:
    """Puts body into the named section (adding it when absent), or removes it when body is None."""
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = [ln.rstrip("\r") for ln in _lines(text)]
    if lines and lines[-1] == "":
        lines.pop()
    span = find_section(text, name, style)
    begin, end = (m.format(n=name) for m in MARKERS[style])
    block = [] if body is None else [begin, *body.rstrip("\n").split("\n"), end]
    if span is not None:
        a, b = span
        lines[a:b + 1] = block
        if body is None:
            # drop one blank line left between neighbours
            if a < len(lines) and a > 0 and lines[a - 1] == "" and (a == len(lines) or lines[a] == ""):
                del lines[a - 1]
            elif a == 0 and lines and lines[0] == "":
                del lines[0]
    elif body is not None:
        # Keep blocks in package order: after the last earlier package's block, else before the
        # first later one, so removing and re-adding a package gives the same file.
        order = list(PACKAGES)
        rank = order.index(name) if name in order else len(order)
        here = None
        for other in order[:rank][::-1]:
            sp = find_section("\n".join(lines), other, style)
            if sp:
                here = sp[1] + 1
                lines[here:here] = ["", *block]
                break
        if here is None:
            for other in order[rank + 1:]:
                sp = find_section("\n".join(lines), other, style)
                if sp:
                    lines[sp[0]:sp[0]] = [*block, ""]
                    here = sp[0]
                    break
        if here is not None:
            pass
        elif top:
            lines = block + ([""] + lines if lines else [])
        else:
            lines = lines + ([""] if lines and lines[-1] != "" else []) + block
    while lines and lines[-1] == "":
        lines.pop()
    return (nl.join(lines) + nl) if lines else ""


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


def json_unmerge(base: dict, frag: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in frag.items():
        if k not in out:
            continue
        if isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = json_unmerge(out[k], v)
        elif isinstance(out[k], list) and isinstance(v, list):
            rest = list(out[k])
            for item in v:
                if item in rest:
                    rest.remove(item)
            out[k] = rest
        elif out[k] == v:
            del out[k]
            continue
        if out[k] in ({}, []):
            del out[k]
    return out


def _load_json(data: bytes, rel: str) -> dict:
    try:
        obj = json.loads(data.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError) as e:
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

    def current(self, rel: str) -> bytes | None:
        if rel in self.writes:
            return self.writes[rel]
        f = self.root / rel
        return f.read_bytes() if f.is_file() else None

    def put(self, rel: str, data: bytes | None, note: str):
        self.writes[rel] = data
        self.notes.append(f"{note:9} {rel}")


def _diff(rel: str, old: bytes | None, new: bytes | None, limit: int = 60) -> str:
    a = normalise(old or b"").decode("utf-8", "replace").splitlines(keepends=True)
    b = normalise(new or b"").decode("utf-8", "replace").splitlines(keepends=True)
    lines = list(difflib.unified_diff(a, b, f"{rel} (now)", f"{rel} (hallgoose)"))
    if len(lines) > limit:
        lines = lines[:limit] + [f"... {len(lines) - limit} more diff lines\n"]
    return "".join(lines)


def _place(plan: Plan, manifest: dict, e: Entry, adopt: bool, upgrade: bool) -> None:
    """Plans one entry: write it, merge it or add its section, after the ownership checks."""
    files = manifest["files"]
    rec = files.get(e.rel)
    cur = plan.current(e.rel)
    if rec is not None and rec.get("owner") != e.owner and not (e.kind == "sections" and "sections" in rec):
        plan.problems.append(f"{e.rel} is owned by '{rec.get('owner')}', not '{e.owner}'; hallgoose never writes a file another package owns")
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
        text = cur.decode("utf-8", "replace") if cur is not None else ""
        try:
            old = section_body(text, e.section, e.style)
        except InstallError as exc:
            plan.problems.append(f"{e.rel}: {exc}")
            return
        known = (rec or {}).get("sections", {})
        if rec is None and cur is not None and e.needs_adopt and not adopt:
            plan.problems.append(f"{e.rel} already exists and is not hallgoose's; pass --adopt to add the hallgoose block to it")
            return
        if e.section in known:
            if old is None:
                plan.problems.append(f"{e.rel}: the hallgoose:{e.section} block is missing (it was removed by hand)")
                return
            if text_checksum(old) != known[e.section]:
                plan.problems.append(f"{e.rel}: the hallgoose:{e.section} block was edited by hand; hallgoose will not overwrite it")
                plan.diffs.append(_diff(e.rel, old.encode(), e.text.encode()))
                return
        elif old is not None and not adopt:
            plan.problems.append(f"{e.rel} already has a hallgoose:{e.section} block that the manifest does not know; pass --adopt to take it over")
            return
        new = set_section(text, e.section, e.style, e.text, top=e.top)
        if e.rel == ".codex/config.toml":
            try:
                tomllib.loads(new)
            except tomllib.TOMLDecodeError as exc:
                plan.problems.append(f"{e.rel}: adding the hallgoose block would make it invalid TOML ({exc}); "
                                     "remove your own default_permissions or sandbox_mode and try again")
                return
        if new.encode() != (cur or b""):
            plan.put(e.rel, new.encode("utf-8"), "update" if cur is not None else "add")
        if rec is None:
            rec = files[e.rel] = {"owner": e.owner, "sections": {}, "created": cur is None}
        rec["sections"][e.section] = text_checksum(e.text)
        return

    # merged
    if rec is None and cur is not None and not adopt:
        plan.problems.append(f"{e.rel} already exists and is not hallgoose's; pass --adopt to merge the hallgoose hooks into it")
        return
    try:
        base = _load_json(cur, e.rel) if cur is not None else {}
        if rec is not None:
            old = rec.get("merged", {})
            if not json_contains(base, old):
                plan.problems.append(f"{e.rel}: the hallgoose entries were changed by hand; hallgoose will not overwrite them")
                plan.diffs.append(_diff(e.rel, dump_json(old), dump_json(e.fragment)))
                return
            base = json_unmerge(base, old)
        new = json_merge(base, e.fragment)
    except InstallError as exc:
        plan.problems.append(f"{e.rel}: {exc}")
        return
    data = dump_json(new)
    if cur is None or _load_json(cur, e.rel) != new:
        plan.put(e.rel, data, "merge" if cur is not None else "add")
    files[e.rel] = {"owner": e.owner, "merged": e.fragment, "created": cur is None if rec is None else rec.get("created", False)}


def _drop(plan: Plan, manifest: dict, rel: str, pkg: str, force: bool) -> None:
    """Plans taking one package's part of one file out of the project."""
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
            text = cur.decode("utf-8", "replace")
            style = "hash" if rel in (".gitattributes", ".codex/config.toml") else "md"
            try:
                old = section_body(text, pkg, style)
            except InstallError as exc:
                plan.problems.append(f"{rel}: {exc}")
                return
            if old is not None and text_checksum(old) != sections[pkg] and not force:
                plan.problems.append(f"{rel}: the hallgoose:{pkg} block was edited by hand; pass --force to remove it anyway")
                return
            new = set_section(text, pkg, style, None) if old is not None else text
            del sections[pkg]
            if not sections and rec.get("created") and not new.strip():
                plan.put(rel, None, "delete")
            elif new != text:
                plan.put(rel, new.encode("utf-8"), "update")
        if not sections:
            del files[rel]
        return
    if rec.get("owner") != pkg:
        return
    if "merged" in rec:
        if cur is not None:
            try:
                base = _load_json(cur, rel)
            except InstallError as exc:
                plan.problems.append(str(exc))
                return
            if not json_contains(base, rec["merged"]) and not force:
                plan.problems.append(f"{rel}: the hallgoose entries were changed by hand; pass --force to remove what is left of them")
                return
            rest = json_unmerge(base, rec["merged"])
            if not rest and rec.get("created"):
                plan.put(rel, None, "delete")
            else:
                plan.put(rel, dump_json(rest), "unmerge")
        del files[rel]
        return
    if cur is not None:
        if checksum(cur) != rec.get("sha256") and not force:
            plan.problems.append(f"{rel} was edited by hand; pass --force to delete it anyway")
            return
        plan.put(rel, None, "delete")
    del files[rel]


# ---------------------------------------------------------------- applying

def _apply(plan: Plan) -> None:
    """Writes every planned change, or none: a failed write puts back everything already written."""
    done: list[tuple[Path, bytes | None]] = []
    try:
        for rel, data in plan.writes.items():
            f = plan.root / rel
            old = f.read_bytes() if f.is_file() else None
            done.append((f, old))
            if data is None:
                if f.exists():
                    f.unlink()
                _prune(f.parent, plan.root)
                continue
            f.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=f.parent, prefix=".hallgoose-tmp-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                if os.name != "nt":
                    os.chmod(tmp, 0o666 & ~_UMASK)      # mkstemp makes 0600; give the file the usual mode
                os.replace(tmp, f)
            except OSError:
                Path(tmp).unlink(missing_ok=True)
                raise
    except OSError as e:
        for f, old in reversed(done):
            try:
                if old is None:
                    if f.is_file():
                        f.unlink()
                    _prune(f.parent, plan.root)
                else:
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_bytes(old)
            except OSError:
                pass
        raise InstallError(f"writing {e.filename or 'a file'} failed ({e.strerror or e}); every change was rolled back") from e


def _umask() -> int:
    if os.name == "nt":
        return 0
    old = os.umask(0)
    os.umask(old)
    return old


_UMASK = _umask()


def _set_modes(root: Path, manifest: dict, written) -> None:
    if os.name == "nt":
        return
    for rel in written:
        rec = manifest["files"].get(rel)
        f = root / rel
        if rec and rec.get("executable") and f.is_file():
            f.chmod(0o777 & ~_UMASK)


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


# ---------------------------------------------------------------- git

def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE")}
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, env=env, timeout=60)


def project_root(path: str | None) -> Path:
    p = Path(path or os.getcwd()).resolve()
    r = _git(p, "rev-parse", "--show-toplevel")
    if r.returncode != 0:
        raise InstallError(f"{p} is not inside a git repository; hallgoose installs into the top of a git work tree")
    top = Path(r.stdout.strip()).resolve()
    if top != p:
        raise InstallError(f"run this at the top of the work tree ({top}), not in {p}")
    return top


def _hooks_path(root: Path, enable: bool) -> str:
    cur = _git(root, "config", "--local", "--get", "core.hooksPath").stdout.strip()
    if enable:
        if not cur:
            _git(root, "config", "--local", "core.hooksPath", HOOKS_PATH)
            return f"set core.hooksPath to {HOOKS_PATH} in this clone (each clone runs 'git config core.hooksPath {HOOKS_PATH}' once)"
        if cur != HOOKS_PATH:
            return (f"WARNING: core.hooksPath is '{cur}', so the hallgoose pre-commit in {HOOKS_PATH}/ does not run; "
                    f"point it at {HOOKS_PATH} or call {HOOKS_PATH}/pre-commit from your own hook")
        return ""
    if cur == HOOKS_PATH:
        _git(root, "config", "--local", "--unset", "core.hooksPath")
        return "unset core.hooksPath in this clone"
    return ""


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


def _finish(plan: Plan, manifest: dict, dry_run: bool, out) -> int:
    for d in plan.diffs:
        if d:
            out(d.rstrip("\n"))
    if plan.problems:
        for p in plan.problems:
            out(f"ERROR: {p}")
        out("hallgoose: nothing was changed.")
        return 1
    if manifest is not None:
        if manifest["packages"]:
            data = manifest_bytes(manifest)
            if plan.current(MANIFEST) != data:
                plan.put(MANIFEST, data, "record")
        elif plan.current(MANIFEST) is not None:
            plan.put(MANIFEST, None, "delete")
    for n in plan.notes:
        out(f"  {n}")
    if dry_run:
        out("hallgoose: dry run, nothing was changed.")
        return 0
    _apply(plan)
    if manifest is not None:
        _set_modes(plan.root, manifest, [r for r, d in plan.writes.items() if d is not None])
    return 0


def install(kit: Path, root: Path, harnesses: list[str], adopt: bool = False, dry_run: bool = False, out=print) -> int:
    kit = check_kit(kit)
    if read_manifest(root) is not None:
        raise InstallError(f"hallgoose is already installed here ({MANIFEST}); use 'add', 'remove' or 'upgrade'")
    manifest = _new_manifest(kit_version(kit))
    plan = Plan(root)
    for pkg in ("core", *harnesses):
        for e in kit_entries(kit, pkg):
            _place(plan, manifest, e, adopt, upgrade=False)
        manifest["packages"].append(pkg)
    rc = _finish(plan, manifest, dry_run, out)
    if rc == 0 and not dry_run:
        note = _hooks_path(root, True)
        if note:
            out(f"hallgoose: {note}")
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
    plan = Plan(root)
    for pkg in reversed([p for p in PACKAGES if p in manifest["packages"]]):
        for rel in list(manifest["files"]):
            _drop(plan, manifest, rel, pkg, force)
        manifest["packages"].remove(pkg)
    # Per-worktree state hallgoose wrote itself goes too; your roles.local.toml stays.
    for name in ("scope-active.txt", "role-active.txt", ".canary"):
        if (root / ".hallgoose" / name).is_file():
            plan.put(f".hallgoose/{name}", None, "delete")
    rc = _finish(plan, manifest, dry_run, out)
    if rc == 0 and not dry_run:
        note = _hooks_path(root, False)
        if note:
            out(f"hallgoose: {note}")
        left = root / ".hallgoose" / "roles.local.toml"
        out("hallgoose: uninstalled." + (" Your .hallgoose/roles.local.toml was kept." if left.is_file() else ""))
    return rc


def upgrade(kit: Path, root: Path, adopt: bool = False, dry_run: bool = False, out=print) -> int:
    kit = check_kit(kit)
    manifest = read_manifest(root)
    if manifest is None:
        raise InstallError("hallgoose is not installed here; use 'install'")
    old_version = manifest.get("hallgoose_version", "unknown")
    plan = Plan(root)
    wanted: dict[str, set] = {}
    for pkg in [p for p in PACKAGES if p in manifest["packages"]]:
        entries = kit_entries(kit, pkg)
        wanted[pkg] = {e.rel for e in entries}
        for e in entries:
            _place(plan, manifest, e, adopt, upgrade=True)
    # Files the new kit no longer ships.
    for rel, rec in list(manifest["files"].items()):
        owner = rec.get("owner")
        if "sections" in rec:
            continue
        if owner in wanted and rel not in wanted[owner]:
            _drop(plan, manifest, rel, owner, force=False)
    manifest["hallgoose_version"] = kit_version(kit)
    rc = _finish(plan, manifest, dry_run, out)
    if rc == 0 and not dry_run:
        changed = [n for n in plan.notes if not n.startswith("record")]
        out(f"hallgoose: upgraded {old_version} -> {manifest['hallgoose_version']} "
            f"({len(changed)} file(s) changed)." + (" Re-trust the Codex hooks in /hooks." if "codex" in manifest["packages"]
                                                   and any(".codex/" in n for n in changed) else ""))
    return rc


# ---------------------------------------------------------------- integrity (used by doctor)

def integrity(root: Path, manifest: dict) -> list[str]:
    """Every installed file that is missing or was edited by hand."""
    problems = []
    for rel, rec in sorted(manifest["files"].items()):
        f = root / rel
        if not f.is_file():
            problems.append(f"{rel} is missing")
            continue
        data = f.read_bytes()
        if "sections" in rec:
            style = "hash" if rel in (".gitattributes", ".codex/config.toml") else "md"
            text = data.decode("utf-8", "replace")
            for name, h in rec["sections"].items():
                try:
                    body = section_body(text, name, style)
                except InstallError as e:
                    problems.append(f"{rel}: {e}")
                    continue
                if body is None:
                    problems.append(f"{rel}: the hallgoose:{name} block is missing")
                elif text_checksum(body) != h:
                    problems.append(f"{rel}: the hallgoose:{name} block was edited")
        elif "merged" in rec:
            try:
                ok = json_contains(_load_json(data, rel), rec["merged"])
            except InstallError as e:
                problems.append(str(e))
                continue
            if not ok:
                problems.append(f"{rel}: the hallgoose entries were changed")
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
        i = sub.add_parser("install", help="install hallgoose into a project for some harnesses")
        i.add_argument("--harness", action="append", required=True, metavar="NAMES",
                       help="claude, codex, antigravity (comma separated, or repeat the flag)")
        common(i)
    a = sub.add_parser("add", help="add harness adapters to an installed project")
    a.add_argument("harness", nargs="+")
    common(a)
    r = sub.add_parser("remove", help="remove harness adapters (only their own files and AGENTS.md sections)")
    r.add_argument("harness", nargs="+")
    common(r, adopt=False, force=True)
    u = sub.add_parser("upgrade", help="update every installed package; a hand-edited file stops the upgrade")
    common(u)
    x = sub.add_parser("uninstall", help="remove hallgoose completely; leaves only what you wrote")
    common(x, adopt=False, force=True)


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
    except InstallError as e:
        out(f"ERROR: {e}")
        out("hallgoose: nothing was changed.")
        return 1
    return 2


def kit_main(argv: list[str], kit: Path) -> int:
    """The kit's own launcher (installer/hallgoose)."""
    import argparse
    ap = argparse.ArgumentParser(prog="hallgoose-install", description="Installs hallgoose into a project.")
    ap.add_argument("--version", action="version", version=f"hallgoose {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    add_arguments(sub, from_kit=True)
    a = ap.parse_args(argv)
    return run(a, kit)
