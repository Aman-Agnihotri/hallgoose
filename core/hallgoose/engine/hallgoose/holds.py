"""Optional migration gate. Git supplies the record, people establish review."""

import datetime
import re
import tomllib
from pathlib import Path

from . import gitutil as G

PREFIX = "db/migrations/"
CONFIG = ".hallgoose/config.toml"
MAIN = "refs/remotes/origin/main"
ERRORS = (ValueError, OSError, G.GitError)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def setting(paths):
    if "migration_register" not in paths:
        return None
    name = paths["migration_register"]
    require(isinstance(name, str) and re.fullmatch(r"(?:[\w-]+/)*[\w-]+\.md", name)
            and isinstance(paths.get("protected"), list) and name in paths["protected"],
            "migration_register must name a protected project Markdown file")
    return name


def parse(text):
    lines = text.splitlines()
    fences = [i for i, line in enumerate(lines) if line.lstrip().startswith("~~~")
              or line.lstrip().startswith("```")]
    require(len(fences) == 2 and lines[fences[0]] == "```toml"
            and lines[fences[1]] == "```", "expected one fenced TOML register")
    data = tomllib.loads("\n".join(lines[fences[0] + 1:fences[1]]))
    require(set(data) == {"version", "hold"} and type(data["version"]) is int
            and data["version"] == 1 and isinstance(data["hold"], list) and data["hold"],
            "expected version 1 and at least one hold")
    records, owners = {}, {}
    for row in data["hold"]:
        require(isinstance(row, dict) and set(row) == {"id", "action", "status", "history"},
                "invalid hold fields")
        key, action, events = row["id"], row["action"], row["history"]
        require(isinstance(key, str) and re.fullmatch("[a-z][a-z0-9-]*", key)
                and key not in records, "invalid or duplicate hold ID")
        require(action in ("migration", "review") and isinstance(events, list) and events,
                f"{key}: expected migration or review and a nonempty history")
        expected, previous = "open", datetime.date.min
        for event in events:
            required = {"date", "status", "evidence"}
            if expected == "released":
                required.update(("creator", "revision"))
                if action == "migration":
                    required.add("filename")
            require(isinstance(event, dict) and set(event) == required
                    and event["status"] == expected, f"{key}: invalid {expected} event")
            for field in required - {"date", "status"}:
                require(isinstance(event[field], str) and event[field].strip(), f"{key}: missing {field}")
            require(type(event["date"]) is datetime.date and event["date"] >= previous,
                    f"{key}: invalid or out-of-order date")
            if "filename" in event:
                name = event["filename"]
                require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*\.sql", name)
                        and owners.setdefault(name.casefold(), key) == key,
                        f"{key}: expected one unique SQL basename")
            previous = event["date"]
            expected = "released" if expected == "open" else "open"
        require(row["status"] == events[-1]["status"], f"{key}: status conflicts with history")
        records[key] = row
    return records


def validate_update(old, new):
    for key, row in old.items():
        require(key in new and new[key]["action"] == row["action"]
                and new[key]["history"][:len(row["history"])] == row["history"],
                f"{key}: preserve the original action and append to history")
    for key in new.keys() - old.keys():
        require(len(new[key]["history"]) == 1, f"{key}: introduce a hold open before releasing it")


def migration(path):
    return path.replace("\\", "/").casefold().startswith(PREFIX)


def authorize(records, path):
    for row in records.values():
        event = row["history"][-1]
        if "filename" in event and path == PREFIX + event["filename"]:
            return row
    raise ValueError(f"{path!r} needs a separate reviewed release naming this exact migration")


def working(root, register):
    path = Path(root).resolve() / register
    require(path.resolve() == path and path.is_file() and not path.is_symlink(),
            f"missing or linked register {register}")
    return parse(path.read_text(encoding="utf-8"))


def entry(root, ref, path):
    """Return a regular file's blob ID or None. None as a ref means the index."""
    args = ("ls-files", "-s", "-z") if ref is None else ("ls-tree", "-z", ref)
    items = G.z_list(G.git(root, *args, "--", ":(literal)" + path))
    if not items:
        return None
    meta, _, actual = items[0].partition("\t")
    mode, second, third = meta.split()
    require(len(items) == 1 and actual == path and mode in ("100644", "100755")
            and (ref is not None or third == "0"), f"expected a regular file at {path!r}")
    return second if ref is None else third


def read(root, ref, path):
    oid = entry(root, ref, path)
    require(oid, f"missing {path} in {ref or 'index'}")
    return G.git(root, "cat-file", "blob", oid, text=False).decode("utf-8")


def snapshot(root, ref, register):
    return parse(read(root, ref, register))


def configured(root, ref):
    paths = tomllib.loads(read(root, ref, CONFIG)).get("paths", {})
    require(isinstance(paths, dict), "invalid paths configuration")
    return setting(paths)


def live(root, register, path, *, shell=False):
    # A working edit to the opt-in must not switch off committed protection.
    if not register and not G.ok(root, "cat-file", "-e", f"HEAD:{CONFIG}"):
        return
    committed = configured(root, "HEAD")
    if not register and not committed:
        return
    require(committed and committed == register, "restore the committed register setting first")
    if entry(root, "HEAD", path):
        return  # existing migration rules still apply
    release = authorize(snapshot(root, "HEAD", register), path)
    require(not shell, "create a released migration with a native file write, never a shell move")
    require(authorize(working(root, register), path) == release, "working register differs from HEAD")
    require(configured(root, MAIN) == register
            and authorize(snapshot(root, MAIN, register), path) == release,
            "bring the reviewed release from origin/main into this branch first")


def check_changes(root, register, paths, branch, base="HEAD", head=None, trusted=None):
    """Compare index to HEAD locally, or PR head to merge base with authority at base tip."""
    local = head is None
    tip = trusted or base
    old_name = configured(root, tip) if entry(root, tip, CONFIG) else None
    require(old_name in (None, register) and register, "cannot disable or redirect the register")
    if CONFIG in paths or not old_name:
        require(configured(root, head) == register, "missing or changed register setting")
    original = snapshot(root, tip, register) if old_name else {}
    changed = any(p.casefold() == register.casefold() for p in paths)
    if changed or not old_name:
        require(register in paths and branch == "work/tooling", "only work/tooling may change the register")
        validate_update(original, snapshot(root, head, register))
    if not any(migration(p) for p in paths):
        return
    args = ("--cached", base) if local else (base, head)

    def affected(kind):
        names = G.z_list(G.git(root, "diff", "--no-renames", "--name-only", "-z",
                               "--diff-filter=" + kind, *args))
        return [name for name in names if migration(name)]

    additions = affected("A")
    if not additions:
        return
    require(not changed, "keep the register change separate from migration creation")
    require(not affected("D"), "cannot rename an existing migration onto a released name")
    for path in additions:
        release = authorize(original, path)
        require(entry(root, head, path), "missing new migration")
        if local:
            live(root, register, path)
        else:
            require(authorize(snapshot(root, base, register), path) == release,
                    "bring the reviewed release into the branch first")
            require(not entry(root, tip, path), "migration already exists on the base branch")
