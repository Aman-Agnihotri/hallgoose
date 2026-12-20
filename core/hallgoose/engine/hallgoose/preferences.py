"""Human review and conditional save of one worktree-local role preference."""

from __future__ import annotations

import os
import re
import stat
import tempfile
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace

from . import exchange, gitutil, install, policy, repo, status

LOCAL = ".hallgoose/roles.local.toml"
INPUTS = ("manifest.json", "config.toml", "roles.toml", "role-active.txt", "scope-active.txt")
MAX_BYTES = 1024 * 1024


class EditError(ValueError):
    """A safe, user-facing explanation. Never include file contents."""


@dataclass(frozen=True)
class Settings:
    root: Path
    gitdir: Path
    identity: tuple
    revision: str | None
    active: str | None
    adapters: tuple
    mode: str
    defaults: dict
    local: dict
    data: bytes | None
    permissions: int
    file_id: tuple | None

    def effective(self, role):
        return self.local.get(role, self.defaults.get(role, ""))


@dataclass(frozen=True)
class Change:
    before: Settings
    role: str
    value: str | None  # None inherits, "" explicitly disables the role.
    data: bytes | None
    permissions: int

    @property
    def effective(self):
        return self.before.defaults.get(self.role, "") if self.value is None else self.value


def _read(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None, 0o600
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_BYTES:
        raise EditError("Settings must be small, regular files without additional links.")
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) != info.st_size:
        raise EditError("Settings changed while reading. Refresh and try again.")
    return data, (info.st_dev, info.st_ino, info.st_mtime_ns), stat.S_IMODE(info.st_mode)


def _private(root):
    if any(os.environ.get(k) for k in ("GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_DIR", "GIT_WORK_TREE")):
        raise EditError("Open a normal worktree shell without Git directory or index overrides.")
    opts = ("--no-optional-locks", "-c", "core.fsmonitor=false")
    rc, tracked, _ = gitutil.run(str(root), *opts, "ls-files", "-z", "--", LOCAL)
    if rc or tracked:
        raise EditError("The local settings path must be untracked. Check the Git index.")
    rc, _, _ = gitutil.run(str(root), *opts, "check-ignore", "-q", "--", LOCAL)
    if rc:
        raise EditError("Git must ignore .hallgoose/roles.local.toml before editing.")


def inspect(root: Path) -> Settings:
    """Bind the preview to this Git registration and its current configuration."""
    if not root.is_absolute() or root.resolve() != root:
        raise EditError("Open the worktree at its real absolute path.")
    common, gd = repo.git_common_dir(str(root)), repo.git_dir(str(root))
    if not common or not gd:
        raise EditError("This Git worktree is unavailable.")
    gitdir = Path(gd).resolve()
    record = next((r for r in exchange.registrations(root) if Path(r["worktree"]) == root), None)
    if not record or "prunable" in record or "bare" in record:
        raise EditError("Git no longer lists this worktree as active.")
    files = [".hallgoose/" + name for name in INPUTS]
    if install.symlinked(root, [*files, LOCAL, ".git"]):
        raise EditError("Linked configuration paths cannot be edited.")
    _private(root)
    inputs = tuple(_read(root / name) for name in files)
    data, file_id, permissions = _read(root / LOCAL)
    if not permissions & stat.S_IWUSR:
        raise EditError("Local settings are read-only.")
    row = status.registration(SimpleNamespace(role=None, harness=None, cockpit=None, require=None), common, record)
    if row["status"] != "installed":
        raise EditError(row["issues"][0]["message"])
    manifest = install.read_manifest(root)
    if not manifest or "orchestration" not in manifest["packages"]:
        raise EditError("Enable orchestration before editing role preferences.")
    defaults, local, errors = policy.load_roles(root / ".hallgoose", root)
    if errors:
        raise EditError("Invalid role settings. Inspect roles.toml and roles.local.toml with doctor.")
    ids = tuple((s.st_dev, s.st_ino) for s in (p.stat() for p in (root, root / ".hallgoose", gitdir, Path(common))))
    identity = (common, ids, record.get("branch"), inputs)
    adapters = tuple(h for h in install.HARNESSES if h in manifest["packages"])
    return Settings(root, gitdir, identity, row["revision"], row["role"], adapters, row["mode"], defaults, local,
                    data, permissions, file_id)


def plan(settings, role, value):
    """Keep all unrelated bytes, including comments, whitespace and original line endings."""
    errors = []
    policy._check_models({role: value or ""}, "local preference", errors)
    if errors:
        raise EditError("Use a known role and a model ID containing letters, digits, dots, underscores or hyphens.")
    if value and value.partition(":")[0] not in settings.adapters:
        raise EditError("This adapter is not installed in the selected worktree.")
    if settings.local.get(role) == value:
        raise EditError("That choice is already in effect. No changes.")
    old = (settings.data or b"[models]\n").decode("utf-8")
    newline = "\r\n" if "\r\n" in old else "\n"
    if not re.search(r"(?m)^[ \t]*\[models\][ \t]*(?:#[^\r\n]*)?\r?$", old):
        raise EditError("Cannot safely edit this TOML. Use a simple [models] table.")
    expected = settings.local.copy()
    if role in expected:
        pattern = rf"""(?m)^([ \t]*{role}[ \t]*=[ \t]*)(["'])[^\r\n"']*\2([ \t]*(?:#[^\r\n]*)?)(\r?\n|\Z)"""
        def substitute(match):
            prefix, quote, tail, end = match.groups()
            if value is None:
                return tail.lstrip() + end if "#" in tail else ""
            return prefix + quote + value + quote + tail + end
        new, count = re.subn(pattern, substitute, old)
        if count != 1:
            raise EditError("Cannot safely edit this entry. Use one simple assignment per line.")
    else:
        separator = "" if old.endswith("\n") else newline
        new = old + separator + f'{role} = "{value}"' + newline
    if value is None:
        expected.pop(role)
    else:
        expected[role] = value
    if tomllib.loads(new) != {"models": expected}:
        raise EditError("Unable to preserve the other settings.")
    return Change(settings, role, value, new.encode("utf-8"), 0o600)


def _check(before):
    if inspect(before.root) != before:
        raise EditError("The checkout or settings changed. Discard this preview and reopen settings.")


def _write(before, data, permissions):
    path = before.root / LOCAL
    if data is None:
        _check(before)
        path.unlink()
        return
    fd, tmp = tempfile.mkstemp(prefix=".roles-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.name != "nt":
            os.chmod(tmp, permissions)
        _check(before)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _verified(change):
    before = change.before
    after = inspect(before.root)
    expected = before.local.copy()
    if change.value is None:
        expected.pop(change.role, None)
    else:
        expected[change.role] = change.value
    mode = after.permissions if os.name == "nt" else change.permissions
    if after != replace(before, data=change.data, file_id=after.file_id, permissions=mode, local=expected):
        raise EditError("Verification conflict.")
    return after


def apply(change):
    """Return an in-memory inverse, valid only while the verified state still matches."""
    before = change.before
    _check(before)
    lock = before.gitdir / "hallgoose-models.lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise EditError("Another edit holds hallgoose-models.lock. Check for an open editor.") from exc
    os.close(fd)
    try:
        _write(before, change.data, change.permissions)
        try:
            after = _verified(change)
        except (OSError, ValueError, RuntimeError, install.InstallError) as exc:
            # A transient read failure can be recovered only when the full expected
            # post-image still matches. Never put old bytes over a later edit.
            try:
                current = _verified(change)
                _write(current, before.data, before.permissions)
            except (OSError, ValueError, RuntimeError, install.InstallError):
                raise EditError("Verification failed. Inspect roles.local.toml before continuing.") from exc
            raise EditError("Verification failed. Restored the previous file state.") from exc
        return Change(after, change.role, before.local.get(change.role), before.data, before.permissions)
    finally:
        lock.unlink(missing_ok=True)
