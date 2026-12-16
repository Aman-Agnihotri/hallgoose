"""Test helpers: build a throwaway project with hallgoose installed from core/."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
CORE = KIT / "core"
ENGINE = CORE / "hallgoose" / "engine"
if str(ENGINE) not in sys.path:
    sys.path.insert(0, str(ENGINE))

def find_bash() -> str | None:
    """bash for the tests: Git Bash on Windows, never WSL's System32 bash.exe."""
    if os.name != "nt":
        return shutil.which("bash")
    candidates = []
    git_exe = shutil.which("git")
    if git_exe:
        top = Path(git_exe).resolve().parent.parent       # <Git>/cmd/git.exe or <Git>/mingw64/bin/git.exe
        for base in (top, top.parent):
            candidates += [base / "bin" / "bash.exe", base / "usr" / "bin" / "bash.exe"]
    for env in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
        root = os.environ.get(env)
        if root:
            for sub in (("Git",), ("Programs", "Git")):
                candidates += [Path(root, *sub, "bin", "bash.exe"), Path(root, *sub, "usr", "bin", "bash.exe")]
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32").resolve()
    for c in candidates:
        if c.is_file() and system32 not in c.resolve().parents:
            return str(c)
    return None


BASH = find_bash()


def bash_first_env() -> dict:
    """PATH with the tests' bash in front: on Windows a harness (and doctor) runs whatever 'bash'
    PATH finds first, and a machine with WSL's bash ahead of Git Bash must not fail the tests."""
    if os.name != "nt" or not BASH:
        return {}
    return {"PATH": os.path.dirname(BASH) + os.pathsep + os.environ.get("PATH", "")}


def rmtree(path):
    """Removes a tree, including git's read-only object files on Windows."""
    def onerr(func, p, _exc):
        os.chmod(p, 0o700)
        func(p)
    shutil.rmtree(path, onerror=onerr)


def run(cmd, cwd, env=None, input=None, check=False):
    e = os.environ.copy()
    if env:
        e.update(env)
    p = subprocess.run(cmd, cwd=cwd, env=e, input=input, capture_output=True, text=True, timeout=120)
    if check and p.returncode != 0:
        raise AssertionError(f"{cmd} failed ({p.returncode}):\n{p.stdout}\n{p.stderr}")
    return p


def git(root, *args, check=True):
    return run(["git", *args], root, check=check)


class Project:
    """A project with hallgoose installed (core only, as phase 3's installer will lay it out)."""

    def __init__(self, git_init=True):
        self.tmp = tempfile.mkdtemp(prefix="hallgoose-test-")
        self.root = os.path.join(self.tmp, "project")
        os.makedirs(self.root)
        shutil.copytree(CORE / "hallgoose", Path(self.root) / ".hallgoose",
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(CORE / "checks", Path(self.root) / "scripts" / "checks")
        shutil.copytree(CORE / "githooks", Path(self.root) / ".githooks")
        (Path(self.root) / ".hallgoose" / "scopes" / "docs.txt").write_text("docs/**\nREADME.md\n", encoding="utf-8")
        (Path(self.root) / "docs").mkdir()
        (Path(self.root) / "docs" / "a.md").write_text("hello\n", encoding="utf-8")
        (Path(self.root) / "README.md").write_text("readme\n", encoding="utf-8")
        self.home = os.path.join(self.tmp, "home")
        if git_init:
            git(self.root, "init", "-q", "-b", "main")
            git(self.root, "config", "user.email", "t@example.com")
            git(self.root, "config", "user.name", "t")
            git(self.root, "config", "commit.gpgsign", "false")
            git(self.root, "config", "core.autocrlf", "false")
            git(self.root, "add", "-A")
            git(self.root, "commit", "-q", "-m", "init")

    @property
    def hg(self) -> Path:
        return Path(self.root) / ".hallgoose"

    def bin(self, *args, input=None, env=None, cwd=None):
        e = {"HALLGOOSE_HOME": self.home}
        if env:
            e.update(env)
        return run([sys.executable, "-I", str(self.hg / "bin" / "hallgoose"), *args], cwd or self.root, env=e, input=input)

    def guard(self, request: dict, **kw) -> dict:
        request.setdefault("project_root", self.root)
        p = self.bin("guard", input=json.dumps(request), **kw)
        return json.loads(p.stdout)

    def set_mode(self, mode: str):
        cfg = (self.hg / "config.toml").read_text(encoding="utf-8")
        import re
        cfg = re.sub(r'(?m)^mode = "(standard|strict|audit)"', f'mode = "{mode}"', cfg)
        (self.hg / "config.toml").write_text(cfg, encoding="utf-8")

    def write(self, rel: str, text: str):
        p = Path(self.root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def close(self):
        rmtree(self.tmp)


INSTALLER = KIT / "installer" / "hallgoose"
HARNESSES = ("claude", "codex", "antigravity")


def tree(root) -> dict:
    """Every file under root except .git, as {relative path: bytes}."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) == Path(root) and d == ".git")]
        for f in filenames:
            full = Path(dirpath) / f
            out[full.relative_to(root).as_posix()] = full.read_bytes()
    return out


class InstalledProject(Project):
    """A git project with hallgoose installed by the shipped installer, exactly as a person runs it."""

    def __init__(self, harnesses=(), install=True, name="project", config=(), init_args=()):
        self.tmp = tempfile.mkdtemp(prefix="hallgoose-install-")
        self.root = os.path.join(self.tmp, name)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.root, "docs"))
        Path(self.root, "README.md").write_text("readme\n", encoding="utf-8")
        Path(self.root, "docs", "a.md").write_text("hello\n", encoding="utf-8")
        git(self.root, "init", "-q", "-b", "main", *init_args)
        for k, v in (("user.email", "t@example.com"), ("user.name", "t"), ("commit.gpgsign", "false"), ("core.autocrlf", "false"),
                     *config):
            git(self.root, "config", k, v)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "init")
        self.before = tree(self.root)
        if install:
            p = self.installer("install", "--harness", ",".join(harnesses) or "claude")
            if p.returncode != 0:
                raise AssertionError(f"install failed:\n{p.stdout}\n{p.stderr}")

    def env(self, extra=None):
        e = {"HALLGOOSE_HOME": self.home}
        e.update(extra or {})
        return e

    def installer(self, *args, env=None):
        """The kit's own launcher: python -I installer/hallgoose <command> --project <root>."""
        return run([sys.executable, "-I", str(INSTALLER), *args, "--project", self.root], self.root, env=self.env(env))

    def commit_all(self, msg="install hallgoose"):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--no-verify", "-m", msg)

    def status(self) -> str:
        return git(self.root, "status", "--porcelain", "--untracked-files=all").stdout


class ProjectTest(unittest.TestCase):
    git_init = True

    def setUp(self):
        self.p = Project(git_init=self.git_init)
        self.addCleanup(self.p.close)
