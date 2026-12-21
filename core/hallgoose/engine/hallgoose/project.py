"""Bound project checks without waiting for pipes inherited by grandchildren."""
import os
import shutil
import signal
import subprocess
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from . import gitutil as G


_stop_deadline = ContextVar("stop_deadline", default=None)


def is_wsl_bash(exe: str) -> bool:
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32").resolve()
    try:
        resolved = Path(exe).resolve()
    except OSError:
        resolved = Path(exe)
    return system32 in resolved.parents or "windowsapps" in str(resolved).lower()


def git_bash() -> str | None:
    """Git Bash on Windows (next to git.exe or in the usual folders), never WSL's bash.exe."""
    candidates = []
    git_exe = shutil.which("git")
    if git_exe:
        top = Path(git_exe).resolve().parent.parent
        for base in (top, top.parent):
            candidates += [base / "bin" / "bash.exe", base / "usr" / "bin" / "bash.exe"]
    for env in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
        root = os.environ.get(env)
        if root:
            for sub in (("Git",), ("Programs", "Git")):
                candidates += [Path(root, *sub, "bin", "bash.exe")]
    for c in candidates:
        if c.is_file() and not is_wsl_bash(str(c)):
            return str(c)
    return None


def bash_executable() -> str | None:
    """Resolve Bash for native script paths. WSL cannot open a Windows drive path."""
    exe = shutil.which("bash")
    if os.name == "nt" and (not exe or is_wsl_bash(exe)):
        return git_bash()
    return exe


@contextmanager
def stop_budget(seconds):
    # Leave room for taskkill (3s), the final wait (2s) and the response.
    previous = _stop_deadline.set(time.monotonic() + seconds - 6)
    try:
        yield
    finally:
        _stop_deadline.reset(previous)


def _terminate_tree(process):
    try:
        if os.name == "nt":
            taskkill = Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"
            subprocess.run([str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        pass
    if process.poll() is None:
        process.kill()
    process.wait(timeout=2)


def run(root, bash, script, args, *, timeout, quiet=False):
    # A stop hook must emit only the harness JSON. Do not forward arbitrary
    # project output (which may include secrets) to the agent.
    deadline = _stop_deadline.get()
    if deadline is not None and time.monotonic() >= deadline:
        raise subprocess.TimeoutExpired(str(script), timeout)
    output = subprocess.DEVNULL if quiet else None
    process = subprocess.Popen([bash, str(script), *args], cwd=root, env=G.project_env(), stdin=subprocess.DEVNULL,
                               stdout=output, stderr=output, start_new_session=os.name != "nt")
    try:
        if deadline is not None:
            timeout = max(0, min(timeout, deadline - time.monotonic()))
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_tree(process)
        raise
