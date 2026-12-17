"""Bound project checks without waiting for pipes inherited by grandchildren."""
import os
import signal
import subprocess
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path


_stop_deadline = ContextVar("stop_deadline", default=None)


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
    process = subprocess.Popen([bash, str(script), *args], cwd=root, stdin=subprocess.DEVNULL,
                               stdout=output, stderr=output, start_new_session=os.name != "nt")
    try:
        if deadline is not None:
            timeout = max(0, min(timeout, deadline - time.monotonic()))
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_tree(process)
        raise
