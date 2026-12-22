"""Small, optional VT renderer. Redirected streams and --plain use ordinary lines."""

from __future__ import annotations

import os
import re
import shutil
import sys
import unicodedata
from contextlib import contextmanager

from .status import safe

# RGB palette on dark panels. Always pair colour with a label or a symbol.
INK = "13;21;33"
PANEL = "23;34;50"
EDGE = "65;85;107"
WHITE = "231;239;248"
MUTED = "155;177;201"
MINT = "90;228;190"
BLUE = "114;186;255"
LILAC = "189;160;255"
GOLD = "255;201;112"
RED = "255;141;142"
SGR = re.compile(r"\x1b\[[0-9;]*m")


def cells(text):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1
               for c in SGR.sub("", text))


def fit(text, width):
    text = safe(text)
    if cells(text) <= width:
        return text
    result = ""
    for char in text:
        if cells(char) > width - 1:
            break
        result += char
        width -= cells(char)
    return result + "…"


def paint(text, fg=WHITE, bg=PANEL, bold=False):
    return f"\033[{1 if bold else 22};38;2;{fg};48;2;{bg}m{safe(text)}\033[0m"


def row(left, width, right="", bg=PANEL):
    return left + paint(" " * max(0, width - cells(left) - cells(right)), bg=bg) + right


def frame(title, content, width, accent=EDGE):
    """Pad each row on the same background so adjacent panels align."""
    side = paint("│", accent)
    name = fit(title, width - 8)
    lines = [paint("╭─ ", accent) + paint(name, accent, bold=True)
             + paint(" " + "─" * (width - cells(name) - 5) + "╮", accent)]
    for line in content:
        lines.append(side + paint(" ") + row(line, width - 4) + paint(" ") + side)
    lines.append(paint("╰" + "─" * (width - 2) + "╯", accent))
    return lines


def bar(title, section, width):
    brand = paint(" HG ", INK, MINT, True) + paint("  Hallgoose  /  ", WHITE, INK, True)
    tag = paint(f"  {section}  ", MINT, INK, True) if width >= 58 else ""
    label = fit(title, width - cells(brand) - cells(tag))
    return row(brand + paint(label, MUTED, INK), width, tag, INK)


def width():
    return min(136, shutil.get_terminal_size().columns - 1)


@contextmanager
def screen(enabled):
    """Restore the user's Windows console mode and original screen even after Ctrl+C."""
    restore = None
    if (not enabled or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb"
            or not os.isatty(0) or not os.isatty(1) or width() < 44 or shutil.get_terminal_size().lines < 20):
        yield False
        return
    try:
        "╭╮─│╰╯●○←→…".encode(sys.stdout.encoding or "ascii")
        if os.name == "nt":
            import ctypes
            import msvcrt
            kernel = ctypes.windll.kernel32
            handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdout.fileno()))
            mode = ctypes.c_ulong()
            if kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4):
                restore = lambda: kernel.SetConsoleMode(handle, mode.value)
    except (UnicodeError, OSError, AttributeError):
        yield False
        return
    if os.name == "nt" and not restore:
        yield False
        return
    try:
        print("\033[?1049h", end="", flush=True)
        yield True
    finally:
        print("\033[0m\033[?1049l", end="", flush=True)
        if restore:
            restore()


def key():
    """Read a navigation key. Text fields and confirmation always use line input."""
    if os.name == "nt":
        import msvcrt
        k = msvcrt.getwch()
        if k in ("\x00", "\xe0"):
            return {"H": "prev", "K": "prev", "P": "next", "M": "next"}.get(msvcrt.getwch(), "?")
    else:
        import select
        import termios
        import tty
        old = termios.tcgetattr(0)
        try:
            tty.setcbreak(0)
            k = os.read(0, 1).decode("ascii", "ignore")
            if k == "\x1b" and select.select([0], [], [], 0.06)[0]:
                seq = os.read(0, 2)
                return {b"[A": "prev", b"[D": "prev", b"[B": "next", b"[C": "next"}.get(seq, "?")
        finally:
            termios.tcsetattr(0, termios.TCSADRAIN, old)
    if k in ("\x03", "\x04", "\x1a"):
        raise KeyboardInterrupt
    return {"\r": "enter", "\n": "enter", "\x1b": "q", "\t": "next"}.get(k, k.lower())


class Page:
    def __init__(self, rich):
        self.rich = rich

    def start(self, title, section):
        if self.rich:
            print("\033[H\033[2J" + bar(title, section, width()) + "\n")
        else:
            print(safe(f"\nHallgoose  /  {title}  /  {section}"))

    def line(self, text, color=WHITE, bold=False):
        if self.rich:
            print(row(paint("  " + text, color, INK, bold), width(), bg=INK))
        else:
            print(safe(text))

    def field(self, name, value, color=WHITE):
        if self.rich:
            print(row(paint(f"  {name:15}", MUTED, INK) + paint(" " + value, color, INK, True), width(), bg=INK))
        else:
            print(safe(f"  {name:15} {value}"))

    def ask(self, question):
        prompt = "\n" + (paint(" " + question + " ", MINT, INK, True) if self.rich else question)
        return input(prompt + " > ").strip()
