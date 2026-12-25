"""Deny a pipe into a shell or interpreter that has no script file.

Read-only second look at already lexed text. It never changes how other rules split a command,
so it can add a deny but can never remove one. Unusual spellings are known limits, not bugs.
"""

from __future__ import annotations

import re

from .pswrite import WRAPPERS

_FAMILY = (
    # names, options whose next word is a value, options that do not run piped text
    (r"bash|sh|zsh|dash|ksh|fish|ash", r"[-+][A-Za-z]*[oO]|--rcfile|--init-file", r"--version|--help"),
    (r"python[0-9.]*|py", r"-[WX]", r"-V|--version|-h|--help|-m.*"),
    (r"node|nodejs|tsx|ts-node|deno|bun", r"-r|--require|--import|--loader|--env-file|--input-type|-C|--conditions|"
     r"--tsconfig|-P|--project", r"-v|-V|--version|-h|--help|--test"),
    (r"perl", r"-I", r"-v|-V|--version|-h|--help"),
    (r"ruby", r"-I|-r", r"--version|-h|--help"),
    (r"php", r"-c|-d", r"-v|--version|-h|--help|-l|-r"),
)
_STDIN = {"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
_REDIRECT = re.compile(r"(?:\d+|[*&])?(?:>>|>\||>)(?:&(?:\d+|-)|\s*[^\s|;&()]+)")
# A | that is not a pipe: between the names of a case arm, and inside a [[ ]] test.
_CASE_ARM = re.compile(r"(\bcase\s+\S+\s+in\s+|;;\s*|\n[ \t]*)[^\s()|;&<]+(?:[ \t]*\|[ \t]*[^\s()|;&<]+)+[ \t]*\)")
_TEST = re.compile(r"(?:^|[;&|({!\n]|\b(?:if|elif|while|until|then|do|else)\b)[ \t]*\[\[\s[^;\n]{0,500}?[\s)]\]\]")
_PIPE = re.compile(r"(?<!\|)\|&?(?!\|)[\s({!&]*([^|;&\n)}]*)")


def _unquote(text: str, esc: str) -> str | None:
    """Drop quotes and escapes; separators and blanks that were quoted become '_'."""
    out, quote, i = [], "", 0
    while i < len(text):
        c = text[i]
        if c == esc and quote != "'" and i + 1 < len(text):
            i += 1
            c = text[i] if text[i].isalnum() else "_"
        elif c == quote:
            quote = c = ""
        elif quote:
            c = c if c not in " \t\r\n|;&(){}<>'\"" else "_"
        elif c in "'\"":
            quote, c = c, ""
        out.append(c)
        i += 1
    return None if quote else "".join(out)


def _name(word: str) -> str:
    return re.sub(r"\.(?:exe|cmd|bat)$", "", re.split(r"[\\/]", word.lower())[-1])


def _reads_stdin(words: list[str]) -> str:
    """The shell or interpreter name when these words run whatever is piped in, else ''."""
    i = 0
    while i < len(words) and (_name(words[i]) in WRAPPERS or re.match(r"[A-Za-z_]\w*=|-|&$|[0-9.]+[smhd]?$", words[i])):
        if _name(words[i]) == "command" and words[i + 1:i + 2] in (["-v"], ["-V"]):
            return ""
        i += 1
    if i == len(words):
        return ""
    name, args = _name(words[i]), words[i + 1:]
    if name == "cmd":
        return "" if args == ["/?"] else name
    family = next((f for f in _FAMILY if re.fullmatch(f[0], name)), None)
    if family is None:
        return ""
    shell = family is _FAMILY[0]
    if shell and args == ["-n"]:
        return ""
    if name in ("deno", "bun") and args[:1] == ["run"]:
        args = args[1:]
    j = 0
    while j < len(args):
        a = args[j]
        if re.fullmatch(family[2], a):
            return ""
        if a in _STDIN or shell and re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", a):
            return name
        if not a.startswith(("-", "+")):
            return ""
        j += 2 if re.fullmatch(family[1], a) else 1
    return name


def find(text: str, dialect: str) -> str:
    plain = _unquote(re.sub(r"\$\(__HG_SUB__\)|`__HG_BT__`", "_", text), "\\" if dialect == "bash" else "`")
    if plain is None or "|" not in plain:
        return ""
    plain = _TEST.sub(lambda m: m[0] if "<(" in m[0] else m[0].replace("|", "_"), _REDIRECT.sub(" ", plain))
    if "case" in plain:
        plain = _CASE_ARM.sub(r"\1_)", plain)
    return next((n for m in _PIPE.finditer(plain) if (n := _reads_stdin(m.group(1).split()))), "")
