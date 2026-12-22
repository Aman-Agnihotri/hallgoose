"""Static checks on the message arguments of one Git or GitHub CLI invocation."""

from __future__ import annotations

import re

from .. import verdict as V
from . import gitnorm, pswrite, tokens

ATTRIBUTION = re.compile(r"co-authored-by\s*:|generated\s+with\s.{0,8}(?:claude|antigravity|gemini|copilot|codex)", re.I)

# Separate options that consume a value from switches. In a short bundle
# the first value-taking option owns the entire remainder, even if it starts '-'.
_GIT_SOURCE = {"file", "template", "reuse-message", "reedit-message", "fixup", "squash", "edit", "no-message"}
_GIT_VALUES = {"author", "date", "cleanup", "pathspec-from-file", "unified", "inter-hunk-context"}
_GIT_LONG = _GIT_SOURCE | _GIT_VALUES | {"message", "trailer"}
_PR_SOURCE = {"body-file", "template", "fill", "fill-first", "fill-verbose", "editor", "recover", "web"}
_PR_VALUES = {"assignee", "base", "head", "label", "milestone", "project", "reviewer", "repo"}
_GIT_SHORT = {"m": "message", "U": "unified", "c": "reedit-message", "C": "reuse-message",
              "F": "file", "t": "template", "e": "edit"}
_PR_SHORT = {"b": "body", "t": "title", "F": "body-file", "T": "template", "f": "fill",
             "e": "editor", "w": "web", **dict.fromkeys("aBHlmprR", "other")}


def _option(word, git):
    """Return the relevant option and its attached argument, if present."""
    if word.startswith("--"):
        name, sep, value = word[2:].partition("=")
        if git and name not in _GIT_LONG:
            matches = [opt for opt in _GIT_LONG if opt.startswith(name)]
            if len(matches) == 1:
                name = matches[0]
        return name, value if sep else None
    short = _GIT_SHORT if git else _PR_SHORT
    for i, flag in enumerate(word[1:], 1):
        if flag in short:
            return short[flag], word[i + 1:] or None
        if git and flag in "Su":  # optional values must be attached
            break
    return "", None


def _check(args, git, require_message):
    source = _GIT_SOURCE if git else _PR_SOURCE
    values = _GIT_VALUES if git else _PR_VALUES
    fields = {"message", "trailer"} if git else {"title", "body"}
    alternative = ("Use a literal inline -m for each paragraph (repeat -m as needed)." if git else
                   "Use a literal inline --body and a plain title.")
    unverified = False
    has_message = False
    arguments = iter(args)
    for word, literal in arguments:
        if word == "--":
            break
        if not literal and word.startswith(("$", "`", "@")):
            # An expansion may introduce another message option.
            unverified = True
        if not word.startswith("-"):
            continue
        name, value = _option(word, git)
        if name in source:
            unverified = True
            continue
        if name not in fields and name not in values and name != "other":
            continue
        if value is None:
            value, literal = next(arguments, ("", False))
        if name not in fields:
            continue
        if name == "trailer":
            # Git also accepts --trailer token=value and renders it as token: value.
            value = value.replace("=", ":", 1)
        if ATTRIBUTION.search(value):
            return V.deny("attribution", "Attribution text is forbidden. " + alternative,
                          V.HUMAN_ONLY, policy=".hallgoose/config.toml")
        if not literal:
            unverified = True
        if name in ("message", "body"):
            has_message = True
    if unverified or (require_message and not has_message):
        return V.deny("commit-message-source", "The message cannot be verified before execution. " + alternative,
                      V.HUMAN_ONLY, policy=".hallgoose/config.toml")


_NESTED_COMMAND = re.compile(r"\b(?:git\s+commit|gh\s+pr\s+(?:create|edit|comment|merge))\b", re.I)
_PREFIXES = {"!", "if", "then", "else", "elif", "while", "until", "do", ".", "return"}
_WRAPPERS = pswrite.WRAPPERS | {"sudo", "xargs", "start-process"}
_OPERANDS = {
    "env": {"-u", "--unset", "-C", "--chdir", "-a", "--argv0"},
    "sudo": {"-u", "--user", "-g", "--group", "-h", "--host"},
    "nice": {"-n", "--adjustment"},
    "timeout": {"-k", "--kill-after", "-s", "--signal"},
    "xargs": {"-n", "--max-args", "-P", "--max-procs", "-I"},
}


def _head(words):
    """Locate the executable, skipping shell assignments and launch prefixes."""
    i = 0
    if len(words) > 2 and words[0].startswith("$") and words[1] == "=":
        i = 2
    while i < len(words):
        if re.match(r"^[A-Za-z_]\w*=", words[i]):
            i += 1
            continue
        name = re.split(r"[/\\]", words[i])[-1].lower().removesuffix(".exe")
        if name in _PREFIXES:
            i += 1
        elif name in _WRAPPERS:
            i += 1
            operands = _OPERANDS.get(name, ())
            while i < len(words) and (words[i].startswith("-") or re.fullmatch(r"\d+(\.\d+)?[smhd]?", words[i])):
                i += 2 if words[i] in operands else 1
        else:
            return i, name
    return i, ""


def check(command: str):
    try:
        for argv in tokens.invocations(command):
            words = [gitnorm.dequote(w) for w, _ in argv]
            # pswrite independently denies nested shell launchers. A quoted
            # command substitution can also hide an invocation inside data.
            for value, literal in argv:
                if not literal and _NESTED_COMMAND.search(value):
                    return V.deny("commit-message-source",
                                  "Use a direct command with repeated inline -m or an inline --body.",
                                  V.HUMAN_ONLY, policy=".hallgoose/config.toml")
            i, head = _head(words)
            words = [word.lower() for word in words]
            if head == "git" and words[i + 1:i + 2] == ["commit"]:
                result = _check(argv[i + 2:], True, True)
            elif (head == "gh" and i + 2 < len(words) and words[i + 1] == "pr"
                  and words[i + 2] in ("create", "edit", "comment", "merge")):
                result = _check(argv[i + 3:], False, words[i + 2] in ("create", "comment"))
            else:
                continue
            if result:
                return result
    except ValueError:
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
