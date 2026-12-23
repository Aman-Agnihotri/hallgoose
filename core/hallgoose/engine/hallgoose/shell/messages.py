"""Static checks on the message arguments of one Git or GitHub CLI invocation."""

from __future__ import annotations

import re

from .. import verdict as V
from . import gitnorm, lexer, pswrite, tokens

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


_NESTED_COMMAND = re.compile(r"\b(?:git\s+commit|gh\s+(?:-\S+\s+)*pr\b)", re.I)
_TEXT = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "write-output", "write-host"}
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


def _skip_repo(words, i):
    """The inherited gh --repo flag may occur on either side of 'pr'."""
    while i < len(words):
        word = words[i]
        if word in ("-R", "--repo"):
            i += 2
        elif word.startswith(("-R", "--repo=")):
            i += 1
        else:
            break
    return i


def _target(words):
    """Search through unfamiliar launchers, stopping at the first real command.

    Once the target is identified, its arguments belong to its option parser.
    Do not interpret text operands or a message as a second command.
    """
    start, head = _head(words)
    if head in _TEXT:
        return None
    return next(_actions(words, start), None)


def _actions(words, start=0):
    for i in range(start, len(words)):
        name = re.split(r"[/\\]", words[i])[-1].lower().removesuffix(".exe")
        if name == "git" and i + 1 < len(words) and words[i + 1].lower() == "commit":
            yield "commit", i + 2
        if name == "gh":
            j = _skip_repo(words, i + 1)
            if j >= len(words) or words[j].lower() != "pr":
                continue
            j = _skip_repo(words, j + 1)
            if j < len(words) and words[j].lower() in ("create", "new", "edit", "comment", "merge"):
                yield words[j].lower(), j + 1


def _ambiguous_commands(parts, forbid_attribution):
    """Recheck command heads after quotes or continuations hid a boundary.

    An apostrophe in a comment or body can pair with another on a later
    line. Proven literal blocks never contribute boundaries to this pass.
    """
    for part in parts:
        # Normalize before matching. Adjacent quoted and unquoted pieces
        # can spell one executable name, including g"it" and g'h'.
        for line in gitnorm.normalize(part).lines:
            for action, _ in _actions(re.split(r"[\s;&|<>]+", line)):
                if action == "merge":
                    return V.deny("gh-human-only", "Merging a pull request is human-only.", V.HUMAN_ONLY)
                if forbid_attribution:
                    return V.deny("commit-message-source",
                                  "Uncertain command boundary. Use separate commands and inline -m or --body.",
                                  V.HUMAN_ONLY, policy=".hallgoose/config.toml")


def _hidden_parts(command, hidden):
    for start in hidden:
        end = tokens.BOUNDARY.search(command, start)
        yield command[start:end.start() if end else None]


def _continued_parts(original):
    # A comment can end at a physical newline that normalization joined.
    # Check the entire remaining logical line once, so later continuations
    # cannot split the executable from its action or cause quadratic rescans.
    for logical in re.split(r"(?<![\\`])\n", original.replace("\r\n", "\n")):
        _, newline, rest = logical.partition("\n")
        if newline:
            yield rest


def _check_invocations(command: str, forbid_attribution: bool, *, allow_blocks: bool, hidden=None):
    try:
        for argv in tokens.invocations(command, allow_blocks=allow_blocks, hidden=hidden):
            words = [gitnorm.dequote(w) for w, _ in argv]
            # pswrite independently denies nested shell launchers. A quoted
            # command substitution can also hide an invocation inside data.
            for value, literal in argv:
                if forbid_attribution and not literal and _NESTED_COMMAND.search(value):
                    return V.deny("commit-message-source",
                                  "Use a direct command with repeated inline -m or an inline --body.",
                                  V.HUMAN_ONLY, policy=".hallgoose/config.toml")
            # script -c can take a whole shell program in a single argument.
            # It is unsafe to interpret that string as one literal message.
            start, head = _head(words)
            if forbid_attribution and head == "script" and any(
                _NESTED_COMMAND.search(w) for w in words[start + 1:]
            ):
                return V.deny("commit-message-source", "Use a direct command with inline -m or --body.",
                              V.HUMAN_ONLY, policy=".hallgoose/config.toml")
            target = _target(words)
            if not target:
                continue
            action, first = target
            if action == "merge":
                return V.deny("gh-human-only", "Merging a pull request is human-only.", V.HUMAN_ONLY)
            if not forbid_attribution:
                continue
            result = _check(argv[first:], action == "commit", action != "edit")
            if result:
                return result
    except ValueError:
        return V.deny("parse-error", gitnorm.PARSE_MSG, V.EVASION)
    return None


def check(command: str, forbid_attribution=True, *, original: str, dialect: str | None = None,
          use_lexer: bool = True):
    # Git normalisation joins continuations even in quoted bodies. The first
    # terminator may already be gone. Never infer a block from joined lines.
    allow_blocks = gitnorm.join_continuations(original) == original
    # Separate ordinary multiline prose from inputs where the two shells
    # can disagree about a comment, a continuation or a block delimiter.
    has_markup = any(x in original for x in (
        "#", "<<", "@'", '@"', "<#",
        "@\u2018", "@\u2019", "@\u201a", "@\u201b", "@\u201c", "@\u201d", "@\u201e",
    ))
    ambiguous = not allow_blocks or has_markup

    # Shared H42 lexer pass: inspect comment/heredoc/here-string-stripped executable views
    # and extracted substitutions so concrete attribution or merge denials win directly
    # without silent parser disagreement.
    lex_fallback = None
    if use_lexer and ambiguous:
        seen = {original}
        for d in lexer.dialects_for(dialect):
            lx = lexer.lex(original, d)
            if lx.ambiguous:
                continue
            candidates = []
            if lx.executable.strip() and lx.executable not in seen:
                seen.add(lx.executable)
                candidates.append(lx.executable)
            for sub in lx.substitutions:
                if sub.strip() and sub not in seen:
                    seen.add(sub)
                    candidates.append(sub)
            for part in candidates:
                gn = gitnorm.normalize(part)
                if gn.deny:
                    continue
                res = _check_invocations(gn.command, forbid_attribution, allow_blocks=True)
                if res:
                    if res.rule in ("attribution", "gh-human-only"):
                        return res
                    if lex_fallback is None:
                        lex_fallback = res

    hidden = [] if ambiguous and "\n" in original else None
    result = _check_invocations(command, forbid_attribution, allow_blocks=allow_blocks, hidden=hidden)
    if result:
        return result

    if hidden:
        result = _ambiguous_commands(_hidden_parts(command, hidden), forbid_attribution)
        if result:
            return result
    if not allow_blocks and has_markup:
        result = _ambiguous_commands(_continued_parts(original), forbid_attribution)
        if result:
            return result
    return lex_fallback
