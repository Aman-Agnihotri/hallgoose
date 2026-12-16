"""doctor --remote: does the git host actually require the guardrails check and a code owner?

The guardrails workflow only protects the default branch when branch protection or a ruleset
requires its check, and the CODEOWNERS rule on policy files only bites when code-owner
review is required. This reads both through the GitHub REST API. It never changes anything.

A token comes from GH_TOKEN or GITHUB_TOKEN, else from 'gh auth token'. It is sent only to
the API host (HALLGOOSE_GITHUB_API, default https://api.github.com) and never printed.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

from .doctor import GAP, NA, OK, UNVERIFIED, Row, _git

CHECK_NAME = "guardrails"
# GitHub uses the first of these it finds on the base branch, in this order.
CODEOWNERS_PLACES = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
PLACEHOLDER = "@your-handle"
# Changes to these need a code owner: the policy files, every scope file there is (listed from
# the branch), a made-up name standing for any scope someone adds, and every place a CODEOWNERS
# file could go, since adding one with higher precedence would replace the rules.
OWNED_PATHS = (".hallgoose/config.toml", ".hallgoose/roles.toml", ".hallgoose/deny-commands.txt",
               ".hallgoose/mcp-policy.txt", ".hallgoose/scopes/a-new-scope.txt", ".hallgoose/manifest.json",
               ".github/workflows/guardrails.yml", *CODEOWNERS_PLACES)
OWNER = re.compile(r"^(@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:/[A-Za-z0-9._-]+)?|[^@\s]+@[^@\s]+\.[^@\s]+)$")
GITHUB_URL = re.compile(r"^(?:https?://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+)/([^/]+?)(?:\.git)?/?$")


def github_repo(root: str) -> tuple[str, str] | None:
    url = _git(root, "remote", "get-url", "origin")
    m = GITHUB_URL.match(url.strip())
    return (m.group(1), m.group(2)) if m else None


def token() -> str:
    for k in ("GH_TOKEN", "GITHUB_TOKEN"):
        if os.environ.get(k):
            return os.environ[k]
    gh = shutil.which("gh")
    if gh:
        try:
            p = subprocess.run([gh, "auth", "token"], capture_output=True, timeout=20)
            if p.returncode == 0:
                return p.stdout.decode("utf-8", "replace").strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    return ""


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def api(path: str, tok: str):
    base = os.environ.get("HALLGOOSE_GITHUB_API", "https://api.github.com").rstrip("/")
    req = urllib.request.Request(base + path, headers={"Accept": "application/vnd.github+json",
                                                       "X-GitHub-Api-Version": "2022-11-28",
                                                       "User-Agent": "hallgoose-doctor"})
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode("utf-8")).get("message", "")
        except (ValueError, OSError):
            msg = ""
        raise ApiError(e.code, msg or e.reason) from e
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ApiError(0, str(getattr(e, "reason", e))) from e


def _check_names(protection: dict) -> list[str]:
    rsc = protection.get("required_status_checks") or {}
    names = list(rsc.get("contexts") or [])
    names += [c.get("context", "") for c in rsc.get("checks") or [] if isinstance(c, dict)]
    return names


def _covers(names: list[str]) -> bool:
    return any(n == CHECK_NAME or n.endswith(f"/ {CHECK_NAME}") or n.endswith(f"/{CHECK_NAME}") for n in names)


# ---------------------------------------------------------------- CODEOWNERS

class Unsupported(Exception):
    pass


def parse_codeowners(text: str) -> list[tuple[int, str, list[str]]]:
    """(line number, pattern, owners) for each rule. Raises Unsupported for syntax this check
    does not evaluate (escapes, negation, character ranges), rather than guessing."""
    rules = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "\\" in line or line.startswith("!") or "[" in line.split()[0]:
            raise Unsupported(f"line {n} uses syntax doctor does not evaluate ('{line[:60]}')")
        tokens = line.split()
        owners = []
        for t in tokens[1:]:
            if t.startswith("#"):
                break
            owners.append(t)
        rules.append((n, tokens[0], owners))
    return rules


def pattern_regex(pattern: str) -> re.Pattern:
    """A CODEOWNERS pattern (gitignore rules, as GitHub documents them) as a regex on a path."""
    anchored = pattern.startswith("/") or "/" in pattern.strip("/")
    p = pattern.strip("/") if pattern != "/" else ""
    dir_only = pattern.endswith("/") and pattern != "/"
    rx, i = "", 0
    while i < len(p):
        if p.startswith("**/", i):
            rx, i = rx + "(?:.*/)?", i + 3
        elif p.startswith("/**", i) and i + 3 == len(p):
            rx, i = rx + "/.*", i + 3
        elif p.startswith("**", i):
            rx, i = rx + ".*", i + 2
        elif p[i] == "*":
            rx, i = rx + "[^/]*", i + 1
        elif p[i] == "?":
            rx, i = rx + "[^/]", i + 1
        else:
            rx, i = rx + re.escape(p[i]), i + 1
    prefix = "" if anchored else "(?:.*/)?"
    if dir_only:
        suffix = "/.*"
    elif p.endswith("/*"):
        suffix = ""          # docs/* owns the files directly in docs/, not deeper ones
    else:
        suffix = "(?:/.*)?"  # a pattern that names a folder owns everything in it
    return re.compile("^" + prefix + rx + suffix + "$")


def owners_for(rules, path: str):
    """The last rule that matches path (GitHub: the last match wins), or None."""
    hit = None
    for rule in rules:
        if pattern_regex(rule[1]).match(path):
            hit = rule
    return hit


def evaluate(text: str, place: str, errors: dict[int, str] | None, scopes: list[str] = ()) -> Row:
    """Does every policy path resolve to a rule with real owners? errors: GitHub's
    line -> message, or None when they could not be read; scopes: the scope files there are."""
    try:
        rules = parse_codeowners(text)
    except Unsupported as e:
        return Row("codeowners", "CODEOWNERS", UNVERIFIED, f"{place}: {e}, so coverage of the policy cannot be established")
    paths = list(dict.fromkeys([*OWNED_PATHS, *(f".hallgoose/scopes/{n}" for n in scopes)]))
    bad, placeholder, flagged = [], [], []
    for path in paths:
        rule = owners_for(rules, path)
        if rule is None:
            bad.append(f"{path} (no rule)")
            continue
        n, pattern, owners = rule
        real = [o for o in owners if o != PLACEHOLDER and OWNER.match(o)]
        if PLACEHOLDER in owners and not real:
            placeholder.append(path)
        elif not real:
            bad.append(f"{path} (line {n} '{pattern}' has no owners)")
        elif errors and n in errors:
            flagged.append(f"{path} (line {n}: {errors[n]})")
    if placeholder:
        return Row("codeowners", "CODEOWNERS", GAP, f"{place} still gives {', '.join(placeholder[:3])} to the {PLACEHOLDER} placeholder",
                   f"replace {PLACEHOLDER} with the people who own the policy")
    if bad:
        return Row("codeowners", "CODEOWNERS", GAP, f"{place} leaves policy without an owner: {'; '.join(bad[:4])}",
                   "give every line from the kit's core/templates/CODEOWNERS a real owner, and keep later lines from overriding them")
    if flagged:
        return Row("codeowners", "CODEOWNERS", GAP, f"GitHub reports errors on the rules that own the policy: {'; '.join(flagged[:3])}",
                   "fix the owners GitHub reports (each needs write access to the repository)")
    if errors is None:
        return Row("codeowners", "CODEOWNERS", UNVERIFIED, f"{place} names owners for every policy path, but GitHub's check of those "
                                                           "owners could not be read")
    return Row("codeowners", "CODEOWNERS", OK, f"{place} gives every policy path a real owner")


def codeowners_row(root: str) -> Row:
    """The local copy only: what is on the default branch is what counts ('doctor --remote')."""
    for place in CODEOWNERS_PLACES:
        f = Path(root) / place
        if f.is_file():
            sd = Path(root) / ".hallgoose" / "scopes"
            scopes = sorted(x.name for x in sd.iterdir() if x.is_file()) if sd.is_dir() else []
            row = evaluate(f.read_text(encoding="utf-8", errors="replace"), place, None, scopes)
            if row.status == UNVERIFIED and "could not be read" in row.detail:
                row.detail = (f"the local {place} names owners for every policy path; 'doctor --remote' checks the copy on "
                              "the default branch and GitHub's view of the owners")
            return row
    return Row("codeowners", "CODEOWNERS", GAP, "no CODEOWNERS file, so policy changes need no human reviewer",
               "copy the kit's core/templates/CODEOWNERS to .github/CODEOWNERS and fill in the owners")


def remote_codeowners(owner: str, name: str, branch: str, tok: str) -> Row:
    """CODEOWNERS as GitHub applies it: the first file in GitHub's order on the default branch."""
    ref = urllib.parse.quote(branch, safe="")
    for place in CODEOWNERS_PLACES:
        try:
            got = api(f"/repos/{owner}/{name}/contents/{place}?ref={ref}", tok)
        except ApiError as e:
            if e.status == 404:
                continue
            return Row("codeowners", "CODEOWNERS", UNVERIFIED, f"cannot read {place} on {branch} ({e.status or 'network'}: {e})")
        try:
            text = base64.b64decode(got.get("content", "")).decode("utf-8")
        except (ValueError, AttributeError, UnicodeDecodeError):
            return Row("codeowners", "CODEOWNERS", UNVERIFIED, f"{place} on {branch} could not be decoded")
        try:
            listing = api(f"/repos/{owner}/{name}/contents/.hallgoose/scopes?ref={ref}", tok)
            scopes = sorted(x["name"] for x in listing if isinstance(x, dict) and x.get("type") == "file" and x.get("name"))
        except ApiError as e:
            if e.status != 404:
                return Row("codeowners", "CODEOWNERS", UNVERIFIED,
                           f"cannot list .hallgoose/scopes on {branch} ({e.status or 'network'}: {e}), so scope ownership is unknown")
            scopes = []
        except (TypeError, KeyError):
            return Row("codeowners", "CODEOWNERS", UNVERIFIED, f"the listing of .hallgoose/scopes on {branch} was not understood")
        try:
            listed = api(f"/repos/{owner}/{name}/codeowners/errors?ref={ref}", tok)
            errors = {}
            for e in listed.get("errors") or []:
                if isinstance(e, dict) and isinstance(e.get("line"), int):
                    errors.setdefault(e["line"], str(e.get("message") or e.get("kind") or "error").splitlines()[0][:120])
        except (ApiError, AttributeError):
            errors = None
        row = evaluate(text, place, errors, scopes)
        row.detail += f" (on {branch})"
        return row
    return Row("codeowners", "CODEOWNERS", GAP, f"no CODEOWNERS file on {branch}, so policy changes need no human reviewer",
               "commit the kit's core/templates/CODEOWNERS as .github/CODEOWNERS with real owners")


def check(root: str) -> list[Row]:
    gr = github_repo(root)
    if gr is None:
        return [codeowners_row(root),
                Row("remote", "Git host", NA, "origin is not a GitHub repository; branch protection is not checked")]
    rows = []
    owner, name = gr
    tok = token()
    try:
        info = api(f"/repos/{owner}/{name}", tok)
    except ApiError as e:
        rows.append(codeowners_row(root))
        rows.append(Row("remote", "GitHub", UNVERIFIED, f"cannot read {owner}/{name} ({e.status or 'network'}: {e})"
                        + ("" if tok else "; set GH_TOKEN or sign in with gh")))
        return rows
    branch = info.get("default_branch") or "main"
    rows.append(remote_codeowners(owner, name, branch, tok))
    rows.append(Row("remote", "GitHub", OK, f"{owner}/{name}, default branch {branch}"))

    required, code_owner, sources, unknown = [], False, [], []
    try:
        rules = api(f"/repos/{owner}/{name}/rules/branches/{branch}", tok)
        for r in rules if isinstance(rules, list) else []:
            params = r.get("parameters") or {}
            if r.get("type") == "required_status_checks":
                required += [c.get("context", "") for c in params.get("required_status_checks") or []]
                sources.append("ruleset")
            if r.get("type") == "pull_request" and params.get("require_code_owner_review"):
                code_owner = True
                sources.append("ruleset")
    except ApiError as e:
        if e.status != 404:          # 404: no rules apply to the branch
            unknown.append(f"rulesets ({e.status or 'network'})")
    try:
        prot = api(f"/repos/{owner}/{name}/branches/{branch}/protection", tok)
        required += _check_names(prot)
        if (prot.get("required_pull_request_reviews") or {}).get("require_code_owner_reviews"):
            code_owner = True
        sources.append("branch protection")
    except ApiError as e:
        if e.status != 404:          # 404: no classic protection (or no admin rights to see it)
            unknown.append(f"branch protection ({e.status or 'network'})")

    if _covers(required):
        rows.append(Row("required-check", "Guardrails required", OK, f"'{CHECK_NAME}' is a required check on {branch}"))
    elif unknown:
        rows.append(Row("required-check", "Guardrails required", UNVERIFIED,
                        f"could not read {', '.join(unknown)}; '{CHECK_NAME}' is not required by what was readable"))
    else:
        rows.append(Row("required-check", "Guardrails required", GAP,
                        f"no ruleset or branch protection on {branch} requires the '{CHECK_NAME}' check, so a failing check can still merge",
                        f"require the '{CHECK_NAME}' status check on {branch} (a ruleset or branch protection)"))
    if code_owner:
        rows.append(Row("code-owner", "Code-owner review", OK, f"required on {branch}"))
    elif unknown:
        rows.append(Row("code-owner", "Code-owner review", UNVERIFIED, f"could not read {', '.join(unknown)}"))
    else:
        rows.append(Row("code-owner", "Code-owner review", GAP, f"not required on {branch}, so CODEOWNERS does not protect the policy",
                        f"require review from code owners on {branch}"))
    return rows
