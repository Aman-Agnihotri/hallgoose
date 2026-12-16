"""doctor --remote: does the git host actually require the guardrails check and a code owner?

The guardrails workflow only protects the default branch when branch protection or a ruleset
requires its check, and the CODEOWNERS rule on policy files only bites when code-owner
review is required. This reads both through the GitHub REST API. It never changes anything.

A token comes from GH_TOKEN or GITHUB_TOKEN, else from 'gh auth token'. It is sent only to
the API host (HALLGOOSE_GITHUB_API, default https://api.github.com) and never printed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

from .doctor import GAP, NA, OK, UNVERIFIED, Row, _git

CHECK_NAME = "guardrails"
CODEOWNERS_PLACES = ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")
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
            p = subprocess.run([gh, "auth", "token"], capture_output=True, text=True, timeout=20)
            if p.returncode == 0:
                return p.stdout.strip()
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


def codeowners_row(root: str) -> Row:
    for place in CODEOWNERS_PLACES:
        f = Path(root) / place
        if f.is_file():
            text = f.read_text(encoding="utf-8", errors="replace")
            lines = [ln.split("#", 1)[0].strip() for ln in text.splitlines()]
            rules = [ln for ln in lines if ln]
            if any("@your-handle" in ln for ln in rules):
                return Row("codeowners", "CODEOWNERS", GAP, f"{place} still has the @your-handle placeholder",
                           "replace @your-handle with the people who own the policy")
            if any(ln.split()[0].lstrip("/").startswith(".hallgoose") for ln in rules if ln.split()):
                return Row("codeowners", "CODEOWNERS", OK, f"{place} names owners for .hallgoose/")
            return Row("codeowners", "CODEOWNERS", GAP, f"{place} has no rule for .hallgoose/",
                       "add the lines from the kit's core/templates/CODEOWNERS")
    return Row("codeowners", "CODEOWNERS", GAP, "no CODEOWNERS file, so policy changes need no human reviewer",
               "copy the kit's core/templates/CODEOWNERS to .github/CODEOWNERS and fill in the owners")


def check(root: str) -> list[Row]:
    rows = [codeowners_row(root)]
    gr = github_repo(root)
    if gr is None:
        rows.append(Row("remote", "Git host", NA, "origin is not a GitHub repository; branch protection is not checked"))
        return rows
    owner, name = gr
    tok = token()
    try:
        info = api(f"/repos/{owner}/{name}", tok)
    except ApiError as e:
        rows.append(Row("remote", "GitHub", UNVERIFIED, f"cannot read {owner}/{name} ({e.status or 'network'}: {e})"
                        + ("" if tok else "; set GH_TOKEN or sign in with gh")))
        return rows
    branch = info.get("default_branch") or "main"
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
