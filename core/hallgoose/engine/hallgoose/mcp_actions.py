"""Built-in human-only MCP actions, recognised by meaning rather than by one server's naming.

Integrations name the same operation differently: GitHub's MCP server calls a merge
merge_pull_request, T3 Code calls it pull_request_merge, others use mergePullRequest or
pr-merge. So the tool's operation name is split into lower-case words (on _, -, . and
camelCase) and matched as a set of words, in any order.

These classes are part of the engine, not the policy files: a project can add human-only
lines to mcp-policy.txt, but it cannot remove these. They are checked before every policy
rule and hold in every mode, audit included.
"""

from __future__ import annotations

import re

# Words that make an operation read-shaped. A tool whose name contains one of these and
# no mutating word (get_merge_status, list_deployments, pull_request_read) is not an action.
READ_WORDS = {"get", "list", "read", "search", "fetch", "query", "describe", "show", "view", "check",
              "status", "lookup", "browse", "count", "preview", "diff", "log", "logs", "history",
              "info", "details", "find", "inspect", "whoami", "help", "reader"}
MUTATING_WORDS = {"create", "update", "delete", "remove", "put", "write", "upload", "set", "add", "edit",
                  "enable", "trigger", "run", "start", "execute", "apply", "force", "new", "do", "perform"}

GIT_HOST_NAMES = ("github", "gitlab", "bitbucket", "gitea", "forgejo", "codeberg", "azuredevops", "t3code")
GIT_HOST_WORDS = {"git", "t3", "ado", "devops", "vcs", "scm"}

FILE_WORDS = {"file", "files", "content", "contents", "blob", "blobs", "tree", "commit", "commits", "ref", "refs"}
FILE_VERBS = {"create", "update", "delete", "remove", "put", "write", "upload", "commit", "edit"}
DEPLOY_WORDS = {"deploy", "deploys", "deployment", "deployments", "redeploy", "rollout", "rollback",
                "promote", "publish", "release", "releases", "ship"}
REPO_WORDS = {"repo", "repos", "repository", "repositories", "project", "projects"}
REPO_VERBS = {"delete", "remove", "archive", "transfer", "rename"}
PROTECTION_WORDS = {"protection", "protections", "ruleset", "rulesets"}


def words(name: str) -> list[str]:
    """'pull_request_merge' -> ['pull', 'request', 'merge']; 'mergePullRequest' -> ['merge', 'pull', 'request']."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", spaced)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


def split_tool(tool: str) -> tuple[str, str]:
    """'mcp__github__merge_pull_request' -> ('github', 'merge_pull_request')."""
    parts = tool.split("__")
    if len(parts) >= 3 and parts[0] == "mcp":
        return parts[1], "__".join(parts[2:])
    return "", tool


def is_git_host(server: str) -> bool:
    flat = re.sub(r"[^a-z0-9]", "", server.lower())
    return any(h in flat for h in GIT_HOST_NAMES) or bool(set(words(server)) & GIT_HOST_WORDS)


def action_words(op: str) -> list[str]:
    """The words of an operation, with the noun 'merge request' (GitLab's pull request) folded to 'mr'.

    save_merge_request_review -> save, mr, review (a review, not a merge); merge_merge_request
    and merge_request_merge keep their verb 'merge'.
    """
    ws = words(op)
    out = []
    i = 0
    while i < len(ws):
        if ws[i] == "merge" and i + 1 < len(ws) and ws[i + 1] in ("request", "requests"):
            out.append("mr")
            i += 2
            continue
        out.append(ws[i])
        i += 1
    return out


def human_only(tool: str) -> str | None:
    """The human-only class of an MCP tool ('merge', 'push', 'deploy', ...), or None."""
    server, op = split_tool(tool)
    w = set(action_words(op))
    if not w:
        return None
    if w & READ_WORDS and not w & MUTATING_WORDS:
        return None
    if w & {"merge", "merges", "automerge"}:
        return "merge"
    if "mr" in w and "accept" in w:
        return "merge"        # GitLab merges a merge request by accepting it
    if "push" in w:
        return "push"
    if w & DEPLOY_WORDS:
        return "deploy or release"
    if w & REPO_WORDS and w & REPO_VERBS:
        return "repository deletion or transfer"
    if w & PROTECTION_WORDS:
        return "branch protection change"
    if is_git_host(server):
        if "pull" in w and not w & {"request", "requests"}:
            return "merge"
        # On a git host, writing files, commits or refs lands on the remote: that is a push.
        if w & FILE_WORDS and w & FILE_VERBS:
            return "push"
        if w & {"branch", "branches", "tag", "tags"} and w & {"delete", "remove", "update", "rename"}:
            return "push"
        if "secret" in w or "secrets" in w:
            return "secret change"
    return None
