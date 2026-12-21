"""Project policy and worktree state.

Policy is read from a policy directory (normally <project>/.hallgoose; in CI,
the base branch's copy). Worktree state (the active scope and role) is always
read from the project itself, because it is per worktree and untracked.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import globs, holds

SCOPE_HEADER = "# hallgoose scope:"
TOOLING_SCOPE = "tooling"
ROLES = ("orchestrator", "architect", "implementer", "reviewer")
MODES = ("standard", "strict", "audit")
COMMIT_MODES = ("agent", "human")

CANARY = ".hallgoose/.canary"   # doctor --canary's target
# doctor --canary --cockpit NAME aims at .hallgoose/.canary.NAME, so the receipt names the cockpit.
CANARY_LABEL = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


def is_canary(rel: str) -> bool:
    return rel == CANARY or (rel.startswith(CANARY + ".") and bool(CANARY_LABEL.fullmatch(rel[len(CANARY) + 1:])))

# ---- Protected path categories (built in; config can only add to them) ----

STATE_FILES = [".hallgoose/scope-active.txt", ".hallgoose/role-active.txt",
               ".hallgoose/roles.local.toml", ".claude/settings.local.json", ".agents/settings.local.json",
               # doctor's canary target: denied in every scope and mode, so a denied write proves the hook ran
               CANARY, CANARY + ".*"]
GIT_INTERNALS = [".git", ".git/**"]
SECRET_GLOBS = ["**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/id_rsa", "**/id_rsa.*",
                "**/id_dsa", "**/id_ecdsa", "**/id_ed25519", "**/id_ed25519.*", "**/*.p12",
                "**/*.pfx", "**/*.jks", "**/*.keystore", "**/.netrc", "**/.pgpass",
                "**/credentials.json", "**/service-account*.json", "**/.aws/credentials"]
SECRET_EXEMPT = ["**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist",
                 "**/*.pub"]
POLICY_GLOBS = [".hallgoose/config.toml", ".hallgoose/roles.toml", ".hallgoose/deny-commands.txt",
                ".hallgoose/mcp-policy.txt", ".hallgoose/scopes/**", ".hallgoose/manifest.json",
                ".github/workflows/guardrails.yml", "CODEOWNERS", ".github/CODEOWNERS",
                "docs/CODEOWNERS", ".gitlab/CODEOWNERS"]
GUARD_GLOBS = [".hallgoose/**", ".claude/**", ".codex/**", ".agents/**", ".agent/**",
               "scripts/checks/**", ".githooks/**", ".github/workflows/**", "AGENTS.md", "CLAUDE.md",
               ".gitattributes", "docs/work/_template.md"]


class PolicyError(ValueError):
    pass


def handoff_directory(paths: dict) -> str:
    directory = paths.get("handoff_dir", "docs/work")
    if not isinstance(directory, str) or not re.fullmatch(r"[\w-]+(?:/[\w-]+)*", directory):
        raise PolicyError("paths.handoff_dir must be a relative project directory")
    return directory


def _read_scope(policy_dir: Path, name: str) -> list[str]:
    """Read just the scope file so state validation never reloads the whole policy."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise PolicyError(f"'{name}' is not a valid scope name")
    f = policy_dir / "scopes" / f"{name}.txt"
    if not f.is_file():
        raise PolicyError(f"scope '{name}' has no file .hallgoose/scopes/{name}.txt")
    try:
        return globs.read_glob_file(f.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, OSError) as e:
        raise PolicyError(f".hallgoose/scopes/{name}.txt cannot be read as UTF-8 text ({type(e).__name__}); save it as UTF-8") from e
    except globs.GlobError as e:
        raise PolicyError(f".hallgoose/scopes/{name}.txt: {e}") from e


@dataclass
class DenyRule:
    id: str
    regex: re.Pattern
    reason: str
    line: int


@dataclass
class McpRule:
    subject: re.Pattern
    verdict: str
    tool: re.Pattern
    text: str
    line: int


@dataclass
class Policy:
    policy_dir: Path
    mode: str = "standard"
    commit_mode: str = "agent"
    forbid_attribution: bool = True
    project_stop: bool = False
    handoff_dir: str = "docs/work"
    migration_register: str | None = None
    extra_guard: list[str] = field(default_factory=list)
    extra_secrets: list[str] = field(default_factory=list)
    extra_policy: list[str] = field(default_factory=list)
    allowed_subagents: list[str] = field(default_factory=lambda: ["architect", "implementer"])
    # Per-harness opt-ins, added to allowed_subagents for that harness only ([subagents.<harness>]).
    harness_subagents: dict[str, list[str]] = field(default_factory=dict)
    deny_rules: list[DenyRule] = field(default_factory=list)
    mcp_rules: list[McpRule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def subagents_for(self, harness) -> list[str]:
        """The subagent types allowed for one harness: the shared list plus its own opt-ins."""
        extra = self.harness_subagents.get(harness, []) if isinstance(harness, str) else []
        return list(dict.fromkeys([*self.allowed_subagents, *extra]))

    # ---- file names, as shown to people ----
    def label(self, name: str) -> str:
        return f".hallgoose/{name}"

    def load_scope(self, name: str) -> list[str]:
        return _read_scope(self.policy_dir, name)

    # ---- path categories ----
    def category(self, rel: str) -> tuple[str, str]:
        """(category, matching pattern) for a repo-relative path.

        Categories: never, secret, policy, guard, project.
        """
        for p in GIT_INTERNALS:
            if globs.match(p, rel):
                return "never", p
        for p in STATE_FILES:
            if globs.match(p, rel.casefold()):
                return "never", p
        hit = globs.match_any(SECRET_GLOBS + self.extra_secrets, rel)
        if hit and not globs.match_any(SECRET_EXEMPT, rel):
            return "secret", hit
        hit = globs.match_any(POLICY_GLOBS + self.extra_policy, rel)
        if hit:
            return "policy", hit
        hit = globs.match_any(GUARD_GLOBS + self.extra_guard, rel)
        if hit:
            return "guard", hit
        return "project", ""

    def category_source(self, cat: str, pattern: str) -> str:
        builtin = dict(zip(("secret", "policy", "guard"), (SECRET_GLOBS, POLICY_GLOBS, GUARD_GLOBS)))
        if pattern and pattern not in builtin.get(cat, []) and pattern not in GIT_INTERNALS + STATE_FILES:
            return ".hallgoose/config.toml [paths]"
        return "built-in protected paths"


def _parse_deny_file(text: str, errors: list[str]) -> list[DenyRule]:
    rules = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", parts[0]):
            errors.append(f"deny-commands.txt line {n}: expected '<rule-id> <regex> [=> reason]'")
            continue
        rid, rest = parts
        if " => " in rest:
            rx, reason = rest.rsplit(" => ", 1)
        else:
            rx, reason = rest, f"the command matches the project's human-only rule '{rid}'."
        try:
            rules.append(DenyRule(rid, re.compile(rx.strip()), reason.strip(), n))
        except re.error as e:
            errors.append(f"deny-commands.txt line {n} ({rid}): bad regex: {e}")
    return rules


def _parse_mcp_file(text: str, errors: list[str]) -> list[McpRule]:
    rules = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3 or parts[1] not in ("allow", "deny", "human-only"):
            errors.append(f"mcp-policy.txt line {n}: expected '<role-regex> allow|deny|human-only <tool-regex>'")
            continue
        try:
            rules.append(McpRule(re.compile(parts[0]), parts[1], re.compile(parts[2]), line, n))
        except re.error as e:
            errors.append(f"mcp-policy.txt line {n}: bad regex: {e}")
    return rules


_CONFIG_KEYS = {
    "commits": {"mode", "forbid_attribution"},
    "enforcement": {"mode", "project_stop"},
    "paths": {"handoff_dir", "protected", "secrets", "policy", "migration_register"},
    "subagents": {"allowed", "claude", "codex", "antigravity"},
}
SUBAGENT_HARNESSES = ("claude", "codex", "antigravity")


def _str_list(v, where, errors) -> list[str]:
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        errors.append(f"config.toml {where} must be a list of strings")
        return []
    out = []
    for x in v:
        try:
            globs.compile_glob(x)
            out.append(x)
        except globs.GlobError as e:
            errors.append(f"config.toml {where}: {e}")
    return out


def load_policy(policy_dir: str | Path) -> Policy:
    """Loads policy. Problems are collected in .errors; callers fail closed on them."""
    pd = Path(policy_dir)
    pol = Policy(policy_dir=pd)
    errors = pol.errors
    if not pd.is_dir():
        errors.append(f"no policy directory at {pd}")
        return pol

    cfg_file = pd / "config.toml"
    if cfg_file.is_file():
        try:
            cfg = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            errors.append(f"config.toml: {e}")
            cfg = {}
        for table, val in cfg.items():
            if table not in _CONFIG_KEYS or not isinstance(val, dict):
                errors.append(f"config.toml: unknown table [{table}]")
                continue
            for k in val:
                if k not in _CONFIG_KEYS[table]:
                    errors.append(f"config.toml: unknown key {table}.{k}")
        commits = cfg.get("commits", {}) if isinstance(cfg.get("commits"), dict) else {}
        pol.commit_mode = commits.get("mode", "agent")
        if pol.commit_mode not in COMMIT_MODES:
            errors.append(f"config.toml commits.mode must be one of {', '.join(COMMIT_MODES)}")
        fa = commits.get("forbid_attribution", True)
        if not isinstance(fa, bool):
            errors.append("config.toml commits.forbid_attribution must be true or false")
        else:
            pol.forbid_attribution = fa
        enf = cfg.get("enforcement", {}) if isinstance(cfg.get("enforcement"), dict) else {}
        project_stop = enf.get("project_stop", False)
        if not isinstance(project_stop, bool):
            errors.append("config.toml enforcement.project_stop must be true or false")
        else:
            pol.project_stop = project_stop
        pol.mode = enf.get("mode", "standard")
        if pol.mode not in MODES:
            errors.append(f"config.toml enforcement.mode must be one of {', '.join(MODES)}")
        paths = cfg.get("paths", {}) if isinstance(cfg.get("paths"), dict) else {}
        pol.extra_guard = _str_list(paths.get("protected", []), "paths.protected", errors)
        try:
            pol.migration_register = holds.setting(paths)
        except ValueError as exc:
            errors.append(f"config.toml: {exc}")
        try:
            pol.handoff_dir = handoff_directory(paths)
            template = f"{pol.handoff_dir}/_template.md"
            if template not in GUARD_GLOBS:
                pol.extra_guard.append(template)
        except PolicyError as e:
            errors.append(f"config.toml {e}")
        pol.extra_secrets = _str_list(paths.get("secrets", []), "paths.secrets", errors)
        pol.extra_policy = _str_list(paths.get("policy", []), "paths.policy", errors)
        sub = cfg.get("subagents", {}) if isinstance(cfg.get("subagents"), dict) else {}
        if "allowed" in sub:
            al = sub["allowed"]
            if isinstance(al, list) and all(isinstance(x, str) for x in al):
                pol.allowed_subagents = al
            else:
                errors.append("config.toml subagents.allowed must be a list of strings")
        for h in SUBAGENT_HARNESSES:
            if h not in sub:
                continue
            t = sub[h]
            if not isinstance(t, dict) or set(t) - {"allowed"}:
                errors.append(f"config.toml [subagents.{h}] may only set allowed")
                continue
            al = t.get("allowed", [])
            if isinstance(al, list) and all(isinstance(x, str) for x in al):
                pol.harness_subagents[h] = al
            else:
                errors.append(f"config.toml subagents.{h}.allowed must be a list of strings")
    else:
        errors.append("config.toml is missing")

    deny_text = _read_policy_text(pd / "deny-commands.txt", errors)
    if deny_text is not None:
        pol.deny_rules = _parse_deny_file(deny_text, errors)
    mcp_text = _read_policy_text(pd / "mcp-policy.txt", errors)
    if mcp_text is not None:
        pol.mcp_rules = _parse_mcp_file(mcp_text, errors)
    return pol


def _read_policy_text(f: Path, errors: list[str]) -> str | None:
    if not f.is_file():
        errors.append(f"{f.name} is missing")
        return None
    try:
        return f.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as e:
        errors.append(f"{f.name} cannot be read as UTF-8 text ({type(e).__name__}); save it as UTF-8")
        return None


# ---- roles files ----

def _check_models(models, where: str, errors: list[str]) -> dict:
    out = {}
    if not isinstance(models, dict):
        errors.append(f"{where} [models] must be a table")
        return out
    for k, v in models.items():
        if k not in ROLES:
            errors.append(f"{where} [models]: unknown role '{k}' (roles: {', '.join(ROLES)})")
        elif not isinstance(v, str) or (v and not re.fullmatch(r"(claude|codex|antigravity):[A-Za-z0-9._-]+", v)):
            errors.append(f"{where} [models].{k} must be '<harness>:<model>' or empty")
        else:
            out[k] = v
    return out


def load_roles(policy_dir: str | Path, project_root: str | Path | None = None) -> tuple[dict, dict, list[str]]:
    """(project models, local overrides, errors). roles.local.toml may only set [models]."""
    errors: list[str] = []
    pd = Path(policy_dir)
    project, local = {}, {}
    f = pd / "roles.toml"
    if f.is_file():
        try:
            data = tomllib.loads(f.read_text(encoding="utf-8"))
            for k in data:
                if k != "models":
                    errors.append(f"roles.toml: unknown table [{k}]")
            project = _check_models(data.get("models", {}), "roles.toml", errors)
        except tomllib.TOMLDecodeError as e:
            errors.append(f"roles.toml: {e}")
    lf = Path(project_root or pd.parent) / ".hallgoose" / "roles.local.toml"
    if lf.is_file():
        try:
            data = tomllib.loads(lf.read_text(encoding="utf-8"))
            for k in data:
                if k != "models":
                    errors.append(f"roles.local.toml may only set [models]; '{k}' is not allowed "
                                  "(a personal file can never change project policy)")
            local = _check_models(data.get("models", {}), "roles.local.toml", errors)
        except tomllib.TOMLDecodeError as e:
            errors.append(f"roles.local.toml: {e}")
    return project, local, errors


# ---- worktree state ----

@dataclass
class WorktreeState:
    scope: str | None          # active scope name, None when locked
    globs: list[str]           # the active scope's patterns
    role: str | None           # orchestration role of this worktree, if any
    errors: list[str] = field(default_factory=list)
    packet: str | None = None

    @property
    def locked(self) -> bool:
        return self.scope is None

    @property
    def subject(self) -> str:
        """Who the MCP policy is about: the role, else implementer (scoped) or readonly (locked)."""
        if self.role:
            return self.role
        return "readonly" if self.locked else "implementer"


def parse_scope_active(text: str) -> tuple[str | None, list[str]]:
    name = None
    for line in text.splitlines():
        if line.startswith(SCOPE_HEADER):
            name = line[len(SCOPE_HEADER):].strip() or None
            break
    return name, globs.read_glob_file(text)


def load_state(project_root: str | Path) -> WorktreeState:
    hg = Path(project_root) / ".hallgoose"
    errors = []
    scope, pats, role = None, [], None
    sf = hg / "scope-active.txt"
    if sf.is_file():
        try:
            scope, pats = parse_scope_active(sf.read_text(encoding="utf-8"))
            if scope is None:
                scope = "unnamed"
        except (globs.GlobError, UnicodeDecodeError) as e:
            errors.append(f"scope-active.txt: {e}")
            scope, pats = "invalid", []
    rf = hg / "role-active.txt"
    packet = None
    if rf.is_file():
        r, _, packet_id = rf.read_text(encoding="utf-8", errors="replace").strip().partition(" ")
        if packet_id:
            if r != "implementer" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", packet_id):
                errors.append("role-active.txt has an invalid packet assignment")
            else:
                packet = packet_id
        if r in ROLES:
            role = r
        else:
            errors.append(f"role-active.txt names unknown role '{r}'")
    if scope and not role:
        from .exchange import enabled
        if enabled(project_root):
            errors.append("only an implementer can activate a scope. Run hallgoose worktree adopt")
    if role and role != "implementer" and scope:
        errors.append(f"{role} requires a locked worktree")
    if role == "implementer" and scope:
        from .repo import current_branch
        try:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", scope):
                raise PolicyError("invalid active scope name. Ask a person to run hallgoose worktree adopt on the work branch")
            if current_branch(str(project_root)) != f"work/{scope}":
                errors.append(f"implementer requires branch work/{scope}. Ask a person to run git switch work/{scope}")
            elif _read_scope(hg, scope) != pats:
                assignment = f" --packet {packet}" if packet else ""
                errors.append("the active scope changed. Ask a person to review it and run hallgoose worktree adopt" + assignment)
        except PolicyError as e:
            errors.append(str(e))
    return WorktreeState(scope, pats, role, errors, packet)
