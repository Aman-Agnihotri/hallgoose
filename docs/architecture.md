# Hallgoose: architecture design

Signed off on Dec 15, 2026. This is the design every phase is built against; change it by pull request.

## Summary

The kit is one repo-level layer that gives any project the same scopes, human-only rules, roles and checks, whichever coding agents run on it. You install it for any subset of Claude Code, Codex and Antigravity, and every combination behaves the same. It does not depend on any cockpit: T3 Code, a terminal and an IDE are all just ways to start the same CLIs.

The kit is called **hallgoose**: the GitHub repo, the `hallgoose` CLI and the `.hallgoose/` folder in each project. Its deny messages open with a plain-text "HONK.", so they read the same in every shell, Windows `cmd` included.

> **Hallgoose keeps your coding agents in their lanes.** Give them a scope. Keep the keys. Let them work.

**Goals**

- Install on any project for any subset of the three harnesses, and add or remove one later without breaking the others.
- Guardrails work on their own, for one developer with one harness. The multi-agent workflow (roles, worktrees, handoff) is an optional layer on top.
- One source of truth for scopes, the human-only list and role definitions, read by every harness.
- Honest guarantees. Hallgoose is defence in depth against agent mistakes and unintended actions, and `hallgoose doctor` shows exactly which protections are verified in each harness on this machine.
- A roles map that lets you put any model of any provider in any role, with personal overrides that never touch committed policy.
- Work the same from any cockpit: T3 Code, plain terminals, VS Code, JetBrains, Zed.

**Non-goals**

- Stopping a deliberately hostile agent or a compromised machine. Hallgoose targets mistakes and overreach.
- Running agents unattended or on a schedule.
- Spawning one provider's agent from another provider's agent. Each role runs in its own thread that a person drives.
- Replacing a cockpit or a harness. The kit adds rules; it does not run models.
- Depending on agent identity for baseline enforcement. Roles are enforced by worktree; verified agent identity is only an extra where a harness provides it.

## Design principles

1. **The repo is the source of truth.** Everything the kit enforces lives in files committed to the project. No cockpit, user setting or global hook is required for the rules to hold.
2. **Four layers, each with a stated job.** Instructions (`AGENTS.md`, role prompts) tell agents what to do. Hooks intercept and reject prohibited tool calls. Sandboxes restrict what processes can actually touch. Repository protection (pre-commit, CI, branch rules) stops noncompliant changes from merging. Each layer catches some of what the one above misses; none is a complete boundary on its own.
3. **Defence in depth, not a security boundary.** Pre-commit can be skipped with `--no-verify`, and CI runs after a push. Neither undoes local file damage, a leaked credential or a deployment that already happened. The docs say this plainly.
4. **Keep the keys away from agents.** Where the setup allows, truly human-only actions (pushing to protected branches, deploys, releases) need credentials the agent's environment does not hold. The deny list is the second line, not the first.
5. **Capabilities are verified, not assumed.** Each adapter declares what its harness can enforce, and `hallgoose doctor` checks it on the machine. Where a harness cannot do something, Hallgoose says so instead of pretending.
6. **Fail closed where possible, and say where it isn't.** Wrappers turn internal errors into denies. Antigravity lets a call through when a hook crashes, times out or prints invalid output, and Codex does when a hook fails in any way other than its exit 2 block, so `doctor` lists that as a known gap.
7. **Nothing a harness needs lives in another harness's folder.** Shared state sits in `.hallgoose/`. A Codex-plus-Antigravity install never needs `.claude/`.
8. **Write once, render per harness.** Roles, rules text and guard logic are written once in neutral form. Each adapter only translates them.
9. **Every file has one owner.** The installer records which package wrote each file and refuses to overwrite a file another package owns.
10. **Committed policy, personal preferences.** What the project enforces is committed. Which model you use is yours, kept in an ignored file, and can never weaken policy.
11. **When a guard blocks, the agent stops and reports.** It never retries a different spelling of the same action. This rule appears in every role prompt.
12. **Humans own the irreversible steps.** Implementers may commit on `work/<scope>`. Only people push, merge, force, change remotes, edit guardrails outside the tooling scope, or bypass pre-commit.
13. **Cockpit-agnostic by construction.** If a feature only works when the CLI is started from one cockpit, it does not go in the core.
14. **Hallgoose owns the delegation policy.** Which subagents may run, and where, is decided by `.hallgoose/config.toml`. A harness never widens it on its own: not through a built-in subagent, not through a subagent that picks its own workspace, and not through a name, because a name alone proves nothing about permissions.

## Layout

The kit repo holds one core and three adapters. An install copies the core plus the chosen adapters into the project and records every file in a manifest.

*Diagram: Every harness asks one engine; repository protection is the last line (how the parts fit · 3 harnesses, 1 engine, 1 floor)*

The engine and core files are shared by every harness. Hooks stop most mistakes before they run. Where a harness has a sandbox, strict mode adds it. Repository protection stops whatever slips through from merging, but it cannot undo local damage.

**Kit repo**

```
core/
  hallgoose/              -> installs as .hallgoose/
    config.toml           project policy: commit mode, enforcement mode, protected paths
    roles.toml            committed role defaults
    scopes/*.txt          glob scopes (the only scope system)
    deny-commands.txt     the only human-only list
    mcp-policy.txt        allowed MCP servers and tools
    roles/*.md            orchestrator, architect, implementer, reviewer (neutral)
    engine/               Python guard engine: parser, git normaliser, path resolver
    tests/policy-cases.tsv  shared guard cases (seeded from the 233 Kos Minar probes)
    bin/hallgoose         install, doctor, explain, set-scope, worktree, orchestration
  checks/                 -> scripts/checks/ (pre-commit + CI scope, secrets, project rules)
  githooks/pre-commit
  ci/guardrails.yml       -> .github/workflows/
  templates/AGENTS.md     neutral rules with per-harness marked sections
  engine role renderer    -> docs/work/_template.md (orchestration only)
adapters/
  claude/                 -> .claude/ (settings.json, agents/, hooks/ wrappers), CLAUDE.md
  codex/                  -> .codex/ (config.toml, agents/*.toml, hooks.json, wrappers)
  antigravity/            -> .agents/ (hooks.json, agents/, hooks/ wrappers)
  */capabilities.toml     what each harness can enforce, checked by doctor
installer/hallgoose       install | add | remove | upgrade | uninstall, run from a clone of the kit
tests/test_matrix.py      every combination, Linux + Windows
```

**Installed in a project (all three harnesses)**

```
.hallgoose/                core, owned by core
  config.toml roles.toml scopes/ roles/ engine/   committed
  roles.local.toml         personal model overrides; git-ignored
  scope-active.txt         per worktree; untracked
  role-active.txt          per worktree, orchestration only; untracked
  manifest.json            who owns which file, with checksums, and pending kit policy changes
  defaults/                the kit's shipped policy files, for comparison; guard files
.claude/  .codex/  .agents/   one per installed adapter, each owned by it
AGENTS.md                 core text + marked sections for installed harnesses
CLAUDE.md                 @AGENTS.md (Claude adapter only)
scripts/checks/  .githooks/  .github/workflows/guardrails.yml
docs/work/                handoff summaries, one per scope (orchestration only)
```

`.agents/skills/` is read by both Codex and Antigravity, so only core may write there, and only skills meant for both.

## Core

The core is what every install gets, whatever harnesses it has. Every adapter reads these files; none keeps its own copy.

**Scopes**

- A scope is a named list of globs in `.hallgoose/scopes/<scope>.txt`, committed on main. New scope files land on main first, because CI reads scopes from main.
- `hallgoose set-scope <scope>` copies the list into `.hallgoose/scope-active.txt` (untracked, per worktree), runs the path self-test and, with `--branch`, first switches to (or creates) `work/<scope>`. The scope, the mode and the protected paths are read from the destination branch after the switch. Activation is transactional: if any step fails, the worktree goes back to its previous branch and scope. Agents commit only on the `work/<scope>` branch that matches the active scope; the guard and pre-commit deny a commit anywhere else, in every mode.
- No active scope file means every write is denied. That is the lock used for read-only roles.
- Adapters that need another format compile from the globs at `set-scope` time. Codex turns them into the closest folders its permission profile can express; the guard and pre-commit then enforce the exact globs. That approximation is allowed only in standard mode, and doctor shows the difference. In strict mode, a scope the sandbox cannot represent exactly (for example apps/api/src/payments/\*.ts, when only the whole folder could be granted) is rejected at set-scope time, never widened.
- Protected paths come in four categories with different access, in the table below.

| Category | Examples | Agent access |
| --- | --- | --- |
| Secrets | real `.env` files (not `.env.example`), private keys, credential files | never, in any scope or mode |
| Guard files | `.hallgoose/engine/`, adapter hooks, `scripts/checks/`, CI workflows | only in the `tooling` scope |
| Policy | scope files, deny list, MCP policy, `config.toml`, `roles.toml`, `guardrails.yml`, CODEOWNERS | `tooling` scope, and a CODEOWNERS rule requires a human reviewer on the pull request |
| Project files | everything else | the active scope |

**CI trusts the base branch**

- CI judges a pull request with the base branch's checker and policy, not the ones in the pull request. Scopes already come from main; the engine and checks do too.
- Trust comes from the base branch as it is now (the pull request's base SHA), never from the merge base, which can be older and carry looser policy. The merge base only decides which changes the pull request makes.
- A pull request that changes the checker is still judged by the old one. The new checker runs as a separate, non-blocking job, so it gets tested before it is trusted.
- A pull request can edit the workflow file itself, which is why `guardrails.yml` is in the policy category and needs a human reviewer.
- The check only protects main if branch protection or a ruleset requires it. `hallgoose doctor --remote` (optional) checks that through the GitHub API, including that code-owner approval is required. CODEOWNERS is itself in the policy category, so it protects itself.

**Human-only list**

- `.hallgoose/deny-commands.txt` lists actions no agent may run: push, merge, force, rebase on shared branches, remote changes, `--no-verify`, release and deploy commands, and global config edits.
- It is data, read by the engine. Each entry has a test case in `policy-cases.tsv`.

**MCP policy**

- `.hallgoose/mcp-policy.txt` allowlists MCP servers and tools per role. Unknown tools are denied.
- Human-only MCP actions (merge, push or remote file writes on a git host, deploy, release, repository deletion or transfer, branch protection) are built into the engine and recognised by the words of the tool name in any order, so each integration's naming is covered. They and the file's own `human-only` lines are checked before every allow or deny rule and hold in every mode, audit included.

**Config**

Project policy and personal preferences live in separate files. `config.toml` and `roles.toml` are committed. `roles.local.toml` is git-ignored and belongs to whoever is at the keyboard, so ten contributors with ten different subscriptions never touch committed config.

```toml
# .hallgoose/config.toml  (committed: project policy)
[commits]
mode = "agent"            # implementers commit on work/<scope>; humans push

[enforcement]
mode = "standard"         # standard | strict | audit

[paths]
handoff_dir = "docs/work"
protected   = [".hallgoose/**", ".claude/**", ".codex/**", ".agents/**", "scripts/checks/**", ".githooks/**", ".github/workflows/guardrails.yml"]
```

```toml
# .hallgoose/roles.toml  (committed: role defaults)
[models]
orchestrator = "claude:sonnet-5.5"
architect    = "claude:opus-5.5"
implementer  = "claude:sonnet-5.5"
reviewer     = ""           # empty = reviewer off
```

```toml
# .hallgoose/roles.local.toml  (ignored: yours)
[models]
orchestrator = "codex:gpt-6.2"
implementer  = "antigravity:gemini-4-carbon"
```

The local file may only set `[models]`. Any other key in it is an error that `doctor` reports, so a personal file can never relax project policy.

**Project memory (optional)**

The Codex kit's architect memory (one verified fact per file, with evidence and a date) moves into core, in the shared exchange area (see Roles), so every worktree sees the same entries. It lives at `<exchange>/memory/`. Every harness's architect may write it; other roles read it. It never overrides `AGENTS.md`, the packet or what the repo shows now.

## Guard engine and wrapper contract

One Python engine makes every hook decision. Each harness gets a thin wrapper that turns its hook payload into the engine's input and the engine's verdict into the harness's deny format. The rev 6.1 parser and git normaliser are the seed.

Parsing a command is early warning, not the boundary. `npm test` looks harmless, but the scripts behind it can write anywhere, and no parser of the original command sees that. So the parser stays, because it stops most mistakes early, and the engine runs in one of three modes that say how much else stands behind it.

**Enforcement modes**

| Mode | What it enforces | Refuses to activate when |
| --- | --- | --- |
| `standard` (default) | Hooks with command analysis, pre-commit and CI | never; `doctor` warns about any harness whose hooks are not loaded or trusted, and about approximated scopes |
| `strict` | Standard, plus a verified sandbox: process writes limited to exactly the scope and the role's exchange areas | a harness cannot provide that sandbox on this OS, or the active scope cannot be represented without widening it; that harness is refused, never silently downgraded |
| `audit` | Logs what standard would deny, with the exceptions below | never; for trying a policy on an existing repo first |

**Audit mode, layer by layer**

| Layer | In audit mode |
| --- | --- |
| Hooks: scope and MCP | log the verdict, allow the call |
| Hooks: guard files and policy | still deny, so audit can never weaken its own protections |
| Hooks: human-only actions and secrets | still deny; audit never allows a push, a deploy or touching secrets |
| Hooks and pre-commit: commit branch | still deny; agents commit only on the matching `work/<scope>` branch |
| Pre-commit scope check | warns; the commit goes through |
| Secret scan (pre-commit and CI) | still blocks |
| CI scope check | reports as a neutral check that doesn't fail the build |

Audit logs go to `~/.hallgoose/logs/<repo-id>/` and are never committed. They hold the rule, the verdict and the paths involved. File contents are never logged, and command arguments that match secret patterns are redacted.

Codex permission profiles are the expected strict-mode provider. Claude Code's and Antigravity's sandbox options need a live check before the adapters claim them.

**Engine**

- Python 3.11 or newer (for the built-in tomllib), standard library only, so it runs wherever the harnesses run.
- Analyses shell commands (bash and PowerShell, including blocks, subexpressions, redirects and dynamic invocation), write targets, MCP calls and subagent calls.
- Resolves every path against the project root, follows symlinks, and denies anything it cannot resolve.
- Has its own time limit, set below the shortest hook timeout, and denies on timeout.

**Normalised input** (what every wrapper sends on stdin)

```json
{"harness": "antigravity", "event": "pre_tool", "kind": "shell",
 "command": "Set-Content apps/api/x.txt t", "paths": [],
 "project_root": "C:/Users/.../repo", "cwd": "C:/Users/.../repo/.agents"}
```

`kind` is one of `shell`, `write`, `mcp`, `subagent` or `stop`.

**Verdict** (what the engine prints)

```json
{"decision": "deny", "rule": "ps-write-outside-scope",
 "reason": "PowerShell 'Set-Content' write to 'apps/api/x.txt' is outside the write scope. Report it instead of retrying."}
```

**What each wrapper translates**

| Harness | Command field | Write tools | Working directory | Deny format |
| --- | --- | --- | --- | --- |
| Claude Code | Bash and PowerShell `tool_input.command` | Write, Edit, MultiEdit (`file_path`), NotebookEdit (`notebook_path`) | project root (`$CLAUDE_PROJECT_DIR`) | JSON with permissionDecision deny, exit 0; the wrapper exits 2 on its own failures |
| Codex | Bash `tool_input.command` | apply\_patch (matched as apply\_patch, Edit or Write; every file in the patch), plus the permission profile | from `git rev-parse --show-toplevel` | JSON with permissionDecision deny, exit 0; the wrapper exits 2 on its own failures |
| Antigravity | `toolCall.args.CommandLine` | write\_file, edit\_file (`Path`) | `.agents/`; root from the payload's `cwd` | JSON `{"decision":"deny"}` on stdout, exit 0 |

The Antigravity format is the one rev 6.1 uses and was verified live. The Claude Code and Codex formats are from their current hooks docs (checked 2026-12-16). Stop steps that fail send the agent back with `{"decision":"block"}` (Claude Code, Codex) or `{"decision":"continue"}` (Antigravity); if the checker itself breaks during a stop, the hook shows a message and lets the agent stop, so no agent is trapped in a loop.

The shared translation lives in the engine (`hallgoose hook <harness> <event>`), so the three wrappers are one identical file and the payload rules are tested once. The engine prints compact ASCII JSON in a fixed set of shapes per harness and event, and the wrappers forward only an answer that matches one of them exactly. The stop step's retry cap is kept by the hook itself, so it holds even when the policy cannot load, and a counter that cannot be read or saved lets the agent stop with a warning.

**Wrapper rules**

- A wrapper is a few lines of shell: find Python, pipe the payload, print the verdict.
- Antigravity lets a call through on any non-zero exit, a timeout, invalid JSON or a launcher error. Codex treats exit 2 as a block, but other failures (such as an unsupported field in the output) let the call through. So wrappers catch every internal error and print the harness's deny, and the engine's own time limit sits well below the hook timeout (Antigravity's default is 30 seconds).
- If Python is missing or broken (the Windows Store `python3` alias is the known case), the wrapper denies with a message naming the fix.
- A hook that never starts at all still fails open. No wrapper can fix that, so `doctor` shows it as a known gap per harness, and the canary proves the hook runs.
- Wrappers are invoked by paths that work from the harness's working directory: `bash hooks/x.sh` for Antigravity, `$CLAUDE_PROJECT_DIR` for Claude Code, `git rev-parse` for Codex.
- No wrapper adds or removes rules. All policy lives in the engine and the core files.

## Adapters

An adapter renders the neutral roles and rules into one harness's format, wires that harness's hooks to the engine, and owns only its own folder. It adds no policy of its own.

**Claude Code** (`.claude/`, `CLAUDE.md`)

- `settings.json` hooks: PreToolUse on `Bash|PowerShell`, `Write|Edit|MultiEdit|NotebookEdit`, `Task|Agent` and `mcp__.*`; Stop and SubagentStop run the verify step; SessionStart checks that the policy and the worktree state load.
- `agents/*.md` rendered from `.hallgoose/roles/`, with the model from the roles map.
- `CLAUDE.md` is one line, `@AGENTS.md`.

**Codex** (`.codex/`)

- The committed `config.toml` is static: `default_permissions = ":workspace"` and hooks on. Changing scope or role never edits it, so it never dirties the working tree.
- `worktree new` and `worktree adopt` generate `$CODEX_HOME/hallgoose-<worktree-id>.config.toml` (default home `~/.codex`). `hallgoose launch` selects the profile and model for the interactive session. The filesystem starts read-only and grants the role's exchange areas plus an implementer's scope. Standard profiles use directory mounts even for single files. The guard still checks exact globs and protected paths. Re-adopt after enabling strict mode so individual files are probed as written. A failed file mount blocks strict mode.
- `doctor --verify-sandbox` requires an intact install, project trust and recorded hook trust. It checks the writable roots reported by `codex debug prompt-input` and runs a local Python write probe via `codex sandbox`. The probe creates temporary files in permitted directories, opens existing literal files for writing without truncating them and requires the project, policy and exchange roots to reject new files. Missing targets, approximations, unknown output, conflicts and failed probes leave strict mode unavailable.
- A successful check saves a per-worktree receipt outside the repo. It covers the profile bytes, role, packet, scope, user and project configs, CLI location and modification time. Strict hooks require a matching receipt and the launch environment. This detects stale or accidental launches. A person who controls the environment can reproduce it. Check live hook loading separately with the canary. See [Codex permissions](https://developers.openai.com/codex/permissions) and [hooks](https://developers.openai.com/codex/hooks).
- `agents/*.toml` rendered from `.hallgoose/roles/`.
- `hooks.json` covers Bash, `apply_patch`, MCP, `spawn_agent` and `Agent` in PreToolUse, plus Stop, SubagentStop and SessionStart, with `commandWindows` variants. Native Codex delegation stays blocked because the adapter cannot verify the requested permissions. Start a separate thread.
- Hooks only load in trusted projects, and each hook is trusted by its hash, so a changed hook is skipped until it is re-trusted. That makes `hallgoose doctor` check trust after every install and upgrade. Codex's sandbox protects `.git/`, so Codex asks before each commit even in agent commit mode.
- The base Codex kit's "agents never commit" rule is replaced by the core commit mode. Its leftover `mankahi-phase-*` scopes are dropped.

**Antigravity** (`.agents/`)

- `hooks.json` in the shape verified live: named entries, PreToolUse with matchers, the Stop handler directly under the event. Antigravity also has a SessionStart event (output: `injectSteps` only); the adapter does not hook it yet. Commands are `bash hooks/<name>.sh`, because hooks run from `.agents/`.
- `agents/*.md` specifies tools for project and exchange work. The worktree guard checks the destination for each write, including when the extension ignores tool lists.
- A subagent guard denies `define_subagent` and only allows the names in `[subagents]` in `invoke_subagent`. It accepts exactly one of the two known payload shapes (the documented `Subagents` array and the flat shape seen live in CLI 1.5.30) and denies both at once, any other shape and any malformed entry or `Workspace`. The shape is re-checked live on each Antigravity release.
- A `Workspace` override requires an absolute, link-free linked worktree registered in the same clone. Hallgoose checks its provisioning record, active role, branch or lock, policy and Antigravity installation. The destination must allow the role in standard mode. Without this proof, cross-role delegation is denied.
- Templates for user settings: `autoAcceptOnChat: false`, so the permission prompt stays as a second layer. The README warns never to use the CLI's `/hooks` toggle, because it rewrites `hooks.json` and drops entries.

**Native subagents versus threads**

- A subagent may take a **different** role only when the adapter can verify, before it starts, that it runs with that role's permissions: either in that role's own worktree with its scope or lock, or in a harness whose hooks reliably report which agent is calling, so the engine can apply per-role rules. `doctor` shows which harnesses can do either.
- Without that, native subagents stay within one role (an architect's research helper in the architect's locked worktree, for example), and every role change is a separate thread. This stops an implementer from inheriting a locked worktree, and a reviewer from inheriting an implementer's write access.
- No adapter ever spawns another provider's CLI. For Antigravity this is also a condition of Google's terms.
- **Decision (phase 2 review): built-in subagents are denied by default.** `[subagents] allowed` lists the types allowed in every harness (the kit's roles). `[subagents.<harness>] allowed` adds opt-ins for one harness only, for example Claude Code's Explore or Plan as research and planning helpers. The defaults list none: a custom subagent can take a built-in name, so Hallgoose cannot tell a built-in's permissions from its name, and Claude Code's general-purpose agent can do implementation work outside the role structure. The defaults stay conservative until `doctor` can verify what a named subagent may do.

## Roles and handoff

`hallgoose orchestration enable` renders four neutral prompts into `.hallgoose/roles/` and produces the installed harnesses' agent files from the same source. The installer tracks the generated files, including the handoff template, and refuses to overwrite edits. `disable` removes those files and clears the active assignment in this worktree. Personal settings, external profiles, exchange data and existing worktrees survive. See the [walkthrough](../README.md#optional-orchestration).

| Role | Does | May write | Runs in |
| --- | --- | --- | --- |
| Orchestrator | Plans, splits work into packets, reads reports, keeps the plan current | `plans/`, `packets/` | a locked worktree |
| Architect | Investigates with quoted evidence, makes design decisions, reviews diffs, keeps project memory | `packets/`, `memory/` | a locked worktree |
| Implementer | Executes one packet, runs its checks, commits on `work/<scope>` | the active scope, plus `reports/<its packet>/` | the scope's worktree |
| Reviewer (optional) | Reviews the branch before a person pushes | `reviews/` | a locked worktree |

**Roles map**

- `hallgoose set-roles orchestrator=codex:gpt-6.2 implementer=antigravity:gemini-4-carbon` writes your `roles.local.toml` and nothing else in the repo. `--project` changes the committed defaults in `roles.toml` instead, which is a normal reviewed change.
- **Invariant: changing personal preferences leaves `git status` unchanged.** Committed adapter files carry the project defaults. A local override reaches the harness only through things outside the tracked tree: the start command that `hallgoose roles` prints (for example a `--model` flag), and a harness's own ignored or user-level settings where it has them. Where a harness offers no such route for a subagent's model, `doctor` says the override applies only to the thread's main model. The matrix tests check the invariant.
- `hallgoose roles` prints which harness to open for each role, in which worktree, with which start command, and whether each model comes from the project or your local file.
- Switching a role mid-scope is safe, because all state lives in files: the plan, packets, reports and the handoff summary.

**Exchange area**

Roles in different worktrees need a shared place for packets and reports that is not part of any branch. It lives outside the repo and outside `.git`, at `~/.hallgoose/exchange/<repo-id>/`. The repo id is a hash of the git common dir, so every worktree of one clone shares it and two clones never collide. Keeping it out of `.git` also avoids Codex's workspace profile, which keeps `.git` read-only.

| Area | Holds | Who may write |
| --- | --- | --- |
| `plans/` | the current plan per scope | orchestrator |
| `packets/<id>.md` | one unit of implementer work | orchestrator, architect |
| `reports/<id>/` | the result of one packet | the implementer assigned that packet |
| `reviews/<id>.md` | a branch review | reviewer |
| `memory/` | verified project facts | architect |

The write guard enforces these rights. Each worktree's role comes from its `.hallgoose/role-active.txt`, written by `hallgoose worktree new`. A packet names its implementer, so an implementer can write only its own report folder. It can never edit its packet, another report or memory. In strict mode, each role's sandbox grants write access to its own areas only (for Codex, a `permissions.<profile>.filesystem` entry per area). Every role can read the whole area. `hallgoose exchange` prints the path.

What matters long term is committed: the implementer updates the handoff summary in `docs/work/<scope>.md`, and the exchange area can be cleared when a scope is done.

**Packet** (one unit of implementer work)

The first three lines of `packets/<id>.md` bind a report directory to a branch. For packet `p1` in scope `pay` they are

```text
id: p1
scope: pay
implementer: work/pay
```

The guard checks the header on each report write. Moving or reassigning the packet revokes that access. The packet body gives the base commit, paths, steps, verification commands and acceptance criteria. On ambiguity the implementer stops and writes a question in its report.

**Report**

Files changed, verification commands with their output, the commit SHA, deviations (normally none) and anything blocked.

**Handoff log**

`docs/work/<scope>.md` stays the durable record: plan, done (with SHAs), next, decisions, open questions. The implementer updates it in the same commit as the work, so it travels with the branch.

## Worktrees and role enforcement

A role is enforced by the worktree it runs in, not by who the agent says it is. No harness reliably passes agent identity to hooks (Antigravity passes none), but every harness respects the scope file in its working tree.

**Rules**

- A worktree with no `.hallgoose/scope-active.txt` is locked: the only writes that pass are to its role's own exchange areas, and with no role file, nothing passes. That is the default for every new worktree, including ones a cockpit creates.
- The implementer's worktree is the only one with an active scope, and it sits on `work/<scope>`, because pre-commit and CI read the scope from the branch name.
- One active scope per worktree, shared by every harness in it. Two harnesses on different scopes need two worktrees.
- One implementer per scope at a time.
- Agent definitions list tools for the work, including writes to the exchange. Only a verified sandbox provides a second filesystem restriction.

**Commands**

- `hallgoose worktree new <role> [--scope <scope>] [--packet <id>]` creates `../<repo>-<role>[-<scope>]`, copies personal choices once, prepares ignored hook settings and prints the launch command. Locked roles use detached HEAD. An implementer requires a scope and uses `work/<scope>`. The packet id defaults to the scope name.
- `hallgoose worktree adopt [role] [--packet <id>]` assigns an existing checkout. On `work/<scope>` it infers an implementer and the scope. Specify a locked role explicitly. Re-adopt with the same arguments to refresh the profile after assigning a packet.
- `hallgoose worktree list` shows each worktree, its role, its scope or lock, and its branch.

A locked worktree blocks writes; it does not block reads, tests or `git status`, so read-only roles keep everything they need.

## Cockpits

A cockpit is whatever starts the CLIs: T3 Code, a terminal, VS Code, JetBrains or Zed. The kit treats them all the same, because each one runs the real harness CLI, and that CLI loads the kit's hooks from the repo.

**What the kit asks of any cockpit**

- It starts the harness CLI in a worktree of the repo, so the project hooks load.
- It doesn't override project settings (for example by passing flags that skip project hooks).

**How each cockpit is verified**

`hallgoose doctor --canary --cockpit <name>` gives you one prompt per harness that tries a harmless write into `.hallgoose/.canary.<name>`. Run it once in each cockpit and harness pair, in each worktree you rely on, before trusting that path. The receipt is kept per worktree and per cockpit name; the name is the one you chose for the prompt, so it records where you pasted it, not proof of which program started the harness. If the canary is not denied there, that pair runs with only pre-commit and CI behind it until it is fixed.

**T3 Code specifics**

- Each role is its own T3 Code thread, started in that role's worktree. `hallgoose roles` prints the thread setup.
- T3 Code can create a worktree per thread. Those start locked. Run `hallgoose worktree adopt` in the implementer's one.
- Hand-offs between Claude and Codex threads may use T3 Code's own hand-off feature, as long as the receiving thread's worktree is set up by the kit. Antigravity is never the receiving end of an automated hand-off, and never runs unattended.
- Keep T3 Code updated, and don't start it from inside a Claude Code session, so Claude usage is metered at the normal rate.

**Terminals and IDEs**

One terminal or IDE window per role, opened in that role's worktree. Nothing else is needed.

## Installer and ownership manifest

One installer puts the core and any set of adapters into a project, and can add, remove or upgrade them later without touching files it doesn't own.

**Commands**

- `hallgoose install --harness claude` installs **guardrails only**: scopes, the human-only list, the engine, hooks and checks. No roles, worktrees or exchange area. That is all a solo developer with one harness needs.
- `hallgoose orchestration enable` adds the multi-agent workflow: neutral roles, the roles map, the exchange area, worktree commands and the handoff template. `disable` removes it again and leaves the guardrails.
- `hallgoose add codex` and `hallgoose remove antigravity` change the set of harnesses. Removing an adapter deletes only its own files and its section of `AGENTS.md`.
- `hallgoose upgrade` updates every installed package. A kit file you edited by hand is never overwritten; the upgrade stops and shows the diff. Policy files are the project's own and follow their own rule (below).
- `hallgoose doctor` shows what protection you actually have (below).
- `hallgoose explain` shows why a write or command would be allowed or denied, without running it (below).

**Doctor: verified capabilities**

Each adapter ships a `capabilities.toml` saying what its harness can enforce. `doctor` checks each claim on this machine: hooks loaded and trusted, Python working, the canary denied, the sandbox active in strict mode. It prints one matrix, with ✓ verified, ? unverified, ! known gap and - not available. Plain-text markers are used where the shell can't show these symbols.

```text
$ hallgoose doctor

  Hallgoose 0.1.0

  Project policy       ✓ Loaded
  Enforcement mode     ✓ standard
  Active scope         ✓ payments
  Branch               ✓ work/payments
  Pre-commit           ✓ Installed
  CI protection        ? Unverified

                       Claude   Codex   Antigravity
  Shell interception     ✓        ✓          ✓
  File interception      ✓        ✓          ✓
  Scope enforcement      ✓        ✓          ✓
  Sandbox isolation      ?        ✓          -
  Hook failure safety    ?        !          !

  HONK. Three protections need your attention.
```

The values above are illustrative; real ones come from the checks. `doctor --json` gives the same result for CI.

**Explain: ask before you act**

`explain` runs the engine on a hypothetical call and prints the verdict, the rule and the policy file it came from.

```text
$ hallgoose explain --write apps/api/src/auth.ts
HONK. Write denied.
  Active scope    payments
  Requested       apps/api/src/auth.ts
  Rule            outside-scope
  Policy          .hallgoose/scopes/payments.txt

$ hallgoose explain --command "git push origin main"
HONK. Human-only action.
  Rule            git-push
  Policy          .hallgoose/deny-commands.txt
```

It reuses the engine's structured verdicts, so it costs little to build, and it helps when debugging scopes and onboarding contributors.

**Manifest** (`.hallgoose/manifest.json`, committed)

```json
{"hallgoose_version": "0.1.0",
 "packages": ["core", "claude", "antigravity"],
 "files": {
   ".claude/hooks/hallgoose-hook.sh": {"owner": "claude", "sha256": "...", "executable": true},
   ".claude/settings.json": {"owner": "claude", "merged": {"hooks": {"...": "..."}}, "created": true},
   ".hallgoose/config.toml": {"owner": "core", "seed": true, "default": "...",
                              "pending": {"base": "<the kit default last acknowledged>", "since": "0.1.0"}},
   "AGENTS.md": {"owner": "core", "sections": {"core": {"sha256": "...", "pad": ["", ""]},
                                               "claude": {"sha256": "...", "pad": ["\n", ""]}}}
 }}
```

**Ownership rules**

- Each file has exactly one owner. The installer refuses to write a file another package owns, or a file that exists and is not in the manifest, unless you pass `--adopt`.
- `AGENTS.md` is owned by core. Each adapter's notes sit between markers such as `<!-- hallgoose:codex -->` and `<!-- /hallgoose:codex -->`, which the installer adds or removes. Text outside the markers is yours and is kept.
- `.agents/skills/` is owned by core, because both Codex and Antigravity read it.
- Everything the installer writes is plain files in the repo. The installer is not needed at run time.

**Decisions made while building it (phase 3)**

- Three kinds of owned file. A plain copy is recorded with its checksum, with line endings normalised so a CRLF checkout is not an edit. `AGENTS.md`, `CLAUDE.md`, `.gitattributes` and `.codex/config.toml` hold one marked block per package. The JSON hook configs (`.claude/settings.json`, `.codex/hooks.json`, `.agents/hooks.json`) are merged: hallgoose owns only its own entries, so a project's own hooks and settings stay, and removing an adapter takes out exactly what it added. Blocks stay in package order, so removing and re-adding an adapter gives the same file.
- `--adopt` replaces a plain file (showing the diff) and merges into a JSON or TOML file. Blocks in `AGENTS.md`, `CLAUDE.md` and `.gitattributes` need no `--adopt`, since nothing outside them changes. `.codex/config.toml` does, since its block changes Codex's permissions; a file that already sets `default_permissions` is refused.
- Every command plans first and writes second, as one transaction (see the installer guarantees below).
- `add` and `upgrade` from inside a project (`.hallgoose/bin/hallgoose ... --from <kit>`) run the kit's own installer, so a newer kit never depends on an older installed copy of the code. `remove` and `uninstall` need only the manifest.
- Each adapter's `capabilities.toml` installs as `.hallgoose/adapters/<harness>.toml`, the copy doctor reads.
- `.gitattributes` keeps the installed scripts LF (and the Codex PowerShell wrapper CRLF), so a Windows clone with `core.autocrlf` cannot break bash.
- The installer sets `core.hooksPath` to `.githooks` in the clone it runs in when nothing else is set, and `uninstall` unsets it when hallgoose set it (see below). Other clones set it once; doctor checks it.
- `uninstall` also removes the per-worktree state hallgoose wrote (`scope-active.txt`, `role-active.txt`, `.canary` and `.canary.<cockpit>`) and keeps `roles.local.toml`, which is the person's.

**Installer guarantees (phase 3, as built)**

These were settled over four reviews of PR 6 (Aman, 2026-12-16). They describe the installer as it ships; the tests in `tests/test_install.py` hold one regression case for each.

*Policy files are the project's, and upgrades never take a customisation away* (option B).

- `.hallgoose/config.toml`, `roles.toml`, `deny-commands.txt`, `mcp-policy.txt` and `scopes/*.txt` are "seed" files: the kit ships a default, the project may change it. The kit's shipped copy of each lives in `.hallgoose/defaults/`, which is under `.hallgoose/**` and so a guard file (agents cannot write it; policy cases check it). The manifest records, per seed, the checksum of the default it was last reconciled with.
- Untouched (the file still equals the default it got): upgrade replaces it with the new default.
- Customised (or deleted on purpose): upgrade keeps it byte for byte, shows the diff from the kit default the project last acknowledged to the new one, and records that as `pending` in the manifest, with the old default's text as its base. Later upgrades keep the base, so the pending diff grows; it is never silently dropped. It clears only when someone runs `hallgoose policy acknowledge <file>`, when the file comes to equal the new default, or when the kit's default goes back to the base. `hallgoose policy status` and `policy diff` show it (including for an adopted file the kit no longer ships), and doctor reports it as needing attention.
- A customised policy file the kit stops shipping keeps its record and its pending change ("removed from the kit") until acknowledged; acknowledging makes it a plain project file.
- Before an upgrade (or install) finishes, the new engine loads the policy it would leave behind from a scratch copy. If any of it fails to load, the upgrade stops and nothing is written.
- Doctor tells the two apart: a customised policy file is the project's choice (shown, not a problem); a missing or edited kit file, including a default in `.hallgoose/defaults/`, is damage.
- `uninstall` deletes an untouched policy file and keeps a customised one, and never touches a scope file the project created. `roles.local.toml` is entirely outside this: never seeded, never compared, never part of the validation.

*One transaction for files, git state and permissions.*

- Every command plans first and checks everything before it writes anything: ownership, hand edits, encodings, the policy, symbolic links, ignored files, merge conflicts in the index, and whether other worktrees can be accounted for. The checks cover every planned write, `.hallgoose/manifest.json` included. Any problem stops it with nothing changed.
- The file writes, the git config step and the index step then run as one unit. If any of them fails, every file is put back (contents and permission bits) and the config is put back.
- The index step follows git's own locking protocol, because other agents and git processes may be staging in the same worktree. Hallgoose takes `index.lock` first (a lock someone else holds fails the command, and their lock is left alone), makes its changes on a temporary copy through `GIT_INDEX_FILE`, works them out again from what that copy holds (so a blob staged since the plan is the one that gets the bit), and publishes the result by renaming the lock over the index only when every git command succeeded and the index still holds what was copied. A failure therefore never touches the index, and nothing is ever restored over someone else's staged work.
- Writes and restores are atomic: a new file next to the target, then a rename over it. That also puts back a read-only file, with its own mode.
- A rollback that cannot put something back says so. The command reports which files were not restored, keeps their previous bytes in this worktree's git folder (`.git/hallgoose/rescue/`, `0600`), keeps the saved originals of the project's files, and never claims that everything was rolled back. Git config that could not be put back is named with the command to run.
- Symbolic links (and Windows junctions) among the files the installer would write or remove, or among their folders, are refused before anything is written. Replacing a file would turn a link into a plain file (a `CLAUDE.md` that links to `AGENTS.md`, say), and writing into a linked folder would put the files somewhere else, so the person replaces the link with a regular file first. Junctions are recognised by their reparse tag (any name-surrogate tag), because `Path.is_junction` only exists from Python 3.12; cloud placeholders such as OneDrive's are not links.
- Git must be able to track each kit file. The installer reports the rule that ignores a file and respects a final `!` rule that re-includes it. Only a hook config such as `.claude/settings.json` may be private. The installer never force-adds it. Local excludes can differ between clones, so the installer refuses a change to a hook config if its Git ignore status disagrees with the manifest. Doctor reports the mismatch.
- For a private file the shared manifest records the owner, the desired hooks and the private flag. Each worktree keeps the hooks it last installed, the entries it owns, the keys it added and whether it created the file under `hallgoose/private/` in its Git directory (`0600` files in a `0700` folder). The installer replaces these records atomically and rolls them back with the settings. A pull can change the desired hooks while leaving the installed hooks untouched. Doctor reports this as an upgrade. Upgrade and removal check the locally installed version for hand edits, so either operation can run first.
- In a fresh worktree, `upgrade --from <kit>` saves the original and merges the hooks. Uninstall leaves an untouched private file alone. If the ownership record is unreadable, invalid or missing while a saved original exists, the installer stops even with `--force`. Restore the record from that worktree's backup before retrying.
- If neither a record nor a saved original exists, existing Hallgoose hooks could belong to the user. Doctor and the installer flag them for review. Removal keeps them and warns about references to the removed wrapper. An ignore rule mismatch still blocks changes, including removal, until the user restores the expected Git ignore status.
- When a recorded private file is missing, doctor and upgrade explain how to remove and re-add the adapter. Removal respects the deletion and renames any saved original in place with a unique `.removed-<id>` suffix. The rename participates in rollback. The archive remains available for manual recovery and a later add can start with fresh ownership records.
- Deleting saved originals after a successful change is housekeeping: a failure there is a warning naming the file, never an error after the work is done.

*The project's own files and settings stay theirs.*

- Marked blocks record the exact padding added around them, and removing a block takes out exactly that, so trailing blank lines and a missing final newline survive. The padding is recorded with LF, so the committed manifest is the same on every OS, and matched in either form, so a block added in an LF checkout comes out cleanly from a CRLF one (`core.autocrlf`). A tracked file the installer rewrites with content git already has (the same text with this checkout's line endings) gets its index entry set again to the same mode and blob, which only makes git compare content instead of reporting it modified because its size changed. Files are decoded as strict UTF-8 (a BOM is kept); anything else is refused before any write.
- A merged JSON file the project already had is restored exactly on removal when its own entries are unchanged. Its original bytes are kept in this worktree's git folder (`.git/hallgoose/originals/`, `0600` files in a `0700` folder), never in the repo, because a settings file can hold private values. The manifest records only what hallgoose added (the keys it created and the entries it owns), so without that copy (another clone) removal takes out exactly those, a container the project had stays, and an entry the project already had that is identical to hallgoose's stays the project's.
- A file the installer overwrites keeps its permission bits (a private `0600` settings file stays `0600`); a new file gets the usual mode from the umask.

*Git configuration is checked and ownership-aware.*

- Every git call's result is checked; a failure stops the command. git output is decoded as UTF-8 everywhere (the shared `gitutil` helpers), never with the locale, so a folder such as `café` works on Windows.
- `core.hooksPath` is set only when no value is configured at any level (a clone, global or system value is left alone, with a warning), and hallgoose records that it set it (`hallgoose.ownsHooksPath`). `uninstall` unsets it only if hallgoose set it and no other worktree of the same clone still has hallgoose installed, because worktrees share the clone's config.
- When that cannot be established, uninstall stops instead of assuming none: the worktree list fails, a worktree is out of reach, or a registered worktree's folder is missing, even when git calls it prunable (it may be on a drive that is not mounted). The person repairs it (`git worktree repair`) or prunes it (`git worktree prune`) first.

*Scripts are committed executable, and the index only ever changes by mode.*

- Which scripts are executable is a fixed list, the same on every OS, and a test keeps it equal to the kit's own `100755` files.
- With `core.fileMode` false (Windows), git records new files as `100644` and a Linux clone would skip the hooks. So an untracked script becomes an intent-to-add entry with the bit (`git add --intent-to-add --chmod=+x`, nothing staged), an existing intent-to-add entry gets the bit the same way (so it stays an intent), and a tracked script gets the bit with the blob already in the index (`update-index --cacheinfo`), which never stages content.
- When hallgoose deletes a file it had marked that way, its intent-to-add entry goes too, so git status ends as it began. Intent-to-add entries are found with the repository's own empty-blob id (SHA-256 repositories work) and told apart from a really staged empty file by `git diff --cached`; only intent-to-add entries are ever dropped.
- The installer refuses to touch the index while a file it would change there has an unresolved merge conflict, so fixing a mode can never resolve a conflict.
- The pre-commit check and CI block a hallgoose script recorded as `100644`, and doctor checks the bit on disk and in the index. Their suggested repairs change only the mode (`update-index --cacheinfo`, or `git add --intent-to-add --chmod=+x` for an intent-to-add entry), never `--chmod` on a tracked path, which would also stage an unstaged edit.

*CODEOWNERS* coverage is checked for every scope file on the branch (an ownerless exception for one is a gap) and for every place a CODEOWNERS file could go. The template owns `docs/CODEOWNERS` too.

**Doctor, as built (phase 3)**

- Doctor only reads. The one thing it runs is each installed hook's own pre-tool command line on a canary write, which proves bash, Python and the engine work together for that harness. That run leaves no receipt.
- The canary target `.hallgoose/.canary` (or `.hallgoose/.canary.<cockpit>`) is denied in every scope and mode, tooling and audit included (rule `canary`). Only a deny by that rule leaves a receipt: a deny for any other reason, such as a broken policy, proves nothing about the hook. The receipt goes to `~/.hallgoose/canary/<repo-id>/<worktree>/<harness>.json`, keyed by cockpit name, with a fingerprint of the installed hook (the wrapper scripts plus hallgoose's entries in the hook config) and any hints the environment gives (`CLAUDE_CODE_ENTRYPOINT`, `TERM_PROGRAM`). Doctor reads only the current worktree's receipts, because each worktree can have different hooks and trust, and counts shell and file interception as verified only while the fingerprint matches, so a changed hook needs a new canary run, just as Codex needs it re-trusted. The cockpit name is the person's label, not proof.
- A "!" with a fix is a problem and makes doctor exit 1. A "!" without one is a known gap (Codex's `spawn_agent`, harnesses that fail open on output they cannot parse) and is shown without failing doctor.
- Claude Code: project hooks run only in a trusted folder. A live run of Claude Code 2.1.348 showed it ignores them in an untrusted folder even in a `-p` session, though its docs say `-p` treats the folder as trusted, so doctor checks the trust in `~/.claude.json`. It also reports `disableAllHooks`, `allowManagedHooksOnly` in managed settings, and custom agents that take a built-in name the config allows.
- Codex: the project must be trusted and each hallgoose hook must have recorded trust in the user config's `[hooks.state]`. Codex's hook hash is not documented, so doctor cannot recompute it; recorded trust stays unverified until the canary passes. The effective permission profile is worked out from the loaded layers: any `sandbox_mode` makes Codex ignore `default_permissions`, and an untrusted project loads no project layer. Strict mode is refused for Codex, and doctor says whether the active scope could be represented exactly at all (a folder or a single file can; `docs/*.md` cannot).
- `--remote` reads rulesets and classic branch protection through the GitHub REST API and checks that the `guardrails` check and code-owner review are required on the default branch. It reads CODEOWNERS from the default branch the way GitHub applies it (the first of `.github/`, the root and `docs/`; the last matching rule wins) and requires every policy path, a new scope file and the CODEOWNERS file itself to end on a rule with real owners that GitHub's `codeowners/errors` endpoint does not flag. Anything it cannot establish (unsupported syntax, an unreadable endpoint) is unverified, never ok.

**Distribution**

The installer is a single Python script. It can run straight from a clone of the kit repo or through `pipx`/`uvx` once a package exists. The kit itself needs no network at run time.

## Testing

The kit repo's CI installs every combination of harnesses into a test project on Linux and Windows, and every install must pass the same cases. That is 7 combinations on 2 systems, 14 jobs.

**Shared cases**

- `policy-cases.tsv` has one row per case: the command or write, the active scope, and the expected allow or deny with its rule. It starts from the 233 probes run against rev 6.1 in Kos Minar.
- The test feeds each case through every installed wrapper with that harness's real payload shape. Where two harnesses both claim a capability, they must agree on every case, or the build fails. A capability a harness lacks is marked in its capabilities file and shown by doctor, never faked.
- Every new gap found live becomes a case before it is fixed.

**Per-install checks**

- Each adapter's hook file parses in the shape its harness accepts (for Antigravity, the shape verified live).
- Wrappers deny when Python is missing, when the scope file is missing, and when the engine times out.
- No file is owned twice. Removing an adapter leaves nothing of it behind, and removing all of them leaves only what you wrote.
- With every hook disabled, pre-commit still rejects an out-of-scope commit, and CI still fails the pull request when pre-commit was skipped. In strict mode, an out-of-scope write fails at the sandbox even with hooks off, in each harness that claims a sandbox.
- Line endings: files are checked on Windows with `core.autocrlf` on, since a stray `\r` broke a guard before.

**Live checks (by hand, per release)**

The canary and a short delegation run in each harness, from a terminal and from T3 Code. Results go into a release checklist in the kit repo.

## Migrating Kos Minar

Kos Minar is the first project on the kit. Rev 6.1 lands there first, as planned, so the migration starts from a known-good state.

1. **Land rev 6.1 as it is** (the two gap 8 patches). Nothing in this design blocks it.
2. **Move scopes to `.hallgoose/scopes/` on main first.** CI reads scopes from main, so for one release CI and pre-commit read both `.hallgoose/scopes/` and `.claude/scopes/`, then only the new one.
3. **Install the kit with `--adopt`** on a `work/tooling` branch, for Claude Code, Codex and Antigravity, with orchestration enabled. The installer takes ownership of existing kit files and shows a diff for each.
4. **Replace the three guards with the engine.** Run the shared cases through all three wrappers. The Claude Code guard gets the rev 6.1 fixes it lacks today (`git -C . push`, `checkout`/`switch`, `bash -c`, `python -c`, `eval`).
5. **Live checks** in each harness from a terminal and from T3 Code: canary, scope deny, lock test, one delegation.
6. **Clean up:** remove `.claude/scope-allowlist.txt`, `.claude/deny-commands.txt`, the Codex kit's own scope files and the stray `.agent/rules/kos-minar.md`.

Pushing and merging stay with you at every step.

## Implementation plan

*Diagram: Six phases, each closed by a gate before the next starts (implementation plan · 6 phases, 6 gates)*

Each phase ends at a gate, and the next phase starts only once its gate passes. This doc is committed to the repo as `docs/architecture.md` in phase 1, so every coding agent working on hallgoose has the full plan.

1. **Phase 0: Design and name.** This doc, the name, the empty repo.
   - Gate: the doc is signed off and the repo exists.
2. **Phase 1: Core and engine.** Port the rev 6.1 parser and git normaliser to the Python engine. Scopes, protected-file categories, deny list, MCP policy, config and roles files, the three modes with audit logging, pre-commit and CI checks (with base-branch trust), `explain`, `policy-cases.tsv` and this doc in `docs/`.
   - Gate: every shared case passes on Linux and Windows, and `explain` gives the expected verdict for each.
3. **Phase 2: Adapters.** Claude Code and Antigravity first, then Codex (Bash, `apply_patch` and MCP hooks, with a static permission profile; scope-compiled profiles moved to phase 4). Each adapter ships a `capabilities.toml`; the live checks behind it run in `doctor` (phase 3).
   - Gate: wrappers agree on every case for every capability they claim, and each wrapper denies on internal errors.
4. **Phase 3: Installer and matrix.** (built; see the decisions above) `install`, `add`, `remove`, `upgrade`, the ownership manifest, `doctor` with the capability matrix and `--remote` (including the effective Codex permissions and which named subagents exist), and the 14-job CI matrix.
   - Gate: all 7 combinations pass on both systems, uninstall leaves nothing behind, and changing `roles.local.toml` leaves `git status` unchanged.
5. **Phase 4: Orchestration (optional layer).** `orchestration enable`, neutral roles, the roles map with local overrides, the exchange area with per-area rights, worktree commands, and the subagent rule. Worktree commands generate each worktree's Codex permission profile outside tracked files, and Codex strict mode turns on only once `doctor` verifies that profile matches the scope exactly. Any Antigravity subagent workspace must be one Hallgoose provisioned and verified for the role.
   - Gate: one scope runs end to end with three providers, with no manual fixes, no role can write outside its own areas, and generating profiles leaves `git status` unchanged.
6. **Phase 5: Kos Minar migration.** Adopt the install, swap the old guards for the engine, clean up, then run live checks from a terminal and from T3 Code.
   - Gate: in every harness and cockpit pair, all five live checks pass: an authorised write succeeds, an out-of-scope write fails, a human-only action is denied, a locked worktree rejects project writes, and the canary gets the expected HONK denial.

## Decisions

**Already decided**

- Install for any subset of Claude Code, Codex and Antigravity; every combination must work.
- The name is `hallgoose`: repo, CLI and `.hallgoose/` folder.
- Guardrails and orchestration are separate feature sets; orchestration is optional.
- Four layers (instructions, hooks, sandbox, repository protection) and three modes (standard, strict, audit). Hallgoose is defence in depth, not a security boundary.
- Strict mode is advertised for a harness only after it is verified on each OS. It never widens a scope.
- Implementers commit on `work/<scope>`; only people push.
- Scopes are globs; adapters may approximate them only in standard mode.
- Project policy is committed. Model choices go in an ignored `roles.local.toml`, which can never weaken policy and never changes `git status`.
- Secrets are never writable by agents; guard files and policy need the `tooling` scope, and policy also needs a human reviewer.
- CI judges every pull request with the base branch's checker and policy.
- Cross-role native subagents only with a verified worktree or verified agent identity.
- The exchange area lives at `~/.hallgoose/exchange/<repo-id>/` on every OS, outside the repo and `.git`, with write rights per area. Handoff summaries are committed in `docs/work/`.
- `hallgoose doctor --remote` (optional) checks branch protection through the GitHub API.
- Antigravity accepts only the two known subagent shapes. Workspace overrides require a verified role worktree.
- Hallgoose owns the delegation policy. Built-in subagents (Claude Code's Explore, Plan, general-purpose) are denied by default and allowed only by a per-harness opt-in in `config.toml`.
- Codex's committed config stays static. Scope-compiled permission profiles are generated outside tracked files, checked by `doctor`, and strict mode is refused until they match the scope exactly.
- The reviewer role ships in v1, off by default.
- Python 3.11 or newer, for the built-in `tomllib`.
- Git Bash is required on Windows for v1.
- MIT license.
- More harnesses only after the first three are stable.
- The kit is cockpit-agnostic. T3 Code is one supported cockpit, not the base.

**Open**

No architecture questions are open. Facts about each harness (sandbox strength, hook payloads, local model settings) get verified live while its adapter is built, and recorded in its `capabilities.toml`.

## Sources

- [Antigravity hooks docs](https://antigravity.google/docs/hooks/): workspace hooks fail open on errors and timeouts (30 seconds by default); the deny format is JSON with exit 0; `invoke_subagent` is documented with a `Subagents` array.
- [Antigravity ACP docs](https://antigravity.google/docs/ide/extensions/acp/): command hooks run through `sh -c` or `cmd`, and the payload carries `cwd`.
- [Google forum reply on personal ACP clients](https://discuss.ai.google.dev/t/personal-app-using-the-official-agy-acp-binary-with-google-ai-pro-permitted/198889): allowed for single-user interactive use, never as a subagent or unattended.
- [Codex hooks docs](https://learn.chatgpt.com/docs/hooks): PreToolUse matches Bash, `apply_patch` (as `apply_patch`, `Edit` or `Write`) and MCP tools; project hooks load only in trusted projects and are trusted per hash; hooks are a guardrail, not a complete boundary.
- [Codex permissions docs](https://learn.chatgpt.com/docs/permissions): the workspace profile keeps `.git`, `.agents` and `.codex` read-only; extra writable paths go under `permissions.<name>.filesystem`.
- [Git hooks docs](https://git-scm.com/docs/githooks): pre-commit can be bypassed with `--no-verify`.
- [Python tomllib](https://docs.python.org/3/library/tomllib.html): in the standard library since 3.11.
- [T3 Code README](https://raw.githubusercontent.com/pingdotgg/t3code/main/README.md) and [T3 Code FAQ](https://github.com/pingdotgg/t3code/blob/main/docs/user/faq.md).
- Live results and the three base kits: the Kos Minar trial (rev 4 to rev 6.1) and the Claude Code and Codex kit zips in this project's files.
