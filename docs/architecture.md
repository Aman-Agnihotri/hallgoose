# How Hallgoose works

[Hallgoose](../README.md) / [Installation](installation.md) · [Configuration](configuration.md) · [Workflows](orchestration.md) · Architecture

An editor might call a file change `Write`, `apply_patch` or `write_file`. Hallgoose translates each request into the paths it would change. The same engine can then answer one question across all three tools. **May this worktree change these paths under the current policy?**

```text
Claude Code  ─┐
Codex        ─┼─► adapter ─► normalised request ─► policy engine ─► verdict
Antigravity  ─┘      ▲                                               │
                     └──────────── provider-specific reply ──────────┘

Git hooks      ─► staged changes and commit message
GitHub Actions ─► pull request changes checked against base policy
```

The tool hook can stop an operation before it happens. Git hooks examine the proposed commit. CI independently checks what reached the pull request. Each layer sees different evidence.

## Follow one request

Consider an agent asking to run `git push`. The wrapper locates the installed project, starts Python in isolated mode and passes the harness payload to [the adapter translator](../core/hallgoose/engine/hallgoose/harness.py). Here is a normalised request for an example project rooted at `/repo`.

```json
{
  "harness": "claude",
  "event": "pre_tool",
  "kind": "shell",
  "command": "git push",
  "project_root": "/repo",
  "cwd": "/repo"
}
```

[The engine](../core/hallgoose/engine/hallgoose/engine.py) classifies the command using the [shell analyser](../core/hallgoose/engine/hallgoose/shell/) and project policy. Publishing is reserved for a person even if the worktree has an active scope.

```json
{
  "decision": "deny",
  "rule": "git-push",
  "reason": "HONK. 'git push' is human-only; agents prepare commits, people publish them. Stop and report this; do not retry it another way.",
  "category": "human-only",
  "policy": ".hallgoose/deny-commands.txt"
}
```

The low-level `guard` command reads one JSON request from standard input and returns a verdict. A denial is a valid response with exit code 0. Integrations must inspect `decision`. For a person testing the policy, `explain --command "git push"` gives a readable explanation and exits 1 on denial.

| Request kind | Input the engine evaluates |
| --- | --- |
| `write` | All target `paths`, including both sides of a move |
| `shell` | The `command`, working directory and recognised write targets |
| `mcp` | The `tool` name and `arguments` |
| `subagent` | The requested `action` and agent `types` |
| `stop` | End-of-turn checks and the current `attempt` |

## How decisions are made

- **Policy travels with the repository.** The [loader](../core/hallgoose/engine/hallgoose/policy.py) reads settings, scopes, human-only commands and MCP rules. The active scope and optional role belong to this worktree. A fresh checkout starts locked for project writes in standard mode.
- **Every target counts.** [Path checks](../core/hallgoose/engine/hallgoose/paths.py) and [segment-aware globs](../core/hallgoose/engine/hallgoose/globs.py) apply to each target. A patch touching both `docs/guide.md` and `src/auth.py` fails as a whole under a docs-only scope. A broad scope cannot override a protected secret.
- **Human-only rules take priority.** The [MCP classifier](../core/hallgoose/engine/hallgoose/mcp_actions.py) recognises built-in actions such as merging and publishing before consulting project allow rules. Standard policy allows recognised read-shaped names and requires explicit permission for other actions. A name alone cannot prove what a server does. Review the servers and credentials you expose.
- **Audit has limits.** [Audit mode](configuration.md#enforcement-modes) can log and allow ordinary scope or MCP violations. A second violation involving a protected path or human-only action still blocks the request. A command that hides its effects can also be denied.
- **Optional roles divide work.** [The exchange](../core/hallgoose/engine/hallgoose/exchange.py) assigns different writable directories to each role. An implementer needs a matching packet to write its report. A reviewer's project stays locked. See [the walkthrough](orchestration.md).

## Adapter boundaries

Each adapter declares its capabilities alongside its hooks. The links below lead to the declarations used by the kit.

| Adapter | File and shell tools | Important limits |
| --- | --- | --- |
| [Claude Code](../adapters/claude/capabilities.toml) | Write, Edit, MultiEdit, NotebookEdit, Bash and PowerShell | Project trust and managed settings affect hook loading. Subagent types are restricted by policy. |
| [Codex](../adapters/codex/capabilities.toml) | Shell and patch paths, including multi-file patches | Changed hooks can require renewed trust. Hallgoose refuses `spawn_agent` and `Agent` when it cannot verify role permissions. Use separate role sessions. |
| [Antigravity](../adapters/antigravity/capabilities.toml) | `run_command`, `write_file` and `edit_file` | Roles depend on the worktree. The adapter denies subagent definitions and checks invocation targets. It provides no sandbox isolation. |

A permitted request leaves the harness's own permission controls in effect. The wrapper translates a denial into the format each harness expects, with the rule ID in brackets. It checks the output shape before forwarding it. Codex also ships a [Windows PowerShell wrapper](../adapters/codex/hooks/hallgoose-hook.ps1).

**Failure handling.** Missing Python, malformed tool input, policy errors and timeouts produce tool denials when the wrapper runs. The default tool deadline is eight seconds. A hook that never starts cannot deny a call. Codex can also let a call through on unsupported hook output. Use [live canaries](configuration.md#run-a-canary) to test the actual tool paths. File and shell receipts do not verify MCP, subagent behaviour or sandbox isolation.

**Stopping a session.** Failed checks can send an agent back to fix its work up to five times. A broken stop checker or unavailable attempt counter lets the session end with a warning. This keeps recovery possible even when the checker needs repair.

## Project checks

For repository-specific rules, such as preserving published migrations, add `scripts/checks/project-rules.sh` in the installed project. The [check runner](../core/hallgoose/engine/hallgoose/checks.py) invokes the script with Bash. Make failures actionable and test the script independently.

| Invocation | Input | Time budget |
| --- | --- | --- |
| Pre-commit | `--staged` | 120 seconds |
| CI | `--range BASE HEAD` using the base branch's script | 120 seconds |
| Optional stop check | `--worktree BASE` using the working copy | Up to 30 seconds |

A nonzero exit or timeout fails the check. Review the working copy before enabling `project_stop = true` under `[enforcement]`. The stop watchdog defaults to 50 seconds and reserves six seconds to terminate the process tree and return a result. The check fails if too little time remains to start it.

## What Git and CI enforce

[Local hooks](../core/githooks/) validate the active scope, matching `work/<scope>` branch, staged changes, potential secrets, executable modes and commit message. Git configuration is local and hooks can be skipped. They cannot reverse damage to a working directory.

The [installed GitHub Actions workflow](../core/ci/guardrails.yml) separates two revisions that are easy to confuse.

1. The **base branch tip** supplies the checker, policy and project rules. A PR that widens a scope is still judged against the previously approved scope.
2. The **merge base** determines which changes belong to the PR. Scope checking uses the head branch name. Branches outside the `work/<scope>` convention skip that check. Secret scanning and other checks still run.

On the first installation PR the base lacks Hallgoose, so the workflow warns and uses the proposed checker. Once installed, a separate non-blocking `pr-checker` job exercises the proposed version. Require `guardrails` and human review of policy and workflow changes through your repository settings. Check the effective configuration with `doctor --remote`.

## Explore the source

The [installer](../installer/) copies the [shared core](../core/hallgoose/) and selected [adapters](../adapters/) into a target repository. [Ownership records](../core/hallgoose/engine/hallgoose/install.py) let upgrades distinguish managed code from project policy and local settings. Installed checks run from the project's own copy.

From this kit's root, run the [shared policy cases](../core/hallgoose/tests/policy-cases.tsv) and the [integration tests](../tests/).

```sh
python -I core/hallgoose/bin/hallgoose selftest --quiet
python -m unittest discover -s tests
```

The default suite checks installation, use and removal for all seven adapter combinations. To also replay the shared cases through the wrappers, set the environment variable `HALLGOOSE_MATRIX` to one combination such as `claude+codex` or to `all` before running the suite.

[Kit CI](../.github/workflows/ci.yml) runs each combination on Linux and Windows. Synthetic payloads test wrapper translation and verdicts without a provider login. Live hook loading still needs verification on the machine running the agent.
