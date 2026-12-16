# hallgoose

Hallgoose keeps your coding agents in their lanes. Give them a scope. Keep the keys. Let them work.

One repo-level layer gives any project the same scopes, human-only rules and checks, whichever coding agents run on it: Claude Code, Codex, Antigravity, or any mix of them. The design is in [docs/architecture.md](docs/architecture.md).

Hallgoose is defence in depth against agent mistakes, not a security boundary. Hooks stop most mistakes before they run; pre-commit and CI stop what slips through from merging. Neither undoes local damage, a leaked credential or a deployment that already happened, so keep the keys for pushing and deploying away from agents.

## Status

Phase 2 of 6: **adapters**. Phase 1 (core and engine) is done. The installer and `doctor` (phase 3), orchestration (phase 4) and the Kos Minar migration (phase 5) come next.

| Part | Where |
| --- | --- |
| Guard engine (Python 3.11+, standard library only) | `core/hallgoose/engine/hallgoose/` |
| Command line: `guard`, `explain`, `set-scope`, `check`, `selftest`, `hook` | `core/hallgoose/bin/hallgoose` |
| Policy defaults: `config.toml`, `roles.toml`, `deny-commands.txt`, `mcp-policy.txt`, `scopes/` | `core/hallgoose/` |
| Shared guard cases (seeded from the rev 6.1 probes) | `core/hallgoose/tests/policy-cases.tsv` |
| Pre-commit and commit-msg hooks, check runner | `core/githooks/`, `core/checks/` |
| CI workflow that judges pull requests with the base branch's checker | `core/ci/guardrails.yml` |
| CODEOWNERS template for policy files | `core/templates/CODEOWNERS` |
| Claude Code adapter: hooks in `settings.json`, wrapper, `capabilities.toml` | `adapters/claude/` |
| Codex adapter: `hooks.json` (bash and PowerShell), `config.toml`, wrapper, `capabilities.toml` | `adapters/codex/` |
| Antigravity adapter: `hooks.json` in the rev 6.1 shape, wrapper, `capabilities.toml` | `adapters/antigravity/` |

`core/hallgoose/` installs as `.hallgoose/`, `core/checks/` as `scripts/checks/`, `core/githooks/` as `.githooks/` and `core/ci/guardrails.yml` as `.github/workflows/guardrails.yml`. The adapters install as `adapters/claude/` to `.claude/`, `adapters/codex/` to `.codex/` and `adapters/antigravity/` to `.agents/`, without their `capabilities.toml`. Until the installer lands, copy them by hand, and merge `settings.json` and `config.toml` into any you already have instead of replacing them.

## Try it

```sh
python -I core/hallgoose/bin/hallgoose selftest --quiet      # every shared case
python -m unittest discover -s tests                        # the rest of the gate
```

In a project with `.hallgoose/` in place:

```sh
hallgoose() { python -I .hallgoose/bin/hallgoose "$@"; }
hallgoose set-scope payments --branch          # people only: activates a scope on work/payments
hallgoose explain --write apps/api/src/auth.ts
hallgoose explain --command "git push origin main"
echo '{"kind":"shell","command":"git push","project_root":"'"$PWD"'"}' | hallgoose guard
```

## The engine contract

Every harness wrapper sends one normalised request on stdin and gets one verdict back:

```json
{"harness": "claude", "event": "pre_tool", "kind": "shell", "command": "git push", "project_root": "/repo", "cwd": "/repo"}
{"decision": "deny", "rule": "git-push", "reason": "HONK. 'git push' is human-only; ...", "category": "human-only", "policy": ".hallgoose/deny-commands.txt"}
```

`kind` is `shell` (`command`), `write` (`paths`), `mcp` (`tool`, `arguments`), `subagent` (`action`, `types`) or `stop` (`attempt`). The engine always exits 0 with a verdict; invalid input, policy errors, crashes and its own time limit (8 seconds by default, `HALLGOOSE_TIMEOUT`) all become denies.

## Adapters

Each harness runs one wrapper, `hooks/hallgoose-hook.sh <harness> <event>`, which is the same file in all three adapters. It finds Python 3.11 or newer (`HALLGOOSE_PYTHON` first, then `python3`, `python`, `py -3`), finds the project root two folders above itself, and pipes the harness's own payload to `hallgoose hook <harness> <event>`. That command translates the payload into the engine's request, asks the engine, and prints the harness's own answer:

| Harness | Hooked | Deny | Stop step sends the agent back with |
| --- | --- | --- | --- |
| Claude Code | Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit, Task/Agent, `mcp__*`; Stop, SubagentStop, SessionStart | `hookSpecificOutput.permissionDecision: "deny"` | `{"decision": "block"}` |
| Codex | Bash, `apply_patch` (also matched as Edit and Write, every file in the patch), `mcp__*`; Stop, SubagentStop, SessionStart | `hookSpecificOutput.permissionDecision: "deny"` | `{"decision": "block"}` |
| Antigravity | `run_command`, `write_file`, `edit_file`, `invoke_subagent`, `define_subagent`, `call_mcp_tool`, `mcp_*`; Stop | `{"decision": "deny"}` | `{"decision": "continue"}` |

An allowed call gets no opinion from hallgoose (`{}`, or `{"decision": "allow"}` for Antigravity), so the harness's own permission prompt still applies. Reasons end with the rule id, such as `[git-push]`.

Notes for this phase:

- **Every failure denies.** No Python, Python older than 3.11, a missing engine, a crash, a timeout, an unknown tool or an unreadable payload all become the harness's deny, with exit 2 for Claude Code and Codex and exit 0 for Antigravity (which lets a non-zero exit through). The one gap no wrapper can close is a hook the harness never starts; `doctor` will check that in phase 3.
- **Only exact answers are forwarded.** The engine writes compact, ASCII-only JSON in a few fixed shapes per harness and event (`OUTPUT_SHAPES` in `harness.py`). Both wrappers check the whole answer against those shapes and deny on anything else, because a harness that cannot parse a hook's output lets the call through.
- **Payloads are read as UTF-8 bytes**, never through Python's text layer, which on Windows decodes in the code page even with `PYTHONIOENCODING` set (isolated mode ignores it). The wrappers also run Python with `-X utf8`.
- **Stop steps never trap an agent.** If the checker itself breaks during a stop or session start, the hook shows a message and lets the agent stop. A failing check sends the agent back at most 5 times, then lets it stop with a warning (`stop-attempt-cap`). The cap holds whatever the cause, a broken policy included, and if the attempt counter cannot be read or saved the agent stops with a warning (`stop-attempt-store`) instead of looping. A locked worktree has nothing to hand back, so its stop step always passes.
- **Session start** warns when the policy or the worktree state is broken, or when strict mode is set, because every tool call would then be denied. Antigravity has a SessionStart event too, but this adapter does not hook it yet.
- **Codex on Windows** runs `hallgoose-hook.ps1` through `commandWindows`, as `powershell -Command "& ...; exit $LASTEXITCODE"`: without the trailing `exit`, `-Command` turns the wrapper's exit 2 (Codex's block) into 1. The script sets the global `$OutputEncoding` to UTF-8, because a script-scope one does not reach the pipe into Python under Windows PowerShell 5.1. Kit tests run this exact line. Codex trusts each hook by its hash, so re-trust the hooks after copying or changing them.
- **Antigravity** hooks run from `.agents/`, so the commands are `bash hooks/hallgoose-hook.sh`. `define_subagent` is denied, and `invoke_subagent` allows only the names in `[subagents] allowed` in `config.toml`. Its payload must be exactly one known shape (the documented `Subagents` array or the flat `TypeName` shape): both at once, a malformed entry, a `Workspace` that is not a string, or one that points elsewhere is denied (`subagent-shape`). Never use the Antigravity CLI's `/hooks` toggle: it rewrites `hooks.json` and drops entries.
- **WSL is refused** for a repo on a Windows drive (`/mnt/c/...`), because Linux Python there resolves paths differently from the harness. Use Git Bash, or set `HALLGOOSE_ALLOW_WSL=1` if the repo lives inside WSL's own file system.
- **`capabilities.toml`** lists what each adapter intercepts and how it fails. Every gap is listed as either `not_implemented` (the harness offers it, the adapter does not use it yet: Codex's `spawn_agent` in PreToolUse, Antigravity's SessionStart) or `unsupported` (the harness has no way to do it). Kit CI feeds every shared policy case through each adapter's real wrapper in that harness's payload shape, and the verdict must match the engine's. The live checks on a real harness come with `doctor` in phase 3.
- **Built-in subagents are denied by default.** `[subagents] allowed` in `config.toml` lists the types allowed in every harness; `[subagents.claude] allowed = ["Explore"]` (or `"Plan"`) opts one harness in. A name is not a permission (a custom agent can take a built-in's name), and `general-purpose` can do implementation work outside the roles, so none are on by default.
- **Not in this phase:** rendering roles into `agents/` files (phase 4), the Codex permission profiles compiled from each worktree's scope (phase 4: generated outside tracked files so the committed `.codex/config.toml` stays static, then checked by `doctor`), and a verified sandbox for any harness, so strict mode still refuses.

## Notes for phase 1

- **Scope globs are segment-aware.** `*` stays inside one folder and `**` crosses folders (`src/**`, or `src/` for short). The old kits let `*` cross `/`, so their scopes need `**` when they move over.
- **Locked worktrees replace read-only roles.** With no active scope, a worktree is read-only: tests, `git status` and reads work, writes and mutating commands do not. Roles and their exchange areas arrive with orchestration in phase 4.
- **Audit mode** logs and allows scope and MCP denials only. Guard files, policy, secrets, human-only actions, writes outside the repository and commands that hide what they do (nested shells, eval, dynamic invocation) are still denied, because audit cannot see what they would have done. A call with several targets (a multi-file write, a command with several redirects, `tee` or `sed -i` files) is judged on every target, and the strongest deny wins, so audit relaxes a call only when nothing in it touches a protected path.
- **Human-only actions win everywhere.** `git merge`, `git pull`, push, release and the like are denied in every worktree and every mode. For MCP, the engine has built-in human-only actions (merging, pushing or writing files on a git host, deploying, releasing, deleting or transferring repositories, branch protection). They are recognised by the words of the tool name in any order, so `merge_pull_request` (GitHub), `pull_request_merge` (T3 Code) and `mergeMergeRequest` are all covered, while GitLab's noun "merge request" (`save_merge_request_review`, `create_merge_request`) is not taken for a merge, and they are checked before every `mcp-policy.txt` rule, so no allow line can unlock them. `human-only` lines in `mcp-policy.txt` add to them. Hosting CLIs (`vercel` on its own, `vercel --prod`, `netlify deploy`, `fly deploy`, `gcloud ... deploy`, ...) are human-only in the shell too.
- **MCP is an explicit allowlist.** Read-shaped tools (`get_`, `list_`, `search_`, ...) are allowed for every role; anything else needs its own `allow` line in `mcp-policy.txt`. There is no blanket allow for implementers.
- **Agents commit only on `work/<scope>`, in every mode.** `set-scope --branch` switches the branch first and only then reads the scope, the mode and the protected paths, from the destination branch; the scope file is written atomically afterwards. If anything fails, the worktree goes back to its previous branch and scope. A commit off the matching work branch, or in a locked worktree, is denied by the guard and by pre-commit, audit mode included.
- **Strict mode refuses.** No harness has a verified sandbox yet, so in strict mode every guard call is denied (`strict-unavailable`) and `set-scope` refuses. It never falls back to standard.
- **CI** takes its checker and policy from the pull request's base branch as it is now (the base SHA), and uses the merge base only to work out which changes the pull request makes.

MIT licensed.
