# hallgoose

Hallgoose keeps your coding agents in their lanes. Give them a scope. Keep the keys. Let them work.

One repo-level layer gives any project the same scopes, human-only rules and checks, whichever coding agents run on it: Claude Code, Codex, Antigravity, or any mix of them. The design is in [docs/architecture.md](docs/architecture.md).

Hallgoose is defence in depth against agent mistakes, not a security boundary. Hooks stop most mistakes before they run; pre-commit and CI stop what slips through from merging. Neither undoes local damage, a leaked credential or a deployment that already happened, so keep the keys for pushing and deploying away from agents.

## Status

Phase 1 of 6: **core and engine**. Adapters (phase 2), the installer and `doctor` (phase 3), orchestration (phase 4) and the Kos Minar migration (phase 5) come next.

What phase 1 contains:

| Part | Where |
| --- | --- |
| Guard engine (Python 3.11+, standard library only) | `core/hallgoose/engine/hallgoose/` |
| Command line: `guard`, `explain`, `set-scope`, `check`, `selftest` | `core/hallgoose/bin/hallgoose` |
| Policy defaults: `config.toml`, `roles.toml`, `deny-commands.txt`, `mcp-policy.txt`, `scopes/` | `core/hallgoose/` |
| Shared guard cases (seeded from the rev 6.1 probes) | `core/hallgoose/tests/policy-cases.tsv` |
| Pre-commit and commit-msg hooks, check runner | `core/githooks/`, `core/checks/` |
| CI workflow that judges pull requests with the base branch's checker | `core/ci/guardrails.yml` |
| CODEOWNERS template for policy files | `core/templates/CODEOWNERS` |

`core/hallgoose/` installs as `.hallgoose/`, `core/checks/` as `scripts/checks/`, `core/githooks/` as `.githooks/` and `core/ci/guardrails.yml` as `.github/workflows/guardrails.yml`. Until the installer lands, copy them by hand.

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

## Notes for this phase

- **Scope globs are segment-aware.** `*` stays inside one folder and `**` crosses folders (`src/**`, or `src/` for short). The old kits let `*` cross `/`, so their scopes need `**` when they move over.
- **Locked worktrees replace read-only roles.** With no active scope, a worktree is read-only: tests, `git status` and reads work, writes and mutating commands do not. Roles and their exchange areas arrive with orchestration in phase 4.
- **Audit mode** logs and allows scope and MCP denials only. Guard files, policy, secrets, human-only actions, writes outside the repository and commands that hide what they do (nested shells, eval, dynamic invocation) are still denied, because audit cannot see what they would have done. A call with several targets (a multi-file write, a command with several redirects, `tee` or `sed -i` files) is judged on every target, and the strongest deny wins, so audit relaxes a call only when nothing in it touches a protected path.
- **Human-only actions win everywhere.** `git merge`, `git pull`, push, release and the like are denied in every worktree and every mode. For MCP, the engine has built-in human-only actions (merging, pushing or writing files on a git host, deploying, releasing, deleting or transferring repositories, branch protection). They are recognised by the words of the tool name in any order, so `merge_pull_request` (GitHub), `pull_request_merge` (T3 Code) and `mergeMergeRequest` are all covered, while GitLab's noun "merge request" (`save_merge_request_review`, `create_merge_request`) is not taken for a merge, and they are checked before every `mcp-policy.txt` rule, so no allow line can unlock them. `human-only` lines in `mcp-policy.txt` add to them. Hosting CLIs (`vercel` on its own, `vercel --prod`, `netlify deploy`, `fly deploy`, `gcloud ... deploy`, ...) are human-only in the shell too.
- **MCP is an explicit allowlist.** Read-shaped tools (`get_`, `list_`, `search_`, ...) are allowed for every role; anything else needs its own `allow` line in `mcp-policy.txt`. There is no blanket allow for implementers.
- **Agents commit only on `work/<scope>`, in every mode.** `set-scope --branch` switches the branch first and only then reads the scope, the mode and the protected paths, from the destination branch; the scope file is written atomically afterwards. If anything fails, the worktree goes back to its previous branch and scope. A commit off the matching work branch, or in a locked worktree, is denied by the guard and by pre-commit, audit mode included.
- **Strict mode refuses.** No harness has a verified sandbox until the adapters land in phase 2, so in strict mode every guard call is denied (`strict-unavailable`) and `set-scope` refuses. It never falls back to standard.
- **CI** takes its checker and policy from the pull request's base branch as it is now (the base SHA), and uses the merge base only to work out which changes the pull request makes.

MIT licensed.
