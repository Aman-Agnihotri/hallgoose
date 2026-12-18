# Scopes, policy and verification

[Hallgoose](../README.md) / [Installation](installation.md) · Configuration · [Workflows](orchestration.md) · [Architecture](architecture.md)

A **scope** is a named list of paths an agent may write. A **worktree** is a checked-out copy of your project with its own active assignment. In standard mode, a worktree with no active scope is locked for project writes. You can still read files and run checks.

The examples use an installed project with guardrails only. If you enabled orchestration, follow [worktree assignment](orchestration.md#assign-an-implementer) for activation.

## Create a scope

The [example scope](../core/hallgoose/scopes/example.txt) shows the format. To let an agent maintain documentation, add a file called `.hallgoose/scopes/docs.txt` containing two lines.

```text
docs/**
README.md
```

Scope definitions are project policy. Add the file as part of your reviewed `work/tooling` changes. Merge it into the base branch before starting the feature PR. The base branch's checker needs to know about `docs` before it can verify `work/docs`.

Patterns are relative to the project root. Use one per line, with `#` for comments.

| Pattern | Matches |
| --- | --- |
| `README.md` | One file at the root |
| `docs/*.md` | Markdown files directly inside `docs` |
| `docs/**` or `docs/` | The directory and everything beneath it |
| `src/page?.ts` | A single non-separator character in place of `?` |
| `tests/[ab]/*.py` | Python files directly inside either named directory |

Use `**` as a complete path segment. Leading `!` exclusions and `..` segments are invalid. A match cannot grant access to secret files or override protected paths. Only the reserved `tooling` scope can cover guard files and policy, and policy changes require human review.

## Start and finish a task

As the maintainer, begin from the intended base with the reviewed scope present. Check that the worktree is clean and inspect any existing `work/docs` branch.

```sh
python -I .hallgoose/bin/hallgoose check config
python -I .hallgoose/bin/hallgoose set-scope docs --branch
```

`--branch` creates or switches to `work/docs` and loads the destination branch's definition. Omit the flag if you're already on that branch. If the definition changes, review the changes and reactivate it.

Use `explain` to test individual decisions. These examples simulate actions. They don't write the requested file, execute the command or contact an MCP server.

```sh
python -I .hallgoose/bin/hallgoose explain --write docs/guide.md
python -I .hallgoose/bin/hallgoose explain --write src/auth.py
python -I .hallgoose/bin/hallgoose explain --command "git push origin main"
python -I .hallgoose/bin/hallgoose explain --mcp mcp__github__list_issues
```

With the scope above and stock standard policy, the guide is allowed, the source edit is denied by `outside-scope`, the push is denied by `git-push` and the read-shaped MCP name is allowed. A denial exits 1. Add `--json` to inspect the verdict. Audit mode can log these evaluations. A simulation cannot establish that a real tool hook or strict session is active.

Clear the scope when the agent finishes. This leaves the branch and work intact.

```sh
python -I .hallgoose/bin/hallgoose set-scope --clear
```

## Project policy

Edit these files under `.hallgoose/` in the protected repository. The links below show the shipped defaults.

| File | Controls |
| --- | --- |
| [config.toml](../core/hallgoose/config.toml) | Enforcement, commit policy, handoff directory, extra protected and secret globs, allowed subagent types |
| [deny-commands.txt](../core/hallgoose/deny-commands.txt) | Command rules, stable rule IDs and reasons shown on denial |
| [mcp-policy.txt](../core/hallgoose/mcp-policy.txt) | Role and MCP tool name patterns, including human-only actions |
| [scopes/](../core/hallgoose/scopes/) | Per-task write permissions |
| [roles.toml](../core/hallgoose/roles.toml) | Shared model defaults for optional orchestration |

Set `commits.mode` to `agent` to allow scoped implementation commits or `human` to reserve commits for people. With the default policy, people push, merge, release and deploy. Keep credentials for those operations outside agent sessions.

### Enforcement modes

| Mode | Behaviour |
| --- | --- |
| `standard` | Default. Enforce supported tool decisions. Some generated sandbox mounts may cover a wider directory than the hook allows. |
| `audit` | Log and allow decisions in the relaxable scope and MCP categories. Secret, policy, human-only, commit-branch and orchestration protections remain enforced. |
| `strict` | Require a verified, exact Codex profile and the [verified launch path](orchestration.md#codex-profiles). Other sessions are blocked. Check every affected role before changing this shared setting. |

Validate changes with `python -I .hallgoose/bin/hallgoose check config`. Review the [upgrade process](installation.md#review-changed-defaults) for changes to customized defaults.

## Verify live hooks

Run `doctor` in the exact project root where you intend to start the agent. A terminal and an editor may use different executables, environment variables or trust settings.

```sh
python -I .hallgoose/bin/hallgoose doctor --ascii
```

| Symbol | Meaning |
| --- | --- |
| `+` | Verified for the specific row |
| `?` | Unverified or insufficient evidence |
| `!` | An actionable problem or known limitation |
| `-` | Unavailable or inapplicable |

Normal `doctor` exits 1 for actionable problems. Known gaps can remain even with exit 0. Use `doctor --json` for a structured report. The standard check runs adapter commands on a synthetic input. `--no-hook-run` skips that part. A synthetic check cannot produce a live receipt.

### Run a canary

1. Review and trust this project's hooks in the agent you use. Start it at this worktree's root.
2. Run the following in the same worktree. Replace `terminal` with a short label such as `vscode` or `t3code` for another environment.

```sh
python -I .hallgoose/bin/hallgoose doctor --canary --cockpit terminal
```

3. Use the printed prompt for your agent. It requests a file-tool write and a shell write to a reserved canary path. If your agent stops after the first denial, give the other check as a separate, explicitly authorized request. Never retry a denied operation another way.
4. Run the same doctor command again. Look for both `write: verified` and `shell: verified` under the selected agent. The prompt command can exit 0 even with no receipts.

**The expected result is a denial ending in `[canary]`.** A refusal before calling a tool, an unrelated permission error or a generic hook failure leaves the check unverified. If the write succeeds, stop using that session for project work and inspect the root, trust and hook configuration.

Receipts are local to the clone, worktree, agent and user-supplied environment label. Hallgoose checks a fingerprint of the installed hook entries and wrappers. The label does not prove which application started the agent. Check again after a relevant configuration or runtime change. Live file and shell results establish nothing about MCP coverage, subagents, unattended operation or network isolation.

### When a check needs attention

- **Claude Code** — Review folder trust, disabled hooks and managed settings. A machine can have other startup hooks unrelated to Hallgoose.
- **Codex** — Trust the project, then review the Hallgoose entries in `/hooks`. Codex rechecks hook hashes. Inspect any `sandbox_mode` conflict with named permissions before changing shared user settings.
- **Antigravity** — Use the live canary to confirm hook loading. The adapter cannot establish that from a local toggle alone.
- **GitHub** — `doctor --remote` queries GitHub for code ownership and required checks on the default branch. It can use `GH_TOKEN`, `GITHUB_TOKEN` or GitHub CLI authentication. Run this in a trusted maintainer shell. Inaccessible rules or owner validation leave protection unverified.

### Windows

Check which Bash the launching process sees. For a standard Git for Windows install, you can put Git Bash first for the current PowerShell session.

```powershell
$env:Path = "C:\Program Files\Git\bin;$env:Path"
Get-Command bash.exe
```

Restart the editor or agent from that shell if it inherited a different environment. Hallgoose looks for Git Bash when running project checks, but an agent can still resolve its own hook command to WSL. Use native paths and Git Bash for Windows-drive checkouts. WSL processes can resolve paths differently.

[Back to Hallgoose](../README.md)
