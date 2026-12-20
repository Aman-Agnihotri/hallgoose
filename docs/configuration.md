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

## Inspect saved canary results

From the project root, run `status` to see the current revision, assignment and project write scope. Add the cockpit label you used for the live check to inspect saved evidence. For a project without assigned roles, specify the harness if you installed more than one.

```sh
python -I .hallgoose/bin/hallgoose status
python -I .hallgoose/bin/hallgoose status --harness claude --cockpit terminal
```

Hallgoose looks up the file and shell results separately for that worktree, harness and label. A shell check in a terminal cannot complete a file check in an editor. The label is supplied by the person running the check. Hallgoose cannot tell which application started the session.

| Result | What to do |
| --- | --- |
| `observed` | The saved denial matches the current hook fingerprint. Check its timestamp if you recently changed your setup. |
| `missing` | No matching entry exists. Check the selected root and label before running the proposed prompt. |
| `stale` | The hook fingerprint changed. Review the updated hook and its trust settings, then repeat the affected operation. |
| `unknown` | Inspect the hook or receipt. A malformed entry or a different recorded root cannot count. |

Resolve any reported assignment or trust problems first. For a missing or stale check, the next prompt covers **one operation**. Paste it into the agent at the root shown, then run the same status command again. If the agent actually writes the canary, stop and investigate. Use [doctor](#verify-live-hooks) for diagnostics.

Status reads local files and Git worktree registrations. It never runs a provider, invokes hooks, contacts a remote, creates an exchange or updates a receipt. Its report describes past observations. Changes to trust, permissions, provider versions or the environment can still affect today's session.

### Use status in a script

```sh
python -I .hallgoose/bin/hallgoose status --harness claude --cockpit terminal --require canary --json
python -I .hallgoose/bin/hallgoose status --all --cockpit t3code --json
```

JSON schema version 1 returns one object. Read `inspection`, then `worktrees[0].checks` for the evidence, `issues` for separate findings, and `next` and `prompt` for the suggested action. The local output includes the full path. Redact it before sharing. Errors use `error.code` and `error.message`.

For the [project dashboard](orchestration.md#project-dashboard), `status --all --json` and `dashboard --json` return the same inventory. Use `selection.root` to identify the starting checkout. Match rows by `root` or `root_id` within this clone. Multiple rows can have the same role. The single-worktree selectors `--role`, `--harness` and `--require` cannot be combined with `--all`.

The `summary` counts Git registrations, inspected installations, individual checks and matching receipts. The denominator `checks` includes only the operations inspected for a selected harness and cockpit. A skipped worktree contributes zero checks. Inspect individual rows for limitations and skipped checks before interpreting the totals.

Read each row's `status` before using role fields. Only `installed` rows have model and evidence fields. Git entries marked `bare` or `prunable` and checkouts marked `uninstalled` remain visible without failing the inventory. A missing, external, invalid, incompatible or unreadable checkout yields `inspection: partial` and exit 3. Other rows are still included. The dashboard accepts manifests with a matching major and minor version, core present and known packages. Compare `versions` for mixed installations. A complete inventory can contain missing checks, mismatched assignments and other findings.

| Exit | Meaning |
| --- | --- |
| 0 | Inspection completed. With `--require canary`, both operations have matching evidence. |
| 1 | The requested canary evidence is incomplete or unavailable. |
| 2 | Invalid arguments, wrong root or ambiguous selection. |
| 3 | Required Git, installation, assignment or policy state could not be read or validated. |

Without `--require`, a completed inspection exits 0 even with findings. With it, check `requirement.satisfied` for the canary result. A profile warning or locked report area can coexist with two observed operations.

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
