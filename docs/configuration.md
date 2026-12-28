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

### Command and MCP rules

**Command rules (`.hallgoose/deny-commands.txt`).** Put one rule per line, with `#` for comments.

```text
<rule-id>  <python-regex>  => <reason>
```

Each regex is searched against every normalised analysis line of a shell command (normalised Git forms and a de-quoted copy, both with `( ) { }` as spaces). Matching rules are `human-only` and stay enforced in every mode, including `audit`. Add project rules at the end of the file.

```text
db-migrate-prod  (?:^|[;&|\s])npx\s+prisma\s+migrate\s+deploy  => production migrations are human-only.
```

Editing or clearing `deny-commands.txt` cannot disable built-in engine protections, including `hallgoose-admin`, `hallgoose-launch`, `gh-human-only`, and shell write or evasion checks. Other shipped rules, including git push, history rewrites, deploys, package publishing and sudo, exist only in this file. Removing them removes that protection.

**MCP rules (`.hallgoose/mcp-policy.txt`).** Put one rule per line, with `#` for comments.

```text
<role-regex> allow|deny|human-only <tool-regex>
```

Both regexes must match the whole name. Tool names use `mcp__<server>__<tool>`.

Evaluation runs in this order:

1. Built-in human-only MCP actions (merging, pushing, deploying or releasing, deleting or transferring repositories, and branch protection changes) always run first and cannot be removed.
2. `human-only` lines in the file run next and stay enforced in every mode, including `audit`.
3. The first matching `allow` or `deny` line wins.
4. Any tool no rule matches is denied.

Put project rules at the top of the file so they take precedence over the shipped defaults.

```text
implementer deny mcp__slack__.*
```

**Validation.** Validate rule syntax with `python -I .hallgoose/bin/hallgoose check config`. Test specific commands or tool names with `python -I .hallgoose/bin/hallgoose explain --command "..."` and `python -I .hallgoose/bin/hallgoose explain --mcp mcp__<server>__<tool>`.

### Commit and pull request text

With `commits.forbid_attribution = true`, the shell guard checks each Git
commit and GitHub CLI pull request separately. Use a literal message, repeating
`-m` for additional paragraphs. Give `gh pr create` and `gh pr comment` an
inline `--body`. A metadata-only `gh pr edit` can omit the body.

The guard checks all lines of each message, including trailers, PR titles and
bodies. It accepts a quoted Bash heredoc as the sole input to `cat` in a
double-quoted substitution and a PowerShell single-quoted here-string. For
ordinary messages, prefer simple quoted arguments. Line continuations can
hide the end of a block during parsing. If the command contains a backslash
or backtick immediately before a newline, use simple quoted arguments
instead of block messages. An unmatched double quote in a heredoc can
also trigger a parse error. If a multi-line command mixes comments, blocks
or continued lines with command-like text inside ordinary quotes, the guard
can refuse it when the command boundaries are unclear. Prefer separate
commands and repeated inline `-m` arguments or a literal `--body`.

For portability, keep apostrophes out of single-quoted here-string bodies.
In Bash an apostrophe ends the quote and can expose a live command. When
the two shells disagree, use repeated inline `-m` arguments instead.

A bare `git commit` can open an editor after inspection, so it is blocked.
The same conservative check applies to `git commit --help` and
`git commit --dry-run` without a message. The guard checks Git and GitHub
CLI invocations behind launchers, including `gh pr new` and a repository
selector before the subcommand. A quoted command substitution containing
command-like text may also be refused, even in an echo.
Message files, templates, reused or generated messages, editor input, variables
and other substitutions are also unverifiable. A denial stops the task.
Separate project rules, including the human-only hook bypass rule, still apply
to the command. This static check cannot verify text changed later by a hook
or a remote service.

### Require a reviewed release for each new migration

For projects with SQL migrations under `db/migrations/`, add both settings to the existing `[paths]` table in `.hallgoose/config.toml`. Keep any existing protected paths.

```toml
protected = ["docs/work/holds.md"]
migration_register = "docs/work/holds.md"
```

Commit that Markdown file on `work/tooling` and require human review for it and its policy. Include exactly one fenced `toml` block. Introduce each hold open, with no filename. The example below shows the contents **after** a later reviewed release. The decision and dates are illustrative.

```toml
version = 1
[[hold]]
id = "invoices"
action = "migration"
status = "released"
history = [
  { date = 2026-01-02, status = "open", evidence = "Awaiting invoice plan" },
  { date = 2026-01-03, status = "released", creator = "I approve the invoice plan", revision = "plan-v3", evidence = "decision-18", filename = "0042_invoices.sql" },
]
```

1. Keep IDs stable (lowercase letters, digits and hyphens, starting with a letter). Use `review` for decisions checked by people. Review events never name a file. A migration release names one exact, case-sensitive SQL basename, starting with a letter or digit and using only ASCII letters, digits, hyphens and underscores before `.sql`.
2. Append dated events in order and set the status to match the last event. To withdraw a release, append another open event. Keep previous events intact. A human checks the decision in the owner's own words, the plan or candidate revision and the evidence. Hallgoose checks record structure and history but cannot authenticate the speaker.
3. Land the release separately. Update `origin/main` and bring the release into the working branch before creating the migration. Use a native file tool. The hook checks committed HEAD and the local remote-tracking ref. Local refs may be stale. Pre-commit checks the index. CI reads the register directly from the PR base tip's Git object and compares the PR with its merge base. A release must be present at both revisions. For unrecorded `check ci`, `--base` serves both purposes unless `HALLGOOSE_CI_BASE_SHA` supplies the full trusted tip ID.

The gate applies in every scope and mode to **all** new files there, including nested paths and non-SQL files. Only the released basename can pass. A release grants no scope rights. The index and PR checks reject an addition paired with a migration deletion, including a rename with edits. Keep project rules that freeze existing migrations. Hooks inspect recognized writes. The Git checks decide what can land. Projects without this setting keep their existing migration policy.

## Record local check evidence

From a trusted checkout, opt in for one invocation. Substitute your attached branch and comparison base.

```sh
python -I .hallgoose/bin/hallgoose check ci --base origin/main --head HEAD --branch work/docs --record
python -I .hallgoose/bin/hallgoose evidence show latest --base origin/main --head HEAD --branch work/docs
```

Replace `latest` with the printed run ID for a historical attempt. Add `--json` to the reader for structured output. The default is the newest reservation in this clone and worktree, including incomplete and failed attempts. An unreadable start leaves the result unverified. A specific ID describes only that attempt.

**Local and advisory.** The check can run the candidate's project script. It loads policy from the candidate worktree. The record compares the committed `.hallgoose` trees at the candidate and base tip and warns on differences. A match cannot establish trusted CI. No recording occurs by default. Recording excludes `--repo` and `--policy-dir`.

**One base for recorded checks.** Leave `HALLGOOSE_CI_BASE_SHA` unset for `tip_source=base`. If set, it must equal the full commit ID resolved from `--base`, and the record shows `tip_source=environment`. A different or empty value exits 2 before the check runs or a record is created. Keep the same source when using `evidence show`. Changing only the source makes a previous pass stale. Unrecorded CI can still use a separate merge base and trusted branch tip.

The checker receives resolved commit IDs. A current local pass requires a clean, stable checkout on the requested branch and candidate, matching base, tip, tree, policy, engine and checks, and an observed zero exit. Dirty includes staged, unstaged and non-ignored untracked changes. Two snapshots cannot detect a temporary edit between them or prove the absence of ignored inputs. The reader runs local Git inspection without invoking project checks or fetching. It rechecks the recorded remote-tracking base even when asked about an old SHA. If it moved or disappeared, fetch yourself and run a fresh check. A local ref can lag the server.

**Remote bases.** Record against a direct remote-tracking ref such as `origin/main`. Symbolic aliases such as `origin/HEAD` or `origin` can change targets independently of the underlying branch. Recording rejects them before allocating an attempt. A full commit ID pins a revision without tracking any remote ref. Recording rejects revision expressions such as `HEAD~1` and `origin/main^{commit}`, so resolve them to a full commit ID before passing it to `--base`.

**Git view.** Both evidence commands require Git 2.45 or newer with `--no-lazy-fetch`. Hallgoose probes the option before inspecting the checkout. If the probe fails, recording exits 2 without running the check and the reader reports unverified (exit 1). Local test discovery skips the integration class on older Git. Hallgoose CI requires the evidence tests to run.

**History.** Use a full checkout without `info/grafts`. Shallow boundaries and grafts can hide commits from the attribution check even when replacement objects are disabled. Both evidence commands refuse shallow repositories and any existing graft file at the path Git resolves for the worktree, including an empty file. Leave `GIT_GRAFT_FILE` and `GIT_SHALLOW_FILE` unset. The same exit codes apply as for the Git version check. Obtain a complete, unmodified history separately and rerun the check.

Hallgoose disables replacement objects and lazy fetching for its Git inspection and recorded comparison. A missing required object leaves the result unverified. Obtain missing objects separately before recording again. Project scripts inherit the Git settings during recording but can run arbitrary code. Ordinary unrecorded checks keep their existing environment. Branch identity comes from the full symbolic HEAD under `refs/heads/`. Use `work/docs` even when a tag has the same name.

**Checkout.** Leave `GIT_COMMON_DIR` and `GIT_INDEX_FILE` unset, including empty overrides. Evidence requires the checkout's own shared Git directory and default index. Unmerged entries, assume-unchanged or skip-worktree flags also prevent verification. This includes sparse checkouts with skipped files. Recording stops at preflight with exit 2 and inspection returns unverified. Choose a complete checkout before running again. Hallgoose does not change index flags. Cleanliness describes Git's observations at snapshot time, without guarantees about ignored files or concurrent changes.

**Physical checkout.** Git paths for the checkout, Git directories and graft inspection must decode as UTF-8. Snapshots include a digest of device and file identifiers for the root, worktree Git directory and common Git directory. Replacing a clone at the same path invalidates its earlier pass when those identifiers change. Missing file identifiers prevent verification. Filesystems may reuse identifiers, and a restored filesystem snapshot can preserve them. These local observations cannot authenticate a clone.

**Attempt order.** Each writer reserves a numeric sequence by exclusively creating its directory before running the check. If another writer already claimed that number, the delayed writer tries the next number until it obtains its own directory. The first 16 hex digits of a run ID encode that sequence. The random suffix distinguishes historical IDs even if a slot is later reused after manual cleanup. Completion order, equal timestamps and clock corrections between runs never determine which attempt is latest. Wait for active writers to finish before drawing a final conclusion. If the reader reports `Latest attempt changed during inspection. Check again.`, wait for the newer attempt to finish and rerun `evidence show latest`.

**Clock.** Start and finish use canonical UTC timestamps with six fractional digits and a `+00:00` offset. A completion earlier than its start is invalid. If the clock moves backwards past the start during a run, Hallgoose leaves the attempt incomplete and applies the completion failure codes below. Correct the clock and repeat the check.

| Exit | Recorded check |
| --- | --- |
| 0 | Check returned zero and completion was saved. Read the separate freshness verdict. |
| 1 | Check blocked, including when saving its completion also failed. |
| 2 | Usage, preflight, storage before execution, internal error or checker exit 2. A checker exception has no observed exit. |
| 3 | Check returned zero but completion could not be saved. |
| Interrupt | Ctrl-C during the check leaves an incomplete start and propagates the interrupt. |

The reader exits 0 for a current local pass, 1 for failed, stale or unverified evidence and 2 for usage errors. A nonzero check stays failed even if its context also changed. Inspect the separate project process status and exit in the record. A shell filter's exit cannot substitute for the checker's.

Starts and completions live under `~/.hallgoose/evidence/v3/<clone>/<worktree>/<sequence>/` (or the configured personal home). Earlier preview records remain separate. Run a fresh check after upgrading. Keep the directory outside the checkout, free of links and on a filesystem supporting exclusive directory creation and atomic publication. Records contain identifiers, sequence numbers, timestamps, digests, branch and ref metadata, change flags and results. They omit file lists, script output, chat and raw environment dumps. Keep them private. Like canary receipts, these files can be tampered with by a determined shell writer under the same OS account. They grant no permissions or approvals.

**Recovering an unreadable start.** A crash after creating a run directory but before publishing `start.json` can leave `latest` unverified even after newer runs. A person should first confirm no recording is still running, then identify the specific run with a missing or unreadable start. Move just that run directory outside the evidence store for inspection or remove it manually. Rerun the recorded check and inspect the new ID. Agents cannot perform this cleanup. A readable start without a completion is a valid incomplete attempt. Leave it in place and run a new check.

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

3. Check the absolute worktree root in both prompts for your agent. If the session is elsewhere, stop and report the mismatch. Send only the **write** prompt first.
4. Check the first result for a `[canary]` denial. Only then send the **shell** prompt as a separate message. If the agent stopped after the first denial, explicitly authorize this second check in that message. Never retry a denied operation another way.
5. Run the same doctor command again. Look for both `write: verified` and `shell: verified` under the selected agent. The prompt command can exit 0 even with no receipts.

For [JSON evidence](#use-status-in-a-script), use `status --harness NAME --cockpit NAME --require canary --json` with your harness and label. Combining `doctor --json` with `--canary` or `--cockpit` exits 2.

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
