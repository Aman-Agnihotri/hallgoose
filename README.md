# hallgoose

Hallgoose keeps your coding agents in their lanes. Give them a scope. Keep the keys. Let them work.

One repo-level layer gives any project the same scopes, human-only rules and checks, whichever coding agents run on it: Claude Code, Codex, Antigravity, or any mix of them. The design is in [docs/architecture.md](docs/architecture.md).

Hallgoose is defence in depth against agent mistakes, not a security boundary. Hooks stop most mistakes before they run; pre-commit and CI stop what slips through from merging. Neither undoes local damage, a leaked credential or a deployment that already happened, so keep the keys for pushing and deploying away from agents.

## Status

Phase 4 of 6 adds **optional orchestration**. A normal install still gives you the guardrails alone.

| Part | Where |
| --- | --- |
| Guard engine (Python 3.11+, standard library only) | `core/hallgoose/engine/hallgoose/` |
| Command line: `guard`, `explain`, `set-scope`, `check`, `selftest`, `hook`, `doctor`, `add`, `remove`, `upgrade`, `uninstall` | `core/hallgoose/bin/hallgoose` |
| Installer, run from a clone of this kit: `install`, `add`, `remove`, `upgrade`, `uninstall` | `installer/hallgoose` |
| `AGENTS.md` rules and `.gitattributes` lines the installer adds as marked sections | `core/templates/`, `adapters/*/agents-section.md` |
| Policy defaults: `config.toml`, `roles.toml`, `deny-commands.txt`, `mcp-policy.txt`, `scopes/` | `core/hallgoose/` |
| Shared guard cases (seeded from the rev 6.1 probes) | `core/hallgoose/tests/policy-cases.tsv` |
| Pre-commit and commit-msg hooks, check runner | `core/githooks/`, `core/checks/` |
| CI workflow that judges pull requests with the base branch's checker | `core/ci/guardrails.yml` |
| CODEOWNERS template for policy files | `core/templates/CODEOWNERS` |
| Claude Code adapter: hooks in `settings.json`, wrapper, `capabilities.toml` | `adapters/claude/` |
| Codex adapter: `hooks.json` (bash and PowerShell), `config.toml`, wrapper, `capabilities.toml` | `adapters/codex/` |
| Antigravity adapter: `hooks.json` in the rev 6.1 shape, wrapper, `capabilities.toml` | `adapters/antigravity/` |

## Install

From a clone of this kit, at the top of a project's git work tree:

```sh
python -I path/to/hallgoose/installer/hallgoose install --harness claude,codex --project .
python -I .hallgoose/bin/hallgoose doctor
```

`--harness` takes any of `claude`, `codex` and `antigravity`. The core goes to `.hallgoose/`, `scripts/checks/`, `.githooks/` and `.github/workflows/guardrails.yml`; each adapter goes to its own folder (`.claude/`, `.codex/`, `.agents/`), with its `capabilities.toml` at `.hallgoose/adapters/<harness>.toml` for doctor. The installer also sets `core.hooksPath` to `.githooks` in this clone (each other clone runs `git config core.hooksPath .githooks` once). To commit the install through hallgoose's own pre-commit, activate the tooling scope first: `python -I .hallgoose/bin/hallgoose set-scope tooling --branch`.

| Command | What it does |
| --- | --- |
| `installer/hallgoose install --harness <list>` | Installs the core and the listed adapters. Refuses if hallgoose is already installed. |
| `.hallgoose/bin/hallgoose add <harness> --from <kit>` | Adds adapters. Runs the kit's own installer, so a newer kit installs with its own code. |
| `.hallgoose/bin/hallgoose remove <harness>` | Removes only that adapter's files, its hook entries and its `AGENTS.md` section. |
| `.hallgoose/bin/hallgoose upgrade --from <kit>` | Updates every installed package. Stops, changes nothing and shows the diff if a kit file was edited by hand. Your customised policy is kept (see below). |
| `.hallgoose/bin/hallgoose uninstall` | Removes everything hallgoose wrote, and `core.hooksPath` if hallgoose set it and no other worktree of the clone still has hallgoose. Keeps your customised policy, your own scopes and `roles.local.toml`. |
| `.hallgoose/bin/hallgoose policy status\|diff\|acknowledge` | Your policy files against the kit's defaults, the kit changes you have not applied, and acknowledging them. |

Every command takes `--project` and `--dry-run`. All of them are transactional: every check runs before the first write, and a failed write or a failed git config step puts back every file already written. A git command that fails stops the install; it is never reported as success.

**Policy files are yours.** `.hallgoose/config.toml`, `roles.toml`, `deny-commands.txt`, `mcp-policy.txt` and `scopes/*.txt` start as the kit's defaults, and the project may change them. The kit's shipped copies are kept in `.hallgoose/defaults/` (guard files, so agents cannot write them). An upgrade replaces a policy file you have not touched. It never changes a customised one, byte for byte: it shows what the kit changed and records that change as pending in the manifest. A pending change survives later upgrades (the next kit change joins it, and a kit release that drops the file records that too) until someone runs `hallgoose policy acknowledge <file>`; `policy diff` shows it again at any time, and `doctor` flags it. Before an upgrade finishes, the new engine loads the policy it would leave behind; if your policy no longer loads, the upgrade stops and nothing changes. `roles.local.toml` is personal and is never part of any of this.

**Executable bits.** With `core.fileMode` false (the default on Windows), git adds every new file as `100644`, and a Linux or macOS clone then skips the hooks. The scripts are a fixed list (`EXECUTABLES` in `install.py`, checked against the kit's own `100755` files), the same on every OS. The installer marks them executable in git's index (as intent-to-add for new ones and for existing intent-to-add entries, and by mode only, with the blob git already has, for tracked ones, so nothing you have not staged is ever staged), the pre-commit check and CI refuse a hallgoose script committed as `100644`, and doctor checks both the bit on disk and the mode git records. Their suggested fixes change only the mode too.

**core.hooksPath** is set only when nothing else is configured (a value in this clone, your global or system config is left alone, with a warning). Hallgoose records that it set it (`hallgoose.ownsHooksPath` in the clone's config) and unsets it only then, and only when no other worktree of the clone still has hallgoose installed. If that cannot be established (git cannot list the worktrees, or one is out of reach), uninstall stops and changes nothing. A registered worktree whose folder is missing counts as out of reach even when git calls it prunable; repair or prune it first.

**Version checks.** Use the installed `.hallgoose/bin/hallgoose upgrade --from <kit>` or `add` with a trusted kit. From 0.2.1 the installed CLI checks the source version before it runs the other kit's launcher. Both commands refuse an older version or unreadable version metadata, including during dry runs. The installer also checks the version directly. Running an older kit's own installer directly skips the protection in the installed CLI. Same-version repairs remain supported.

**One transaction.** Everything is planned and checked before anything is written. The file writes, the git config step and the index step then succeed or fail together: a failure in any of them (a locked `.git/index` included) puts every file back with its permission bits (a read-only file included) and the config, and the command exits with an error. The index is changed the way git changes it: under git's own `index.lock`, on a temporary copy that replaces the index only when every step succeeded, so a failure never touches it and work another agent staged meanwhile is never undone. If something cannot be put back, the error says exactly what, keeps its previous bytes in `.git/hallgoose/rescue/` and keeps your saved originals; it never claims a full rollback it did not do. A file the installer changes keeps its permissions, so a private `0600` settings file stays private, and the saved originals are `0600` in a `0700` folder. The installer refuses to touch the index while a file it would change there has an unresolved merge conflict. Deleting saved originals after a successful run only warns if it fails. Symbolic links among the files it would change (a `CLAUDE.md` that links to `AGENTS.md`, say) are refused up front, because replacing the file would turn the link into a plain file; make it a regular file first. Windows junctions count as links.

**Private hook settings.** Git must be able to track the kit files. You can ignore an individual hook config such as `.claude/settings.json`. Hallgoose never force-adds it. Use a project `.gitignore` rule so every clone agrees on which files are private.

In a new worktree or after pulling updated hooks, run `.hallgoose/bin/hallgoose doctor` and then `.hallgoose/bin/hallgoose upgrade --from <kit>` with the matching kit. Each worktree keeps its own record in its Git directory under `hallgoose/private/`. Upgrade checks the hooks installed in that worktree for hand edits before replacing them. You can also remove an adapter before upgrading. If doctor reports a damaged record, restore it from a backup of that worktree. Keep the saved original in `hallgoose/originals/` intact.

**Recovering private settings.** These examples use Claude. Substitute the appropriate harness and config path for Codex or Antigravity.

- **Hooks with no ownership record.** This can happen after copying settings from another clone. Hallgoose preserves the existing entries, even on uninstall. Restore this worktree's record if available, or review the entries and remove any references to a missing Hallgoose wrapper.
- **Ignore rules changed.** Even removal stops when the rules disagree with the manifest. For a private file, check that `git ls-files -- .claude/settings.json` prints nothing. Restore `/.claude/settings.json` in `.gitignore` or in the file named by `git rev-parse --git-path info/exclude`. Verify with `git check-ignore -v -- .claude/settings.json`. For a shared file, use the same check to find and remove the rule that ignores it. Retry the command once the rules agree.
- **Private file deleted.** Restore a backup that includes the installed hooks, or run `remove claude` followed by `add claude --from <kit>` to recreate just the hooks. If Hallgoose saved your original settings at installation, removal prints the archive path. To recover those settings too, recreate the `.claude` directory if necessary, copy the archive to `.claude/settings.json` with its private permissions, then run `add claude --from <kit> --adopt`. The archive contains the original settings and excludes later edits.

**Ownership.** `.hallgoose/manifest.json` (committed) records the owner of every file. A plain file is recorded with its checksum (line endings don't count), so a hand edit is never overwritten. Four files have marked blocks instead, one per package, and the text outside the markers is yours: `AGENTS.md` and `CLAUDE.md` (`<!-- hallgoose:codex -->` ... `<!-- /hallgoose:codex -->`), `.gitattributes` and `.codex/config.toml` (`# hallgoose:codex` ... `# /hallgoose:codex`). Hook configs are JSON, so hallgoose owns only the entries it added (an identical entry you already had stays yours) in `.claude/settings.json`, `.codex/hooks.json` and `.agents/hooks.json`, and removing an adapter takes out exactly those. Text outside a block is kept byte for byte: the installer records the blank lines it adds around a block and takes exactly those out again, so trailing blank lines and a missing final newline survive an install and uninstall. It edits only UTF-8 files (a UTF-8 BOM is kept); a UTF-16 or otherwise non-UTF-8 file is refused before anything is written. A JSON file you had before is restored exactly when you uninstall, if your own entries did not change: its original bytes are kept in this worktree's git folder (`.git/hallgoose/originals/`), never in the repo, because a settings file can hold private values. Without that copy (another clone), only the keys hallgoose added are taken out, so a container you had, such as an empty `"hooks": {}`, stays. A file that exists and is not in the manifest is refused unless you pass `--adopt`, which replaces a plain file (the diff is shown), keeps an existing policy file as your own (with the kit's default pending review), or merges the hooks into a JSON file and the block into `.codex/config.toml`. `AGENTS.md`, `CLAUDE.md` and `.gitattributes` take a block without `--adopt`, because nothing of yours changes. A `.codex/config.toml` that already sets `default_permissions` is refused: two values would be invalid TOML.

## Optional orchestration

Run these commands as a person. Here `hallgoose` stands for `python -I .hallgoose/bin/hallgoose` at the root of the current worktree.

```sh
hallgoose set-scope tooling --branch
hallgoose orchestration enable --dry-run
hallgoose orchestration enable
```

Review and commit the generated role instructions, harness agents, handoff template and manifest. Include your scope definition on the base branch before creating worktrees. For example, `.hallgoose/scopes/pay.txt` could contain `src/pay/**` and `docs/work/pay.md` on separate lines. If upgrading a customised tooling scope, include `docs/work/_template.md` in it. Start from the integrated base commit for the following steps.

```sh
hallgoose set-roles orchestrator=claude:sonnet architect=codex:MODEL implementer=antigravity:pro
hallgoose roles
hallgoose worktree new orchestrator
hallgoose worktree new architect
hallgoose exchange
```

Choose installed harnesses and replace the sample models, including `MODEL`, with ones available to you. The defaults use Claude's [model aliases](https://code.claude.com/docs/en/model-config), `sonnet` for the orchestrator and implementer and `opus` for the architect. The reviewer starts off. Set `reviewer=claude:sonnet` to enable it. New worktrees copy your ignored `roles.local.toml` once. Later personal changes affect main sessions in the current worktree only. Use `set-roles --project` for a reviewed change to defaults and generated agent files.

If you customise `paths.handoff_dir`, include its `_template.md` in the tooling scope. Hallgoose protects this template even when a feature scope covers the entire handoff directory. Include the individual handoff summary in the feature scope.

In each new directory, check `hallgoose doctor`, review project and hook trust, then use `hallgoose launch` to start the interactive CLI. People start each provider separately. The orchestrator writes plans and packets, the architect writes packets and memory, and the reviewer writes reviews. These roles have no project write access. All worktrees of this clone share the directory printed by `exchange`.

For example, start `packets/p1.md` with these three lines.

```text
id: p1
scope: pay
implementer: work/pay
```

Add the base commit, paths, steps, checks and acceptance criteria. Then create the implementer's worktree from the same base.

```sh
hallgoose worktree new implementer --scope pay --packet p1
hallgoose worktree list
```

The implementer works on `work/pay`. It can write the scope and, while the packet header matches, `reports/p1/`. Keep the durable handoff in `docs/work/pay.md` with the change. Omitting `--packet` uses the scope name. For an existing checkout on `work/pay`, run `hallgoose worktree adopt --packet p1` there. For a locked role, use `hallgoose worktree adopt architect`. Re-adopt with the same arguments after changing assignments or repairing stale profiles.

**Working solo.** With orchestration enabled, an unassigned worktree needs an implementer assignment before you can use `set-scope`. Switch to the matching branch, for example `git switch work/pay`, then run `hallgoose worktree adopt`. Adoption activates the scope. With guardrails alone, `set-scope pay --branch` still works directly.

**Recovery.** Switching away from the assigned branch or changing the active scope patterns blocks every guarded tool call, including read-only commands. A person can switch back with `git switch work/pay`. If the scope changed, review the new patterns first, then re-run `hallgoose worktree adopt --packet p1` with the original packet ID. In strict mode, verify the updated profile before relaunching.

**Codex sandbox.** New and adopted worktrees with Codex installed get a generated profile outside Git. Generated profiles explicitly disable command network access. Standard mode grants the containing directory for a single file or a pattern like `src/*.py`. Doctor reports that difference and hooks check the exact paths. Strict mode requires an exact profile and a successful `hallgoose doctor --verify-sandbox` in that worktree. The check reads Codex's effective write roots, tests allowed writes and checks that writes to the project, policy and exchange roots fail. Write targets must exist. After switching to strict mode, re-adopt to generate exact file roots. Some Codex versions report a file as writable but cannot mount it. In that case strict mode refuses the launch. Use `hallgoose launch` after verification. Changes to the profile, assignment, CLI or configuration can require another check. Other harnesses and unverified launches stay blocked in strict mode. Run the hook canary separately in each cockpit.

`hallgoose orchestration disable` removes managed role files and clears the current role and scope. Keep personal settings, exchange data and external profiles private. They remain on disk. Activate the tooling scope again to commit the removal. The guardrails stay installed.

## Doctor

`hallgoose doctor` shows what protection you actually have on this machine, in one matrix:

```text
                         Claude  Codex   Antigravity
  CLI                      ✓       ?          ?
  Hooks installed          ✓       ✓          ✓
  Hook command runs        ✓       ✓          ✓
  Hooks enabled            ✓       !          ?
  Live canary              ✓       ?          ?
  Shell interception       ✓       !          ?
  ...
  HONK. One protection needs your attention.
```

✓ is verified on this machine, ? is claimed but unverified, ! is a problem (with a fix, and doctor exits 1) or a known gap (shown, but it does not fail doctor), and - is not available. `--ascii` prints `+ ? ! -` instead, and doctor falls back to them when the shell can't show the symbols. `--json` gives the same result for CI. Doctor only reads; the one thing it runs is each installed hook's own command line on a canary write, which proves bash, Python and the engine work together for that harness.

- **General:** installed files match the manifest (a damaged or edited kit file, including a default in `.hallgoose/defaults/`), policy files against the kit's defaults (customised is fine; a kit change not acknowledged yet needs attention), the policy and `roles.local.toml` load (a personal file may only set `[models]`), the per-worktree state files are git-ignored, the mode (strict is refused while no sandbox is verified), the active scope and its `work/<scope>` branch, `core.hooksPath` as git sees it and the executable bit of the hooks (on disk and as committed), and on Windows that `bash` is Git Bash, not WSL.
- **Claude Code:** project hooks run only in a trusted folder (`~/.claude.json`, or `$CLAUDE_CONFIG_DIR/.claude.json`). A live run of Claude Code 2.1.348 in an untrusted folder ignored them even in a `-p` session ("This folder is not trusted, so these settings in its .claude files are ignored: hooks"), so doctor checks the trust. It also reports `disableAllHooks` in any settings file, `allowManagedHooksOnly` in managed settings, a broken project settings file, and custom agents that take a built-in name (Explore, Plan, general-purpose): allowing such a name runs the custom agent with its own tools. Server-managed settings are not visible to doctor.
- **Codex:** the project must be trusted (`[projects."<path>"] trust_level = "trusted"` in `$CODEX_HOME/config.toml`), hooks must not be turned off under `[features]`, and every hallgoose hook needs recorded trust in `[hooks.state]` (none disabled). Codex compares each hook's hash itself, which doctor cannot recompute, so trust stays unverified until the canary passes. Doctor also works out the effective permission profile: a `sandbox_mode` anywhere makes Codex ignore `default_permissions`, and without project trust the project's `:workspace` does not apply. In strict mode it says why strict is refused, including whether the active scope could be represented exactly by a profile at all (`docs/**` and single files can, `docs/*.md` cannot).
- **Antigravity:** nothing to read offline beyond the hook config; the canary proves the hooks run.
- **`--remote`:** through the GitHub API (token from `GH_TOKEN`, `GITHUB_TOKEN` or `gh auth token`), CODEOWNERS as GitHub applies it: the first of `.github/CODEOWNERS`, `CODEOWNERS`, `docs/CODEOWNERS` on the default branch, where the last matching rule wins. Every policy path (each scope file on the branch, a new scope file, and every place a CODEOWNERS file could go) must end on a rule with real owners, not the `@your-handle` placeholder, an empty rule or an owner GitHub reports as invalid. Syntax doctor does not evaluate (`!`, `[...]`, escapes), or GitHub's owner check being unreadable, is unverified, never ok. It also checks that a ruleset or branch protection on the default branch requires the `guardrails` check and code-owner review. Without `--remote`, the local CODEOWNERS copy is checked the same way but can only be unverified at best.
- **`--canary --cockpit <name>`:** prints one prompt per harness that tries a write to `.hallgoose/.canary.<name>` with the file tool and from the shell. That path is denied in every scope and mode (rule `canary`). Only a deny by that rule leaves a receipt (a deny for another reason, such as a broken policy, proves nothing), under `~/.hallgoose/canary/<repo-id>/<worktree>/` with the cockpit name and a fingerprint of the installed hook. Doctor reads only this worktree's receipts and shows, per cockpit, shell and file interception as verified until the hook changes. Run it once per harness and cockpit pair (terminal, T3 Code, IDE) in each worktree you rely on. The cockpit name is the one you chose for the prompt; doctor cannot prove which program started the harness.

## Try it

```sh
python -I core/hallgoose/bin/hallgoose selftest --quiet      # every shared case
python -m unittest discover -s tests                        # the rest of the gate
HALLGOOSE_MATRIX=claude+codex python -m unittest tests/test_matrix.py   # one combination, every case through its wrappers
```

In a project with hallgoose installed:

```sh
hallgoose() { python -I .hallgoose/bin/hallgoose "$@"; }
hallgoose doctor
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

`kind` is `shell` (`command`), `write` (`paths`), `mcp` (`tool`, `arguments`), `subagent` (`action`, `types`) or `stop` (`attempt`). The engine always exits 0 with a verdict; invalid input, policy errors, crashes and its own time limit (8 seconds for tool calls and 50 for stop checks by default) all become denies.

## Adapters

Each harness runs one wrapper, `hooks/hallgoose-hook.sh <harness> <event>`, which is the same file in all three adapters. It finds Python 3.11 or newer (`HALLGOOSE_PYTHON` first, then `python3`, `python`, `py -3`), finds the project root two folders above itself, and pipes the harness's own payload to `hallgoose hook <harness> <event>`. That command translates the payload into the engine's request, asks the engine, and prints the harness's own answer:

| Harness | Hooked | Deny | Stop step sends the agent back with |
| --- | --- | --- | --- |
| Claude Code | Bash, PowerShell, Write, Edit, MultiEdit, NotebookEdit, Task/Agent, `mcp__*`; Stop, SubagentStop, SessionStart | `hookSpecificOutput.permissionDecision: "deny"` | `{"decision": "block"}` |
| Codex | Bash, `apply_patch` (also matched as Edit and Write, every file in the patch), `mcp__*`; Stop, SubagentStop, SessionStart | `hookSpecificOutput.permissionDecision: "deny"` | `{"decision": "block"}` |
| Antigravity | `run_command`, `write_file`, `edit_file`, `invoke_subagent`, `define_subagent`, `call_mcp_tool`, `mcp_*`; Stop | `{"decision": "deny"}` | `{"decision": "continue"}` |

An allowed call gets no opinion from hallgoose (`{}`, or `{"decision": "allow"}` for Antigravity), so the harness's own permission prompt still applies. Reasons end with the rule id, such as `[git-push]`.

Notes for this phase:

- **Every failure denies.** No Python, Python older than 3.11, a missing engine, a crash, a timeout, an unknown tool or an unreadable payload all become the harness's deny, with exit 2 for Claude Code and Codex and exit 0 for Antigravity (which lets a non-zero exit through). The one gap no wrapper can close is a hook the harness never starts; `doctor` checks what can stop a hook from loading, and its canary proves the hook runs.
- **Only exact answers are forwarded.** The engine writes compact, ASCII-only JSON in a few fixed shapes per harness and event (`OUTPUT_SHAPES` in `harness.py`). Both wrappers check the whole answer against those shapes and deny on anything else, because a harness that cannot parse a hook's output lets the call through.
- **Payloads are read as UTF-8 bytes**, never through Python's text layer, which on Windows decodes in the code page even with `PYTHONIOENCODING` set (isolated mode ignores it). The wrappers also run Python with `-X utf8`.
- **Project checks.** If present, `scripts/checks/project-rules.sh` receives `--staged` before a commit and `--range BASE HEAD` in CI. To also check the working tree on stop, review the script and set `project_stop = true` under `[enforcement]`. This opts into executing the working copy of the script with `--worktree BASE` and a 30-second timeout. The stop watchdog allows 50 seconds inside the 60-second harness limit. `HALLGOOSE_TIMEOUT` adjusts non-stop calls only. An explicit `--timeout` overrides either limit. Stop checks reserve six seconds for terminating the project process tree and reporting the result. If too little time remains, the check fails without starting the script. Pre-commit and CI allow 120 seconds for the project script. A missing script, timeout or nonzero exit fails the check. Keep diagnostics local and test project-specific rules in your own CI job. The generated workflow runs the shared cases against `.hallgoose/defaults` and validates the project's config separately.
- **Stop steps never trap an agent.** If the checker itself breaks during a stop or session start, the hook shows a message and lets the agent stop. A failing check sends the agent back at most 5 times, then lets it stop with a warning (`stop-attempt-cap`). The cap holds whatever the cause, a broken policy included, and if the attempt counter cannot be read or saved the agent stops with a warning (`stop-attempt-store`) instead of looping. A locked worktree has nothing to hand back, so its stop step always passes.
- **Session start** warns when the policy or the worktree state is broken, or when a strict session lacks a verified profile. Antigravity has a SessionStart event too, but this adapter does not hook it yet.
- **Codex on Windows** runs `hallgoose-hook.ps1` through `commandWindows`, as `powershell -Command "& ...; exit $LASTEXITCODE"`: without the trailing `exit`, `-Command` turns the wrapper's exit 2 (Codex's block) into 1. The script sets the global `$OutputEncoding` to UTF-8, because a script-scope one does not reach the pipe into Python under Windows PowerShell 5.1. Kit tests run this exact line. Codex trusts each hook by its hash, so re-trust the hooks after copying or changing them.
- **Antigravity** hooks run from `.agents/`, so the commands are `bash hooks/hallgoose-hook.sh`. `define_subagent` is denied, and `invoke_subagent` allows only the names in `[subagents] allowed` in `config.toml`. Its payload must be exactly one known shape (the documented `Subagents` array or the flat `TypeName` shape): both at once, a malformed entry, a `Workspace` that is not a string, or an unverified workspace is denied. A workspace override requires a provisioned linked worktree for the requested role in the same clone. Never use the Antigravity CLI's `/hooks` toggle: it rewrites `hooks.json` and drops entries.
- **Windows project checks.** The engine uses Git Bash for shell syntax, Stop, pre-commit and CI checks when Windows resolves Bash to WSL or cannot find it on PATH. WSL Bash cannot open the absolute Windows paths used here. Keep Git Bash first on PATH for harnesses that start their own hooks with `bash`.
- **WSL is refused** for a repo on a Windows drive (`/mnt/c/...`), because Linux Python there resolves paths differently from the harness. Use Git Bash, or set `HALLGOOSE_ALLOW_WSL=1` if the repo lives inside WSL's own file system.
- **`capabilities.toml`** lists what each adapter intercepts and how it fails. Every gap is listed as either `not_implemented` (the harness offers it, the adapter does not use it yet: Antigravity's SessionStart) or `unsupported` (the harness has no way to do it). Kit CI feeds each applicable shared policy case through each adapter's real wrapper in that harness's payload shape, and the verdict must match the engine's. `doctor` checks the claims on each machine.
- **Built-in subagents are denied by default.** `[subagents] allowed` in `config.toml` lists the types allowed in every harness; `[subagents.claude] allowed = ["Explore"]` (or `"Plan"`) opts one harness in. A name is not a permission (a custom agent can take a built-in's name), and `general-purpose` can do implementation work outside the roles, so none are on by default.
- **Role changes** require separate worktrees. Hallgoose denies Codex `spawn_agent` and `Agent` calls because it cannot verify their role permissions. Start another thread using `hallgoose roles`.

## Notes for phase 3

- **The 14-job matrix.** Kit CI installs each of the 7 combinations of harnesses with the shipped installer, on Linux and Windows. Each job feeds every shared case through each installed wrapper, checks that doctor sees exactly those harnesses and that their hook commands run, that changing `roles.local.toml` and removing and re-adding each adapter leave `git status` unchanged, and that uninstalling leaves only what you wrote.
- **Live checks.** Claude Code was the only harness CLI on the build machine, and it was not signed in, so no live canary has passed yet. That run still showed that Claude Code ignores a project's hooks in a folder that is not trusted, which doctor now checks. Run `doctor --canary --cockpit <name>` in each harness and cockpit pair before trusting it.
- **Codex hook trust** is checked from the user config's `[hooks.state]` entries for this project's `.codex/hooks.json`. Codex hashes each hook itself, and that hash is not documented, so a recorded trust stays unverified until the canary passes.
- **The kit's own source passes the project's secret scan** once installed (a dict in `policy.py` looked like a credential assignment to it); a test checks every installed file.

## Notes for phase 1

- **Scope globs are segment-aware.** `*` stays inside one folder and `**` crosses folders (`src/**`, or `src/` for short). The old kits let `*` cross `/`, so their scopes need `**` when they move over.
- **Locked worktrees** permit tests, `git status` and reads. With orchestration enabled, each role keeps its exchange rights while project writes stay locked.
- **Audit mode** logs and allows scope and MCP denials only. Guard files, policy, secrets, human-only actions, writes outside the repository and commands that hide what they do (nested shells, eval, dynamic invocation) are still denied, because audit cannot see what they would have done. A call with several targets (a multi-file write, a command with several redirects, `tee` or `sed -i` files) is judged on every target, and the strongest deny wins, so audit relaxes a call only when nothing in it touches a protected path. Orchestration keeps role and exchange restrictions in force during audit.
- **Human-only actions win everywhere.** `git merge`, `git pull`, push, release and the like are denied in every worktree and every mode. For MCP, the engine has built-in human-only actions (merging, pushing or writing files on a git host, deploying, releasing, deleting or transferring repositories, branch protection). They are recognised by the words of the tool name in any order, so `merge_pull_request` (GitHub), `pull_request_merge` (T3 Code) and `mergeMergeRequest` are all covered, while GitLab's noun "merge request" (`save_merge_request_review`, `create_merge_request`) is not taken for a merge, and they are checked before every `mcp-policy.txt` rule, so no allow line can unlock them. `human-only` lines in `mcp-policy.txt` add to them. Hosting CLIs (`vercel` on its own, `vercel --prod`, `netlify deploy`, `fly deploy`, `gcloud ... deploy`, ...) are human-only in the shell too.
- **MCP is an explicit allowlist.** Read-shaped tools (`get_`, `list_`, `search_`, ...) are allowed for every role; anything else needs its own `allow` line in `mcp-policy.txt`. There is no blanket allow for implementers.
- **Agents commit only on `work/<scope>`, in every mode.** `set-scope --branch` switches the branch first and only then reads the scope, the mode and the protected paths, from the destination branch; the scope file is written atomically afterwards. If anything fails, the worktree goes back to its previous branch and scope. A commit off the matching work branch, or in a locked worktree, is denied by the guard and by pre-commit, audit mode included.
- **CI** takes its checker and policy from the pull request's base branch as it is now (the base SHA), and uses the merge base only to work out which changes the pull request makes.

MIT licensed.
