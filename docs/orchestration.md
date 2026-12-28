# Multi-agent workflows

[Hallgoose](../README.md) / [Installation](installation.md) · [Configuration](configuration.md) · Workflows · [Architecture](architecture.md)

**Working alone?** You can stay in one checkout and [activate a scope](configuration.md#start-and-finish-a-task). Enable orchestration when you want separate roles with different write permissions. You can also adopt an existing feature branch without moving your work.

Hallgoose gives each role a Git worktree, instructions and access to a shared directory called the **exchange**. You start the sessions and tell each one when a handoff is ready. The agents can read the handoff files, so you can relay a packet ID or commit hash instead of copying whole conversations.

| Role | Project writes | Exchange writes |
| --- | --- | --- |
| Orchestrator | Locked | `plans/` and `packets/` |
| Architect | Locked | `packets/` and `memory/` |
| Implementer | Active scope on `work/<scope>` | `reports/<packet-id>/` while assigned |
| Reviewer | Locked | `reviews/` |

## Enable orchestration

Run setup commands as a person, from the root of the installed project. Start from a clean, up-to-date base. Check any existing `work/tooling` branch before switching to it.

```sh
python -I .hallgoose/bin/hallgoose set-scope tooling --branch
python -I .hallgoose/bin/hallgoose orchestration enable --dry-run
python -I .hallgoose/bin/hallgoose orchestration enable
```

Review the [role instructions](../core/hallgoose/engine/hallgoose/roles.py), generated agent files, handoff template and manifest. Include the [docs scope](configuration.md#create-a-scope) for this example. If you customised `paths.handoff_dir`, include its `_template.md` in the tooling scope and the individual summary in the feature scope. Hallgoose protects the template even if a feature scope covers its directory.

Commit the reviewed changes and land them on the base branch. Start the following steps from that integrated commit. Each new worktree starts at the revision you create it from.

## Choose models and create worktrees

The [defaults](../core/hallgoose/roles.toml) use Claude Sonnet for orchestration and implementation, Claude Opus for architecture and an optional reviewer that starts off. This example turns on the reviewer.

```sh
python -I .hallgoose/bin/hallgoose set-roles reviewer=claude:sonnet
python -I .hallgoose/bin/hallgoose roles
python -I .hallgoose/bin/hallgoose worktree new orchestrator
python -I .hallgoose/bin/hallgoose worktree new architect
python -I .hallgoose/bin/hallgoose worktree new reviewer
python -I .hallgoose/bin/hallgoose exchange
```

You can mix installed adapters. Use `role=harness:model` with model names available to your account. For example, replace `MODEL` in `reviewer=codex:MODEL` with a Codex model ID. Check the actual model and effort in the session you start, especially when choosing them in an editor.

`set-roles` writes the current worktree's ignored `.hallgoose/roles.local.toml`. New worktrees copy these choices once. Later personal changes affect main sessions in that worktree only. Use `set-roles --project` for a reviewed change to shared defaults and generated agent definitions.

## Project dashboard

From any linked checkout, open the dashboard with the label used for your live checks.

```sh
python -I .hallgoose/bin/hallgoose dashboard --cockpit t3code
```

The dashboard shows worktree cards side by side on wide terminals. On smaller screens, moving between cards also changes pages. **ROOT** marks the worktree you opened. The arrow marks your current selection.

| Home key | Action |
| --- | --- |
| Arrow keys or Tab | Select a worktree |
| Enter | Show its full path, commit, model source, exchange areas and hook evidence |
| E | Open personal settings for the selected worktree |
| U | Preview undoing the last save, in the original worktree |
| C | Choose a cockpit label for this view |
| R | Refresh the inventory |
| Q | Quit |

The `ui` alias opens the same dashboard. Add `--read-only` to disable editing. Use `--plain` for line input without colour or screen switching. Plain mode also applies when the terminal lacks the required controls, is too small or has `NO_COLOR` set. In plain mode enter a row number for details or `e 2` for settings on row 2. Check the latest row numbers after refreshing.

- **Scope** shows the active project scope or a write lock. A locked reviewer is expected. Git’s administrative worktree lock appears separately.
- **Reports** depend on the implementer's packet assignment. If the first three lines disagree with the assignment, details show the first mismatching line number and expected header. The dashboard omits the packet body and existing header values. A report lock leaves a valid project scope intact.
- **Review target** compares committed HEADs when a complete inventory has exactly one implementer. With several implementers, specify the intended commit in your handoff. Matching tips say nothing about uncommitted changes or whether anyone reviewed the code.
- **Checks** use each worktree’s own selected harness and the exact cockpit label. A dash means unchecked. Omit `--cockpit` to skip reading receipts. In an unassigned worktree with multiple adapters, use `status --harness NAME --cockpit LABEL` there to pick one.

Use `--root PATH` to open another project explicitly. Only Git registrations of that clone appear. The dashboard reads local state on demand and keeps stale entries visible. It never starts agents, runs probes, switches branches, edits packets or prunes registrations. A session handoff is a reminder to check the destination and revision. Confirm the actual model and effort in your client.

For one snapshot, use `dashboard --once` or [`status --all`](configuration.md#use-status-in-a-script). Redirecting input or output also disables prompts.

## Edit personal models

Select a worktree, press **E** and check the path before choosing a role. The editor requires orchestration. It shows the shared default, personal override and effective choice for each role. The active role controls the next Hallgoose launch here. You can also set preferences for other roles that future worktrees may copy.

Type `/reviewer`, `/claude`, `/modified` or `/inherited` to filter. Use `/` to clear the filter or `p` to inspect shared policy. Enter a role number to choose one of three actions.

| Choice | Effect on this worktree |
| --- | --- |
| Pin | Pick an installed adapter and enter a model ID. Pinning the current default keeps that choice even if the team changes it later. |
| Inherit | Remove the local entry. The role follows the project default, which can be off. |
| Off | Store an empty string. Hallgoose cannot launch this role until you enable it again. |

Review the target, before and after values and local override diff. Type **SAVE** to apply or press Enter to cancel. Only the selected worktree’s ignored, untracked `.hallgoose/roles.local.toml` changes. Existing sessions, native subagent definitions, effort and provider settings stay untouched. Check model availability in your client. When switching providers, verify the new harness in this worktree.

**U** offers one undo until the next successful save or dashboard exit. Review its target and type **SAVE** again. Undo restores the original bytes or removes a file created by that edit. No undo data persists after exit.

The editor checks the Git registration, revision, assignment, configuration and file state before replacement. If anything relevant changed, reopen settings to review the current state. A verification failure triggers recovery only when the saved state can still be confirmed. If Hallgoose asks you to inspect the file, check it before trying another edit.

If the editor reports a lock after an interruption, close other editors for that worktree. Locate the lock with `git rev-parse --git-path hallgoose-models.lock` in that checkout. Remove a stale lock only after confirming no save is running and checking the local file. Agents should use `status --all` for inspection. Hallgoose reserves the dashboard and its `ui` alias for people.

## Inspect a linked role

Run this from any worktree root in the same clone to find the reviewer folder and see which live checks remain in T3 Code. Without `--root`, it can select a sibling folder. It does not prove your session is in that folder.

```sh
python -I .hallgoose/bin/hallgoose status --role reviewer --cockpit t3code
```

Check the displayed revision before handing off work. A detached reviewer may still point to an older commit. Project writes are expected to be locked. The model shown is the selected worktree's next launch choice. A local override in your current directory has no effect on an existing sibling.

If more than one reviewer is registered, pin the target with `--root ../project-reviewer`. Replace the path with the intended worktree. When you give both flags, the role must match that root. Hallgoose skips registrations Git marks as prunable and leaves them in place. Omit both flags to inspect the current checkout.

See [saved canary results and exit codes](configuration.md#inspect-saved-canary-results) to check a specific role from a script.

## Assign an implementer

Use the directory printed by `exchange`. All linked worktrees of this clone share it. Have the orchestrator or architect create `packets/p1.md` there. Put the following three lines at the very top, before any title.

```text
id: p1
scope: docs
implementer: work/docs
```

In the body, record the exact base commit, comparison branch, permitted changes, checks and acceptance criteria. For example, ask for a working installation example in `docs/guide.md` and a link from `README.md`. Define how someone can verify it in a clean checkout.

Choose **one** way to assign the work.

- **New feature branch.** From the same base used for planning, run `python -I .hallgoose/bin/hallgoose worktree new implementer --scope docs --packet p1`.
- **Existing feature branch.** In the checkout already on `work/docs`, run `python -I .hallgoose/bin/hallgoose worktree adopt --packet p1`. This activates the scope in place. Review the existing branch tip and use that revision in the packet.

Omitting `--packet` uses the scope name as the packet ID. Without a matching packet, the project scope can still be active while report access stays locked. Check the filename, header and branch, then re-adopt with the same packet ID. Re-adoption also updates the Codex profile.

## Run a task

1. Run `python -I .hallgoose/bin/hallgoose worktree list` to locate each role. Check `python -I .hallgoose/bin/hallgoose doctor` in each directory. Review trust and [verify file and shell hooks](configuration.md#verify-live-hooks) for the sessions you will use.
2. From each role's worktree, run `python -I .hallgoose/bin/hallgoose launch` to start its interactive CLI. If you open an editor session yourself, choose the correct root and role instructions. Strict mode requires the verified launch path.
3. Ask the implementer to read `packets/p1.md`, run the specified checks and write the results and exact commit ID to `reports/p1/`. Keep the durable summary in `docs/work/docs.md` alongside the project change.
4. Give the reviewer the packet ID, reviewer root, full base and candidate commit IDs, and absolute report path under `reviews/`. A detached reviewer checkout stays at its starting revision even as the feature branch advances.

   In the **fresh reviewer session**, run both checks from the worktree root before reading the diff. **Stop and tell the person** at the first error, mismatch or uncertain result.

   ```sh
   python -I .hallgoose/bin/hallgoose status --root . --role reviewer --cockpit t3code --json
   ```

   Exit code 0 only means the inspection finished. In `worktrees[0]`, match `root` and the full `revision` to the reviewer folder and candidate in the brief. Check that `project_access` is `locked`.

   Replace the placeholder with the full report path from the brief. Keep the quotes. This checks permission without writing the file.

   ```sh
   python -I .hallgoose/bin/hallgoose explain --write "<full report path from the brief>"
   ```

   Once both checks pass, review the diff between the supplied base and candidate. Uncommitted edits in another worktree won't appear in it.

5. Have the reviewer record findings against the reviewed commit in `reviews/`. Return any changes to the implementer and repeat review on the new commit. A person decides when to push and merge.

## Carry decisions through a handoff

The implementer can include the run ID, full base and candidate IDs, checker exit and policy source from [local check evidence](configuration.md#record-local-check-evidence). Inspect it in the originating worktree. A reviewer in another worktree needs a separate check. Keep application tests, hosted CI, device observations, review and owner acceptance separate. A local pass cannot clear a hold or establish that a blocked objective stayed stopped.

Keep the packet's three assignment lines first. Follow them with the objective, scope of work, checks, acceptance criteria and a **Holds** section. For each hold, name the affected work, what can still proceed, the required evidence and the person who can release it. Link the project's decision record. Before starting or resuming work, each worker reports outstanding holds to the lead. Only a direct decision by the designated human can release a hold.

Choose direct Git queries for inspection and native file tools for permitted edits before making a call. If Hallgoose denies a call, stop that objective across the team. Report the rule and carry the stop into the handoff. Changing workers or tools does not reopen it. Unrelated approved work may continue.

In the report, distinguish implementation, observation, human acceptance and independent review. Record which revision and working tree each check covered and the exit status of the check itself. A later commit needs fresh evidence. These are workflow instructions. The hooks check individual actions and the exchange checks assignment headers. Neither infers approval or recognizes a reworded task.

### Before calling a packet complete

1. **Confirm the target.** Match the packet ID, scope, branch, objective and acceptance criteria to the latest handoff.
   Record the full commit IDs for the current comparison base and candidate. Keep the original starting commit separate.
2. **Check the holds.** Compare the packet's Holds section with the project's decision record and any outstanding stops.
   If no holds apply, say so. If the section is missing or the records disagree, keep the affected work blocked.
3. **Open the required files.** In `status --all`, **Reports assigned** means the implementer may write a report. The folder can still be empty.
   Read the report under `reports/<id>/` and any required independent verdict in `reviews/<id>.md`.
   Check each file for the right packet, author role and full base and candidate IDs. Verify the commands, working tree and exit codes. Read the verdict and check for unresolved findings.
4. **Report gaps.** Mark absent or empty files as missing, results for older commits as stale and claims you cannot verify as unknown.
   List blockers and remaining human actions. Call the packet complete only when every required item matches the target and meets the acceptance criteria.

## Codex profiles

With Codex installed, new and adopted worktrees get a generated permission profile outside Git. Generated profiles disable command network access. In standard mode, a single file or a pattern such as `src/*.py` can grant the sandbox its containing directory. The hook still checks individual paths. Inspect the difference in `doctor`.

Strict mode requires exact roots and a successful `python -I .hallgoose/bin/hallgoose doctor --verify-sandbox` in that worktree. Re-adopt after changing modes. Verification examines the effective roots, probes permitted writes and tests that writes to protected roots fail. Targets must exist. Some Codex versions cannot mount individual files. A failed verification prevents strict launch. After verification use `launch`, and repeat verification when the profile, assignment, CLI or configuration changes.

Strict mode blocks other harnesses and unverified launches. Keep that in mind before selecting it for a mixed team. Run the hook canary separately.

## Recovery and removal

- **Stale assignment.** Switching branches or editing active scope patterns can block guarded calls, including reads. As a person, check the current branch and worktree status, restore the intended branch, review the scope and re-adopt the original packet. For a locked role, use its role name, for example `worktree adopt architect`.
- **Returning to one checkout.** With orchestration enabled, adopt the matching feature branch as an implementer. Only start the sessions you need.
- **Removing orchestration.** Review `orchestration disable --dry-run` first. `orchestration disable` removes managed role files and clears the current role and scope. Reactivate the tooling scope to commit the removal. Guardrails stay installed. Personal choices, exchange documents and external profiles remain on disk.
