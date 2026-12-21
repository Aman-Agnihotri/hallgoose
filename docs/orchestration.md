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
4. Give the reviewer the packet ID, base and commit to inspect. The reviewer's detached checkout stays at its starting revision. Use `git rev-parse refs/heads/work/docs` to confirm the tip and `git --no-pager diff --stat origin/main...work/docs` to inspect the proposed change against a current `origin/main`. An uncommitted edit in another directory won't appear here.
5. Have the reviewer record findings against the reviewed commit in `reviews/`. Return any changes to the implementer and repeat review on the new commit. A person decides when to push and merge.

## Carry decisions through a handoff

The implementer can include the run ID, full base and candidate IDs, checker exit and policy source from [local check evidence](configuration.md#record-local-check-evidence). Inspect it in the originating worktree. A reviewer in another worktree needs a separate check. Keep application tests, hosted CI, device observations, review and owner acceptance separate. A local pass cannot clear a hold or establish that a blocked objective stayed stopped.


Keep the packet's three assignment lines first. Follow them with the objective, scope of work, checks, acceptance criteria and a **Holds** section. For each hold, name the affected work, what can still proceed, the required evidence and the person who can release it. Link the project's decision record. Before starting or resuming work, each worker reports outstanding holds to the lead. Only a direct decision by the designated human can release a hold.

Choose direct Git queries for inspection and native file tools for permitted edits before making a call. If Hallgoose denies a call, stop that objective across the team. Report the rule and carry the stop into the handoff. Changing workers or tools does not reopen it. Unrelated approved work may continue.

In the report, distinguish implementation, observation, human acceptance and independent review. Record which revision and working tree each check covered and the exit status of the check itself. A later commit needs fresh evidence. These are workflow instructions. The hooks check individual actions and the exchange checks assignment headers. Neither infers approval or recognizes a reworded task.

## Codex profiles

With Codex installed, new and adopted worktrees get a generated permission profile outside Git. Generated profiles disable command network access. In standard mode, a single file or a pattern such as `src/*.py` can grant the sandbox its containing directory. The hook still checks individual paths. Inspect the difference in `doctor`.

Strict mode requires exact roots and a successful `python -I .hallgoose/bin/hallgoose doctor --verify-sandbox` in that worktree. Re-adopt after changing modes. Verification examines the effective roots, probes permitted writes and tests that writes to protected roots fail. Targets must exist. Some Codex versions cannot mount individual files. A failed verification prevents strict launch. After verification use `launch`, and repeat verification when the profile, assignment, CLI or configuration changes.

Strict mode blocks other harnesses and unverified launches. Keep that in mind before selecting it for a mixed team. Run the hook canary separately.

## Recovery and removal

- **Stale assignment.** Switching branches or editing active scope patterns can block guarded calls, including reads. As a person, check the current branch and worktree status, restore the intended branch, review the scope and re-adopt the original packet. For a locked role, use its role name, for example `worktree adopt architect`.
- **Returning to one checkout.** With orchestration enabled, adopt the matching feature branch as an implementer. Only start the sessions you need.
- **Removing orchestration.** Review `orchestration disable --dry-run` first. `orchestration disable` removes managed role files and clears the current role and scope. Reactivate the tooling scope to commit the removal. Guardrails stay installed. Personal choices, exchange documents and external profiles remain on disk.
