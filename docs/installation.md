# Installation and upgrades

[Hallgoose](../README.md) / Installation · [Configuration](configuration.md) · [Workflows](orchestration.md) · [Architecture](architecture.md)

Run these steps yourself, from a trusted Git checkout. The examples assume the project and a clone of Hallgoose are siblings. Replace `../hallgoose` with the path to your kit. Use Python 3.11 or newer, Git and Bash. On Windows, see [Git Bash setup](configuration.md#windows).

## Preview and install

Start from a clean working tree with an initial commit. Inspect existing Git hook settings before making changes.

```sh
git status --short --branch
git config --show-origin --get core.hooksPath
python -I ../hallgoose/installer/hallgoose install --harness claude,codex,antigravity --dry-run
```

An unset Git setting produces no output and exits 1. Choose the adapters you use. Remove `--dry-run` to apply the reviewed plan.

| Installed location | Purpose |
| --- | --- |
| `.hallgoose/` | Engine, CLI, project policy, shipped defaults and ownership manifest |
| `.claude/`, `.codex/`, `.agents/` | Hooks and settings for the selected adapters |
| `AGENTS.md`, `CLAUDE.md`, `.gitattributes` | Managed sections alongside your existing content, as applicable |
| `.githooks/` and `scripts/checks/` | Local commit checks and project integration |
| `.github/workflows/guardrails.yml` | Pull request checks |

### Existing files

Read every proposed change before using `--adopt`. The installer can replace a conflicting plain file, retain an existing policy for review, or merge settings it understands. Existing instructions and attributes accept marked sections without adoption. Existing `default_permissions` in `.codex/config.toml` requires manual resolution.

The installer expects UTF-8 and preserves a UTF-8 BOM. It refuses links and Windows junctions along managed paths. It also stops when a file it needs to change in the index has a merge conflict.

## Before the first commit

1. Review the generated instructions, wrappers, workflow and policy. Merge the [code-owner template](../core/templates/CODEOWNERS) into your existing CODEOWNERS file, or create `.github/CODEOWNERS` from it. Replace `@your-handle` with real owners. GitHub uses the last matching rule in the first file it finds under `.github/`, the repository root or `docs/`, in that order.
2. Review the Git hooks path. Hallgoose sets `core.hooksPath` to `.githooks` when there is no existing setting. If another tool manages your hooks, arrange for both sets of checks to run before switching paths.
3. On a fresh guardrails-only install, use the reserved `tooling` scope for setup. The `--branch` option switches to `work/tooling`, creating it if necessary. Review any existing branch first.

```sh
python -I .hallgoose/bin/hallgoose set-scope tooling --branch
python -I .hallgoose/bin/hallgoose check config
python -I .hallgoose/bin/hallgoose doctor
git --no-pager status --short
```

4. Stage the intended files, review the staged diff and commit. The installer can record executable bits and intent-to-add entries in the index. Make sure the file contents are staged too. Set up your first [feature scope](configuration.md#create-a-scope) on the base branch before opening a feature PR.
5. Have a person review the installation PR. When the base has no Hallgoose installation, the [workflow](../core/ci/guardrails.yml) warns and uses the proposed checker once. After merging, require the `guardrails` job and code-owner approval on your protected branch. Run `python -I .hallgoose/bin/hallgoose doctor --remote` to inspect those settings.
6. [Verify the live hooks](configuration.md#verify-live-hooks) in each environment you use. Clear the tooling scope when setup is complete.

```sh
python -I .hallgoose/bin/hallgoose set-scope --clear
```

### Another clone or worktree

Tracked files travel with the repository. Git configuration, trust, active scopes, personal model choices and canary records have their own lifetimes.

In each new clone, check `git config --show-origin --get core.hooksPath`. If no other hook setup needs preserving, run `git config --local core.hooksPath .githooks`. Linked worktrees usually share the clone's Git configuration. Check the effective value before changing it. Use `doctor` in each worktree, review hook trust and rerun its relevant canaries. Projects with orchestration enabled should [adopt existing worktrees](orchestration.md#assign-an-implementer).

## Add, upgrade or remove

Start from the installed CLI. These are independent examples. Each one previews an operation. Review the output and repeat the chosen command without `--dry-run` to apply it.

```sh
python -I .hallgoose/bin/hallgoose add antigravity --from ../hallgoose --dry-run
python -I .hallgoose/bin/hallgoose upgrade --from ../hallgoose --dry-run
python -I .hallgoose/bin/hallgoose remove antigravity --dry-run
python -I .hallgoose/bin/hallgoose uninstall --dry-run
```

Use a trusted kit. The installed CLI checks version metadata before running another kit's launcher for `add` or `upgrade`. It refuses an older or unreadable source version. Same-version repair is supported. Invoking an older external installer directly skips this check.

### Review changed defaults

The [manifest](../core/hallgoose/engine/hallgoose/install.py) distinguishes managed files from project policy. Hallgoose keeps the shipped policy in `.hallgoose/defaults/`. Upgrades replace untouched defaults, preserve customized policy byte for byte and report upstream changes for review. A candidate upgrade must load the resulting policy successfully.

```sh
python -I .hallgoose/bin/hallgoose policy status
python -I .hallgoose/bin/hallgoose policy diff
```

By default, `selftest` runs the standard cases against your project's policy. Custom rules can cause some cases to fail.
To check the installed engine against the shipped policy, run the following from the project root.

```sh
python -I .hallgoose/bin/hallgoose selftest --policy-dir .hallgoose/defaults --quiet
```

Treat any failure in this run as a real problem. A pass does not test your project's own rules. Use `explain` for a specific decision and a [live canary](configuration.md#run-a-canary) to check the hook.

Review the changes, especially new human-only rules. Merge what your project needs. Then record the decision for each relevant file, for example `python -I .hallgoose/bin/hallgoose policy acknowledge config.toml`. Acknowledgment clears the pending notice. It does not merge the upstream changes. Pending changes persist across upgrades until reviewed.

### What removal preserves

- Removing an adapter removes its files, managed settings and instruction sections. Identical hook entries that predated installation belong to you.
- Uninstall retains custom policy, project scopes and personal choices. It removes `core.hooksPath` only if Hallgoose set it and can verify no other worktree still needs it. An unreachable worktree can block removal. Inspect `git worktree list` before deciding whether a missing directory can be retired.
- The installer records checksums of managed files and preserves the surrounding text of marked sections. It saves original settings privately in the worktree's Git directory. If your own JSON entries are unchanged and the backup exists, uninstall can restore the original bytes. On another clone it can only remove the entries it owns.

## Recovery

**A managed file was edited.** Compare it with the expected kit version. Preserve your edits separately before repairing it. Put project-specific logic in policy or [project checks](architecture.md#project-checks). Avoid editing the ownership manifest by hand.

**A write failed.** The installer plans file, Git configuration and index changes together. It uses Git's index lock and a temporary index. On failure it attempts to restore previous file contents, modes and configuration. If restoration is incomplete, read the error and inspect the worktree's Git directory under `hallgoose/rescue/` before retrying. Keep `hallgoose/originals/` private.

**Executable mode is wrong.** On Windows, Git can add new scripts as `100644`. The installer records executable modes for managed scripts. Follow the targeted repair reported by `doctor` and check `git ls-files --stage .githooks` for `100755`. Avoid staging unrelated work.

### Private hook settings

You can ignore an individual config such as `.claude/settings.json`. The adapter's wrapper and other managed files still need to be trackable. Prefer a shared project ignore rule so clones agree about privacy. Each worktree has its own record under `hallgoose/private/` in its Git directory.

| Symptom | Recovery |
| --- | --- |
| A new worktree or a pull changed the installed hooks | Run `doctor`, then preview an upgrade from the matching kit in that worktree. Review any detected hand edits. |
| Private records are missing or damaged | Restore that worktree's record from backup where possible. Hallgoose preserves hook entries it cannot establish ownership of. Check for references to missing wrappers after removal. |
| Ignore rules disagree with the manifest | Inspect `git ls-files -- .claude/settings.json` and `git check-ignore -v -- .claude/settings.json`. For a private file, confirm it is untracked and restore its ignore rule. For a shared file, resolve the rule that hides it. |
| A private config was deleted | Restore a backup containing the hooks. Alternatively, remove and re-add that adapter. If removal reports a saved original, restore it with its private permissions before adding the adapter with `--adopt`. The original predates any later edits. |

[Back to Hallgoose](../README.md)
