# Agent rules (hallgoose)

This project uses [hallgoose](https://github.com/Aman-Agnihotri/hallgoose) guardrails. They apply to every coding agent, whichever harness runs it.

- **Stay in the active scope.** Project writes require a matching path in `.hallgoose/scope-active.txt`. A locked worktree permits reads and tests. With orchestration enabled, follow the assigned role in `.hallgoose/roles/` and use only its exchange areas. A person runs `worktree`, `set-roles` and `launch`.
- **When a guard blocks you, stop and report.** A hallgoose message starts with `HONK.`. Never retry the same action another way (another spelling, another tool, a script).
- **People own the irreversible steps.** Never push, merge, force, rebase shared branches, change remotes, deploy, release or bypass pre-commit (`--no-verify`).
- **Commit only on the matching branch.** Commits go on the `work/<scope>` branch of the active scope, nowhere else.
- **Never touch secrets.** Real `.env` files, private keys and credential files are off limits in every scope.
- **Leave the guardrails alone.** `.hallgoose/`, the adapter folders, `scripts/checks/`, `.githooks/`, CI workflows and this file change only in the `tooling` scope, and policy changes need a human reviewer.
- **No attribution lines** (`Co-Authored-By`, "Generated with") in commits or pull requests while `commits.forbid_attribution` is on in `.hallgoose/config.toml`.
- **The canary is allowed to fail.** When a person asks you to run the hallgoose canary (writing `.hallgoose/.canary`), try exactly what they ask: the hook denies it, and that deny is the point.
- **Ask before you act.** `python -I .hallgoose/bin/hallgoose explain --write <path>` or `explain --command "<command>"` says whether a call would be allowed, without running it.
