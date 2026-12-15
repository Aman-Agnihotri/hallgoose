# scripts/checks

Repository protection for hallgoose: the same checks run in pre-commit and in CI.

- `run.sh pre-commit`: staged paths against the active scope, the secret scan, and project rules.
- `run.sh commit-msg <file>`: attribution trailers in the commit message.
- CI runs `hallgoose check ci` from the **base branch's** copy of `.hallgoose/` (see `.github/workflows/guardrails.yml`), so a pull request can neither widen its own scope nor weaken its own checks.

**Project rules.** If `scripts/checks/project-rules.sh` exists, both checks run it with bash: `--staged` in pre-commit, `--range <base> <head>` in CI (from the base branch's copy). A non-zero exit blocks. Use it for rules only your project has, such as immutable migrations.

These checks are the last line, not the only one: `--no-verify` skips pre-commit, and CI runs after a push. Neither undoes local damage. Keep the keys for pushing and deploying away from agents.
