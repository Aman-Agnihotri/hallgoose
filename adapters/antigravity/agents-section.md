## Antigravity

- Hooks live in `.agents/hooks.json` and run from `.agents/`. Never use the CLI's `/hooks` toggle: it rewrites `hooks.json` and drops entries.
- `define_subagent` is denied. `invoke_subagent` runs only types allowed in `.hallgoose/config.toml`. A different role requires a verified Hallgoose worktree in this clone.
