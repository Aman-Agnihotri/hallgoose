## Claude Code

- Hooks live in `.claude/settings.json` and run `.claude/hooks/hallgoose-hook.sh`. Do not edit them, and do not set `disableAllHooks`.
- Subagents: only the types in `[subagents]` (and `[subagents.claude]`) in `.hallgoose/config.toml` may run. Built-ins such as Explore, Plan and general-purpose are denied unless a person lists them there.
