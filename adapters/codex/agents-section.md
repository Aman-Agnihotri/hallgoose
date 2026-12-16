## Codex

- Hooks live in `.codex/hooks.json` (`hallgoose-hook.ps1` on Windows). Codex loads them only in a trusted project and trusts each one by its hash, so a changed hook stays off until a person re-trusts it in `/hooks`.
- Use separate role threads. Hallgoose refuses native `spawn_agent` and `Agent` calls. If the sandbox blocks a commit, hand it to the person at the keyboard.
