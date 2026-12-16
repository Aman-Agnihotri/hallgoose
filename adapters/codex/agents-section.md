## Codex

- Hooks live in `.codex/hooks.json` (`hallgoose-hook.ps1` on Windows). Codex loads them only in a trusted project and trusts each one by its hash, so a changed hook stays off until a person re-trusts it in `/hooks`.
- Codex's sandbox keeps `.git` read-only, so it asks before each commit. Say what you are committing and why.
