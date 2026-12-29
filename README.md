<p align="center"><strong>Guardrails for coding agents. Give them the files for the job. Keep the publish button.</strong></p>

<p align="center">
  <a href="#put-a-goose-in-the-repo">Quick start</a> ·
  <a href="#what-gets-checked-and-when">How it works</a> ·
  <a href="#guides">Documentation</a> ·
  <a href="#contributing">Contributing</a>
</p>

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/head-dark.svg">
  <img width="100%" src="docs/art/head.svg" alt="Hallgoose">
</picture>
</h1>

## The agent finished the patch. Then it tried to push.

```sh
python -I .hallgoose/bin/hallgoose explain --command "git push origin main"
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/honk-dark.svg">
  <img width="100%" src="docs/art/honk.svg" alt="HONK">
</picture>

```text
HONK. Human-only action.
  Rule            git-push
```

**That's the handoff.** The agent can prepare a commit. A person decides when to push.

Hallgoose checks what coding agents try to do before they do it.

<sub>Shortened output. <code>explain</code> checks the command without running it.</sub>

<p align="center">
  <a href="https://github.com/Aman-Agnihotri/hallgoose/actions/workflows/ci.yml"><img src="https://github.com/Aman-Agnihotri/hallgoose/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-555" alt="Tested on Windows and Linux">
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/bend-dark.svg">
  <img width="100%" src="docs/art/bend.svg" alt="The neck curves to the left.">
</picture>

## What gets blocked?

- **Stick to the brief.** A scope lists the files a task may change. In standard mode, one file outside it blocks the whole patch. No scope lets an agent write `.env`.
- **Hands off the release.** Only people push, merge, rewrite history, deploy or publish.
- **Read the reason.** A HONK names the rule. Test it with `explain`.

## Three agents. One policy.

| Agent | Tool hooks | Subagents |
| --- | --- | --- |
| Claude Code | File edits, shell, MCP | Approved types |
| Codex | File edits, shell, MCP | Blocked |
| Antigravity | File edits, shell, MCP | Target checked before launch |

[Adapter limits](docs/architecture.md#adapter-boundaries) · [Project policy](docs/configuration.md#project-policy)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/loop-dark.svg">
  <img width="100%" src="docs/art/loop.svg" alt="The neck forms a loop.">
</picture>

## Put a goose in the repo

**Git, Python 3.11+ and Bash.** Git Bash on Windows. No extra Python packages.

Use a clean checkout with at least one commit. [Already have hooks or agent settings?](docs/installation.md#existing-files)

**First, next door.** Clone Hallgoose beside your project.

```sh
git clone https://github.com/Aman-Agnihotri/hallgoose.git
```

**In your project root.** Preview the install for any mix of `claude`, `codex` and `antigravity`.

```sh
python -I ../hallgoose/installer/hallgoose install --harness claude,codex --dry-run
```

**Happy with the plan?** Install and check.

```sh
python -I ../hallgoose/installer/hallgoose install --harness claude,codex
python -I .hallgoose/bin/hallgoose doctor
```

Project writes start locked. [Use `tooling` for the first commit](docs/installation.md#before-the-first-commit). [Check the live hooks](docs/configuration.md#verify-live-hooks).

## Set a scope

Docs only? [Create `.hallgoose/scopes/docs.txt`](docs/configuration.md#create-a-scope).

```text
docs/**
README.md
```

Merge it into the base branch. Only people [set and clear scopes](docs/configuration.md#start-and-finish-a-task).

<details>
<summary>What did the goose see?</summary>

With `docs` active in standard mode, the guide edit passes. A typo in `src/auth.py` is still a change to `src/auth.py`.

```console
$ python -I .hallgoose/bin/hallgoose explain --write docs/guide.md
Allowed.

$ python -I .hallgoose/bin/hallgoose explain --write src/auth.py
HONK. Write denied.
  Active scope    docs
  Rule            outside-scope
  Reason          write target 'src/auth.py' is outside the write scope 'docs'.
```

<sub>Shortened output from the project root.</sub>

</details>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/return-dark.svg">
  <img width="100%" src="docs/art/return.svg" alt="A feather beside the neck.">
</picture>

## What gets checked, and when?

| When | What happens |
| --- | --- |
| Before a tool runs | Hallgoose checks file edits, shell commands and MCP calls sent by agent hooks |
| Before a commit | Git hooks check staged files, scope, branch, secrets and commit message |
| On a pull request | Once Hallgoose is on the base branch, GitHub Actions checks the diff against that branch's rules |

## Limits

Hallgoose isn't a sandbox.

- A hook that never loads can't block a call. [Run a canary](docs/configuration.md#run-a-canary) in each worktree and environment. It covers only the file and shell operations tested.
- Configure network isolation and GitHub branch protection separately. Require the `guardrails` check.
- Keep production credentials out of agent sessions.

## Guides

[Installation and upgrades](docs/installation.md) · [Scopes and policy](docs/configuration.md) · [Multi-agent workflows](docs/orchestration.md) · [Architecture](docs/architecture.md)

## Contributing

**Got a HONK you didn't deserve?** [Report it](https://github.com/Aman-Agnihotri/hallgoose/issues) with the command and full message. Remove credentials and private paths first.

[Setup, tests and pull requests](docs/CONTRIBUTING.md)

## License

[MIT](LICENSE) © Aman Agnihotri

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/feet-dark.svg">
  <img width="100%" src="docs/art/feet.svg" alt="The goose’s body and feet.">
</picture>
