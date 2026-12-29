<p align="center"><strong>Guardrails for coding agents. Choose what they can edit, and keep publishing in human hands.</strong></p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="docs/CONTRIBUTING.md">Contributing</a>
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
  Command         git push origin main
  Rule            git-push
  Reason          'git push' is human-only; agents prepare commits, people publish them.
```

<sub>Shortened output. <code>explain</code> checks the request without running the command.</sub>

<p align="center">
  <a href="https://github.com/Aman-Agnihotri/hallgoose/actions/workflows/ci.yml"><img src="https://github.com/Aman-Agnihotri/hallgoose/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-555" alt="Tested on Windows and Linux">
</p>

Hallgoose applies one repository policy to **Claude Code**, **Codex** and **Antigravity**. When an agent’s hooks send a supported tool call, Hallgoose checks it before it runs. If Hallgoose blocks it, the agent sees the rule.

In standard mode, a `docs` scope covering `docs/**` and `README.md` allows a guide edit and blocks a change to authentication code.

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/bend-dark.svg">
  <img width="100%" src="docs/art/bend.svg" alt="The neck curves to the left.">
</picture>

## Features

- **Write scopes.** In standard mode, set the paths an agent may change for a task. A patch with any target outside that scope is blocked in full.
- **Human-only actions.** Pushing, merging, rewriting history, deploying and publishing are left to people.
- **Secret protection.** Agents can't write files like `.env`, whatever the scope.
- **The same rules everywhere.** Switch agents or use several. The policy stays the same.
- **Three layers of checks.** Agent hooks, Git hooks and GitHub Actions each check the work.
- **Clear answers.** Use `explain` to see which rule applies without writing the target file or executing the proposed command.
- **Policy in your repo.** Rules are plain text files that your team reviews like code.
- **No Python packages to install.** The engine uses only the standard library.

## Supported agents

| Agent | Tool hooks | Subagents |
| --- | --- | --- |
| Claude Code | File edits, shell, MCP | Approved types |
| Codex | File edits, shell, MCP | Blocked |
| Antigravity | File edits, shell, MCP | Target checked before launch |

Install one or any combination. See [adapter limits](docs/architecture.md#adapter-boundaries) for supported tools, hook trust and delegation rules.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/loop-dark.svg">
  <img width="100%" src="docs/art/loop.svg" alt="The neck forms a loop.">
</picture>

## Quick start

You need **Git**, **Python 3.11+** and **Bash**. On Windows, use Git Bash. Start with a clean project checkout and at least one commit.

Already have Git hooks or agent settings? Read [Existing files](docs/installation.md#existing-files) first.

**1. Clone Hallgoose next to your project.**

```sh
git clone https://github.com/Aman-Agnihotri/hallgoose.git
```

**2. From your project's root, preview the installation.** Choose any of `claude`, `codex` and `antigravity`.

```sh
python -I ../hallgoose/installer/hallgoose install --harness claude,codex --dry-run
```

**3. If the plan looks right, install it and check the result.**

```sh
python -I ../hallgoose/installer/hallgoose install --harness claude,codex
python -I .hallgoose/bin/hallgoose doctor
```

**4. Finish the setup.** A fresh install starts with project writes locked. Follow the setup guide to activate the reserved `tooling` scope for the first commit.

- [Review and commit the generated files](docs/installation.md#before-the-first-commit)
- [Create your first scope](docs/configuration.md#create-a-scope)
- [Check that the hooks work](docs/configuration.md#verify-live-hooks) in the terminal or editor you use

## Everyday use

A scope is a text file with one path pattern per line. Save this example as `.hallgoose/scopes/docs.txt`.

```text
docs/**
README.md
```

For a single worktree without orchestration, merge the scope into your base branch first. Start from a clean checkout. Run the first command when the task starts and the second when it ends.

```sh
# When the task starts
python -I .hallgoose/bin/hallgoose set-scope docs --branch

# When it's finished
python -I .hallgoose/bin/hallgoose set-scope --clear
```

`--branch` creates or switches to `work/docs` and loads the scope from that branch. Only people can change the active scope.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/return-dark.svg">
  <img width="100%" src="docs/art/return.svg" alt="A feather beside the neck.">
</picture>

## How it works

| When | What Hallgoose checks |
| --- | --- |
| **Before a tool runs** | File paths, shell commands and MCP calls sent by the agent's hooks |
| **Before a commit** | Staged files, active scope, branch, secrets and commit message |
| **On a pull request** | The pull request diff against the base branch’s rules after the initial installation |

After the first install is merged, a pull request can't loosen the rules it's checked against. Read [how Hallgoose works](docs/architecture.md) for the details.

## Working with several agents

You can give planning, implementation and review to separate agents. Each role gets its own Git worktree and its own write access, and a dashboard shows them side by side. You choose the models and start the sessions. See [Multi-agent workflows](docs/orchestration.md).

## What it doesn't do

Hallgoose helps prevent mistakes. It isn't a sandbox.

- It can't block a tool call if the agent never loads its hooks. [Run a canary](docs/configuration.md#run-a-canary) in each worktree and environment to check the file and shell hooks. A successful check covers only the tool paths tested.
- It doesn't isolate the network or protect your branches on GitHub. Set those up separately, and require the `guardrails` check.
- Keep production credentials out of agent sessions.

## Documentation

| Guide | What's inside |
| --- | --- |
| [Installation and upgrades](docs/installation.md) | First setup, existing projects, upgrades, removal and recovery |
| [Scopes, policy and verification](docs/configuration.md) | Scopes, command and MCP rules, modes and hook checks |
| [Multi-agent workflows](docs/orchestration.md) | Roles, worktrees, handoffs and the dashboard |
| [How Hallgoose works](docs/architecture.md) | Design, limits and a tour of the source |

## Contributing

Bug reports and pull requests are welcome. If Hallgoose blocks an ordinary command, include the full message and the command that caused it. Remove credentials and private paths first. See the [contributing guide](docs/CONTRIBUTING.md) for setup and tests.

Hallgoose is still at 0.x, so read the [upgrade guide](docs/installation.md#add-upgrade-or-remove) before moving to a new version.

## License

[MIT](LICENSE) © Aman Agnihotri

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/feet-dark.svg">
  <img width="100%" src="docs/art/feet.svg" alt="The goose’s body and feet.">
</picture>
