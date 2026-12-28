# ![Hallgoose](docs/hallgoose.svg)

**Choose what coding agents can edit. Keep publishing in human hands.**

Hallgoose applies one set of repository rules to **Claude Code**, **Codex** and **Antigravity**. Define which files an agent can change, reserve actions like pushing and deploying for people, and see why a tool call was blocked.

[Quick start](#install) · [Configuration](docs/configuration.md) · [Multi-agent workflows](docs/orchestration.md) · [Architecture](docs/architecture.md)

## What a guardrail looks like

Suppose you ask an agent to update your documentation. You give it a scope called `docs` that covers `docs/**` and `README.md`. It can edit the guide. If it tries to change authentication code, Hallgoose can stop the write before it happens.

You can preview the same decision without running an agent or writing the file.

```console
$ python -I .hallgoose/bin/hallgoose explain --write src/auth.py
HONK. Write denied.
  Active scope    docs
  Requested       src/auth.py
  Rule            outside-scope
  Policy          .hallgoose/scopes/docs.txt
  Reason          write target 'src/auth.py' is outside the write scope 'docs'.
                  Stop and report this; do not retry it another way.
```

The same scope follows the worktree when you switch agents. A request to push the branch still hits the human-only `git-push` rule.

## How it works

| When | What Hallgoose checks |
| --- | --- |
| **Before a tool runs** | Agent hooks send file paths, shell commands and supported MCP calls to a shared Python engine. |
| **Before a commit** | Git hooks check staged paths, the active scope, branch, secrets and commit message. |
| **On a pull request** | GitHub Actions uses the base branch’s checker and policy. Once installed on the base, changing the rules in a PR cannot relax the checks for that same PR. |

The engine uses the Python standard library. The policy lives in your repository, so your team can review changes to it like code.

## Install

You’ll need **Git**, **Python 3.11+** and **Bash**. On Windows, use Git Bash. Choose any combination of `claude`, `codex` and `antigravity`.

Clone Hallgoose alongside your project. From the Hallgoose checkout, you can run the policy suite before installing anything.

```sh
git clone https://github.com/Aman-Agnihotri/hallgoose.git
cd hallgoose
python -I core/hallgoose/bin/hallgoose selftest --quiet
```

From the **root of the project you want to protect**, preview the installation. This example selects Claude Code and Codex.

```sh
python -I ../hallgoose/installer/hallgoose install --harness claude,codex --dry-run
```

Review the proposed files and Git hook settings. If they look right, install and inspect the result.

```sh
python -I ../hallgoose/installer/hallgoose install --harness claude,codex
python -I .hallgoose/bin/hallgoose doctor
```

A fresh install starts **locked**. In standard mode, guarded project writes stay blocked until you activate a scope.

1. [Finish setup](docs/installation.md#before-the-first-commit) and review the generated hooks and policy.
2. [Verify the hooks](docs/configuration.md#verify-live-hooks) in the terminal or editor you actually use.
3. [Create a scope](docs/configuration.md#create-a-scope) and test its limits with `explain`.

Already using Git hooks or agent settings? See [existing installations and upgrades](docs/installation.md) before adopting any files.

## Optional orchestration

Start with a single checkout. When you want independent planning, implementation and review, [set up a multi-agent workflow](docs/orchestration.md). Each role gets its own Git worktree and shares a directory for plans, reports and reviews. You choose the model for each role and start the sessions yourself.

Open the [project dashboard](docs/orchestration.md#project-dashboard) from any linked worktree. Compare the reviewer’s commit with the implementer’s, find missing hook checks and [edit your model choices](docs/orchestration.md#edit-personal-models) without changing team defaults.

```sh
python -I .hallgoose/bin/hallgoose dashboard --cockpit terminal
```

Use the arrow keys to select a worktree, **Enter** for details and **E** for settings. Add `--read-only` to browse without editing or `--plain` for numbered prompts.

## What to verify

To see which live checks are still missing, [inspect saved canary results](docs/configuration.md#inspect-saved-canary-results) from an installed project. This example checks Claude Code in a terminal without starting an agent.

```sh
python -I .hallgoose/bin/hallgoose status --harness claude --cockpit terminal
```

Hallgoose helps prevent mistakes. It cannot intercept a tool call if the agent never loads its hook. A successful canary verifies the tested tool path in that worktree. Sandbox isolation, network access and remote branch protection need separate checks.

Keep production credentials out of agent sessions. Require the `guardrails` job and code-owner review on the protected branch. See [how enforcement works and where it stops](docs/architecture.md).

## Development

Run the [test suite](tests/) with `python -m unittest discover -s tests` from a real Git checkout.
The installer tests read executable modes from Git's index. A source ZIP has no index.
[CI](.github/workflows/ci.yml) also exercises all seven adapter combinations on Windows and Linux.

On Windows, `NtCreateDirectoryObject` with `0xC0000022` means Git Bash could not start in the sandbox.
Treat any other failure as a real failure.

[MIT License](LICENSE) · Aman Agnihotri
