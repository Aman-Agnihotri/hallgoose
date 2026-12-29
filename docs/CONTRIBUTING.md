# Contributing to Hallgoose

Thanks for helping. Bug reports, documentation fixes and small, focused pull requests are all welcome.

## Report a problem

[Open an issue](https://github.com/Aman-Agnihotri/hallgoose/issues) and include:

- the command or file edit, and the full message if Hallgoose blocked it
- what you expected to happen
- your Hallgoose version, agent, operating system and Python version

Remove tokens, private paths and anything else you wouldn't publish.

## Set up

You need Git 2.45 or newer, Python 3.11 or newer and Bash. On Windows, use Git Bash. There are no Python packages to install.

```sh
git clone https://github.com/Aman-Agnihotri/hallgoose.git
cd hallgoose
python -I core/hallgoose/bin/hallgoose selftest --quiet
```

Work from a Git clone. The installer tests read file modes from Git's index, which a source ZIP doesn't have.

## Run the tests

Run the tests for the part you changed:

```sh
cd tests
python -m unittest test_doctor
```

To run everything, use `python -m unittest discover -s tests` from the repository root. It can take a while, and CI runs the full suite on Windows and Linux for you.

If a test fails on Windows with `NtCreateDirectoryObject` and `0xC0000022`, Git Bash couldn't start inside a sandbox. Run the tests outside it. Treat any other failure as real.

## Make a change

- Keep each pull request to one topic.
- Use only the Python standard library.
- For a bug, add a test that fails without your fix.
- To change what is allowed or blocked, add a case to the [shared policy cases](../core/hallgoose/tests/policy-cases.tsv). Start from an ordinary command that got the wrong answer.
- Update the docs when behaviour changes.

The [source tour](architecture.md#explore-the-source) shows where things live.

[Back to Hallgoose](../README.md)
