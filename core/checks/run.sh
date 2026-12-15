#!/usr/bin/env bash
# Runs a hallgoose check with a working Python 3.11+ (installed at scripts/checks/run.sh).
#   bash scripts/checks/run.sh pre-commit
#   bash scripts/checks/run.sh commit-msg <file>
# Exit codes: 0 pass, 1 blocked, 2 usage or internal error.
set -uo pipefail
root=$(git rev-parse --show-toplevel) || { echo "hallgoose: not inside a git repository." >&2; exit 2; }
for c in python3 python "py -3"; do
  # shellcheck disable=SC2086
  if $c -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    exec $c -I "$root/.hallgoose/bin/hallgoose" check "$@"
  fi
done
echo "hallgoose: no Python 3.11+ found (tried python3, python, py -3). Install it and make sure it is on PATH." >&2
exit 2
