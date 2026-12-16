#!/usr/bin/env bash
# hallgoose hook wrapper: finds Python, passes the harness's hook payload to the engine,
# and prints the engine's answer. It adds no rules. Anything that goes wrong here (no
# Python, a crash, a timeout, no output) becomes the harness's own deny, because every
# supported harness lets a call through when a hook fails.
#
# Usage (from the harness's hook config):  bash <this file> <harness> <event>
#   harness: claude | codex | antigravity      event: pre-tool | stop | subagent-stop | session-start
# The project root is two folders up from this file (.claude/hooks, .codex/hooks, .agents/hooks).

harness="${1:-}"
event="${2:-pre-tool}"

fail() {
  # $1: reason, plain text without double quotes or backslashes.
  local reason="HONK. hallgoose hook: $1 Blocking (fail closed). Stop and report this; do not retry it another way. [hook-wrapper]"
  case "$event" in
    stop|subagent-stop|session-start)
      # Never trap an agent in a stop loop because the checker itself broke; say so instead.
      printf '{"systemMessage":"%s"}\n' "$reason" ;;
    *)
      case "$harness" in
        antigravity) printf '{"decision":"deny","reason":"%s"}\n' "$reason" ;;
        *) printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$reason"
           printf '%s\n' "$reason" >&2 ;;
      esac ;;
  esac
  # Claude Code and Codex also block on exit 2; Antigravity reads the JSON and needs exit 0.
  case "$event:$harness" in
    pre-tool:antigravity|stop:*|subagent-stop:*|session-start:*) exit 0 ;;
    *) exit 2 ;;
  esac
}

case "$harness" in
  claude|codex|antigravity) ;;
  *) harness=claude; fail "unknown harness '${1:-}' in the hook command." ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || fail "cannot find its own folder."
root="$(cd "$here/../.." 2>/dev/null && pwd)" || fail "cannot find the project root."
# Git Bash on Windows: hand Python a Windows path (C:/...), not an MSYS one (/c/...).
if command -v cygpath >/dev/null 2>&1; then
  root="$(cygpath -m "$root" 2>/dev/null || printf '%s' "$root")"
fi
engine="$root/.hallgoose/bin/hallgoose"
[ -f "$engine" ] || fail "the engine is missing ($engine). Reinstall hallgoose."

# A Windows harness that started WSL's bash instead of Git Bash sees the project under /mnt/<drive>/.
if [ -z "${HALLGOOSE_ALLOW_WSL:-}" ] && { [ -n "${WSL_DISTRO_NAME:-}" ] || [ -n "${WSL_INTEROP:-}" ]; }; then
  case "$root" in
    /mnt/[a-zA-Z]/*) fail "bash resolved to WSL instead of Git Bash. Put Git Bash ahead of C:/Windows/System32 in PATH." ;;
  esac
fi

find_python() {
  local c
  if [ -n "${HALLGOOSE_PYTHON:-}" ]; then
    set -- "$HALLGOOSE_PYTHON"
  else
    set -- python3 python "py -3"
  fi
  for c in "$@"; do
    # shellcheck disable=SC2086
    if $c -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 1
}
py="$(find_python)" || fail "no Python 3.11 or newer found (tried python3, python, py -3; the Windows Store python alias does not count). Install Python 3.11+ and put it on PATH."

input="$(cat)"
export HALLGOOSE_ROOT="$root"
# -X utf8: the payload is UTF-8 whatever the Windows code page is (-I ignores PYTHONUTF8).
# shellcheck disable=SC2086
out="$(printf '%s' "$input" | $py -I -X utf8 "$engine" hook "$harness" "$event")"
rc=$?
[ -n "$out" ] || fail "the engine gave no answer (exit $rc)."
[ "$rc" -eq 0 ] || fail "the engine exited with $rc."

# Forward only an answer in one of the exact shapes the engine writes (harness.OUTPUT_SHAPES):
# compact ASCII JSON. A harness ignores output it cannot parse, so anything else is a failure.
s='"([^"\\[:cntrl:]]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"'
warn="\\{\"systemMessage\":$s\\}"
case "$event:$harness" in
  pre-tool:antigravity)
    shapes=("\\{\"decision\":\"allow\"\\}" "\\{\"decision\":\"deny\",\"reason\":$s\\}") ;;
  pre-tool:*)
    shapes=("\\{\\}" "\\{\"hookSpecificOutput\":\\{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":$s\\}\\}") ;;
  stop:antigravity|subagent-stop:antigravity)
    shapes=("\\{\\}" "\\{\"decision\":\"continue\",\"reason\":$s\\}" "$warn") ;;
  stop:*|subagent-stop:*)
    shapes=("\\{\\}" "\\{\"decision\":\"block\",\"reason\":$s\\}" "$warn") ;;
  session-start:*)
    shapes=("\\{\\}" "\\{\"hookSpecificOutput\":\\{\"hookEventName\":\"SessionStart\",\"additionalContext\":$s\\}\\}" "$warn") ;;
  *) fail "unknown hook event '$event'." ;;
esac
for shape in "${shapes[@]}"; do
  if [[ "$out" =~ ^${shape}$ ]]; then
    printf '%s\n' "$out"
    exit 0
  fi
done
fail "the engine's answer is not a valid $harness $event response (exit $rc)."
