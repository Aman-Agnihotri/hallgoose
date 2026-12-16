# hallgoose hook wrapper for Windows PowerShell (Codex commandWindows). Same contract as
# hallgoose-hook.sh: find Python, pass the payload to the engine, print its answer, and turn
# anything that goes wrong into the harness's deny.
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "& '<this file>' <harness> <event>; exit $LASTEXITCODE"
# The trailing 'exit $LASTEXITCODE' matters: without it, -Command turns this script's exit 2
# (Codex's block) into exit 1, which Codex does not treat as a block.
param([string]$Harness = "codex", [string]$Event = "pre-tool")
$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 pipes text to native programs as ASCII by default; payloads are UTF-8.
# Native piping reads the global $OutputEncoding: a script-scope assignment is ignored when the
# script is run with '&' from -Command, which would mangle non-ASCII file names.
$utf8 = New-Object System.Text.UTF8Encoding($false)
$global:OutputEncoding = $utf8
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$env:PYTHONIOENCODING = "utf-8"

function Fail([string]$why) {
    $reason = "HONK. hallgoose hook: $why Blocking (fail closed). Stop and report this; do not retry it another way. [hook-wrapper]"
    if ($Event -in @("stop", "subagent-stop", "session-start")) {
        [Console]::Out.WriteLine((@{ systemMessage = $reason } | ConvertTo-Json -Compress))
        exit 0
    }
    if ($Harness -eq "antigravity") {
        [Console]::Out.WriteLine((@{ decision = "deny"; reason = $reason } | ConvertTo-Json -Compress))
        exit 0
    }
    $o = @{ hookSpecificOutput = @{ hookEventName = "PreToolUse"; permissionDecision = "deny"; permissionDecisionReason = $reason } }
    [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress -Depth 4))
    [Console]::Error.WriteLine($reason)
    exit 2
}

try {
    $root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
    $engine = Join-Path $root ".hallgoose\bin\hallgoose"
    if (-not (Test-Path -LiteralPath $engine)) { Fail "the engine is missing ($engine). Reinstall hallgoose." }

    $candidates = @()
    if ($env:HALLGOOSE_PYTHON) { $candidates += ,@($env:HALLGOOSE_PYTHON) }
    else { $candidates += ,@("py", "-3"); $candidates += ,@("python"); $candidates += ,@("python3") }
    $py = $null
    foreach ($c in $candidates) {
        $exe = $c[0]; $pre = @($c | Select-Object -Skip 1)
        try {
            & $exe @pre -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" *> $null
            if ($LASTEXITCODE -eq 0) { $py = $c; break }
        } catch { }
    }
    if (-not $py) { Fail "no Python 3.11 or newer found (tried py -3, python, python3). Install Python 3.11+ and put it on PATH." }

    $payload = [Console]::In.ReadToEnd()
    $env:HALLGOOSE_ROOT = $root
    $exe = $py[0]; $pre = @($py | Select-Object -Skip 1)
    # -X utf8: the payload is UTF-8 whatever the Windows code page is (-I ignores PYTHONUTF8).
    $out = $payload | & $exe @pre -I -X utf8 $engine hook $Harness $Event
    $rc = $LASTEXITCODE
    $text = ($out | Out-String).Trim()
    if (-not $text) { Fail "the engine gave no answer (exit $rc)." }
    if ($rc -ne 0) { Fail "the engine exited with $rc." }

    # Forward only an answer in one of the exact shapes the engine writes (harness.OUTPUT_SHAPES):
    # compact ASCII JSON. A harness ignores output it cannot parse, so anything else is a failure.
    $s = '"(?:[^"\\\x00-\x1f\x7f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"'
    $warn = '\{"systemMessage":' + $s + '\}'
    $key = "${Event}:${Harness}"
    if ($key -eq "pre-tool:antigravity") {
        $shapes = @('\{"decision":"allow"\}', ('\{"decision":"deny","reason":' + $s + '\}'))
    } elseif ($Event -eq "pre-tool") {
        $shapes = @('\{\}', ('\{"hookSpecificOutput":\{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":' + $s + '\}\}'))
    } elseif ($Event -in @("stop", "subagent-stop")) {
        $verb = if ($Harness -eq "antigravity") { "continue" } else { "block" }
        $shapes = @('\{\}', ('\{"decision":"' + $verb + '","reason":' + $s + '\}'), $warn)
    } elseif ($Event -eq "session-start") {
        $shapes = @('\{\}', ('\{"hookSpecificOutput":\{"hookEventName":"SessionStart","additionalContext":' + $s + '\}\}'), $warn)
    } else {
        Fail "unknown hook event '$Event'."
    }
    foreach ($shape in $shapes) {
        if ($text -cmatch ('\A' + $shape + '\z')) {
            [Console]::Out.WriteLine($text)
            exit 0
        }
    }
    Fail "the engine's answer is not a valid $Harness $Event response (exit $rc)."
} catch {
    Fail "the PowerShell wrapper failed ($($_.Exception.GetType().Name))."
}
