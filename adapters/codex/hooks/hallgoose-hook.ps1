# hallgoose hook wrapper for Windows PowerShell (Codex commandWindows). Same contract as
# hallgoose-hook.sh: find Python, pass the payload to the engine, print its answer, and turn
# anything that goes wrong into the harness's deny.
#   powershell -NoProfile -ExecutionPolicy Bypass -File <this file> <harness> <event>
param([string]$Harness = "codex", [string]$Event = "pre-tool")
$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 pipes text to native programs as ASCII by default; payloads are UTF-8.
$utf8 = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = $utf8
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
    $out = $payload | & $exe @pre -I $engine hook $Harness $Event
    $rc = $LASTEXITCODE
    $text = ($out | Out-String).Trim()
    if (-not $text.StartsWith("{")) { Fail "the engine gave no answer (exit $rc)." }
    if ($rc -ne 0) { Fail "the engine exited with $rc." }
    [Console]::Out.WriteLine($text)
    exit 0
} catch {
    Fail "the PowerShell wrapper failed ($($_.Exception.GetType().Name))."
}
