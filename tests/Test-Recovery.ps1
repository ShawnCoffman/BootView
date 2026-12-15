# Exercise the shipped script in isolation. Event queries are fixtures, no elevation needed.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('bv-recovery-' + [guid]::NewGuid().ToString('N'))
$collector = Join-Path $root 'Collect-BootData.ps1'
$history = Join-Path $root 'history.json'
$latest = Join-Path $root 'latest.json'
$savedProgramData = $env:ProgramData
$fail = 0
function Check($name, $ok) {
    if ($ok) { "  ok   $name" } else { "  FAIL $name"; $script:fail++ }
}
function New-FixtureEvent($id, $time, $rec, $xml) {
    $e = [pscustomobject]@{ Id=$id; TimeCreated=$time; RecordId=$rec; Xml=$xml; ProviderName='Fixture'; Version=1; Message="event $rec" }
    $e | Add-Member ScriptMethod ToXml { $this.Xml }
    $e
}
function Get-WinEvent {
    [CmdletBinding()]
    param($FilterHashtable, $LogName, $MaxEvents)
    if (!$FilterHashtable) { return }
    $f = $FilterHashtable
    if ($f.ProviderName -eq 'Microsoft-Windows-Kernel-General') {
        if ($scenario -eq 'boundary') { throw 'simulated boundary outage' }
        if ($f.EndTime) {
            if ($scenario -eq 'priorFailure') { throw 'simulated prior query error' }
            return
        }
        if ($scenario -eq 'rollover') { return }
        foreach ($boot in @($oldBoot, $newBoot)) {
            if ($boot -ge $f.StartTime) { New-FixtureEvent 12 $boot 1 '<Event/>' }
        }
    }
    if ($f.ProviderName -eq 'Service Control Manager') {
        if ($scenario -eq 'outage') { throw 'simulated optional outage' }
        if ($oldBoot -ge $f.StartTime) {
            New-FixtureEvent 7000 ($oldBoot.AddSeconds(5)) 41 '<Event><EventData><Data Name="A">1</Data></EventData></Event>'
            New-FixtureEvent 7000 ($oldBoot.AddSeconds(5)) 42 '<Event><EventData><Data Name="B">2</Data></EventData></Event>'
        }
        if ($scenario -eq 'decode') { New-FixtureEvent 7000 $newBoot 43 '<broken' }
    }
}
function Invoke-Fixture([switch]$ReportOnly) {
    $out = & $collector -OutputDir $root -Days 10 -ReportOnly:$ReportOnly -NoReport:(!$ReportOnly) 6>&1 3>&1
    if ($LASTEXITCODE -ne 0) { Write-Verbose ($out -join ' ') }
    $LASTEXITCODE
}
function Read-Fixture { [IO.File]::ReadAllText($history) | ConvertFrom-Json }

try {
    $logs = Join-Path $root 'Microsoft\IntuneManagementExtension\Logs'
    $null = New-Item -ItemType Directory -Path $logs -Force
    Copy-Item -LiteralPath (Join-Path (Split-Path $PSScriptRoot) 'Collect-BootData.ps1') -Destination $collector
    $env:ProgramData = $root
    $oldBoot = (Get-Date).AddDays(-4)
    $newBoot = (Get-Date).AddHours(-1)
    $line = '<![LOG[AgentExecutor gets invoked]LOG]!><time="{0:HH:mm:ss.fff}" date="{0:M-d-yyyy}" component="AgentExecutor" type="1" thread="1">' -f $newBoot.AddSeconds(10)
    $imePath = Join-Path $logs 'AgentExecutor.log'
    Set-Content -LiteralPath $imePath -Value $line -Encoding UTF8
    $scenario = 'outage'
    Check 'single-script deployment collects with an optional outage' ((Invoke-Fixture) -eq 0)
    $first = Read-Fixture
    $label = 'System: service failures'
    Check 'degraded status and retry window persisted' ($first.run.degradedSources -contains $label -and $first.sources.$label.retryFromMs -lt $first.boots[0].id)
    Check 'IME counters published after attribution' ($first.sources.'Intune Management Extension'.message -match 'executor: .* x1' -and $first.sources.'Intune Management Extension'.linesInScope -eq 1)
    $before = [IO.File]::ReadAllText($history)
    $beforeLatest = [IO.File]::ReadAllText($latest)
    $scenario = 'boundary'
    Check 'required source failure fails collection' ((Invoke-Fixture) -eq 1)
    Check 'last successful outputs preserved' ($before -ceq [IO.File]::ReadAllText($history) -and $beforeLatest -ceq [IO.File]::ReadAllText($latest))
    $scenario = 'healthy'
    Set-Content -LiteralPath $imePath -Value ($line.Replace('AgentExecutor gets invoked','unrecognized')) -Encoding UTF8
    Check 'recovery succeeds' ((Invoke-Fixture) -eq 0)
    $second = Read-Fixture
    Check 'replay reaches past overlap and respects intervening boot' ($second.boots.Count -eq 2 -and $second.boots[0].issues.Count -eq 2 -and !$second.boots[1].issues.Count -and !$second.sources.$label.retryFromMs)
    Check 'fields from both events retained' (($second.fieldsSeen.'System/Fixture/7000/v1' -join ',') -eq 'A,B')
    Check 'IME zero matches explicit' ($second.sources.'Intune Management Extension'.message -match 'Matched: 0')
    $scenario = 'priorFailure'
    Check 'a failed prior boundary lookup cannot use a stale anchor' ((Invoke-Fixture) -eq 1)
    $scenario = 'rollover'
    Check 'empty boundary query can use saved in-window anchors' ((Invoke-Fixture) -eq 0)
    $rolled = Read-Fixture
    Check 'saved anchors distinguished from fresh ones' ($rolled.run.freshBootStarts -eq 0 -and $rolled.run.bootsSeen -eq 2 -and $rolled.boots[0].issues.Count -eq 2)
    $scenario = 'decode'
    Check 'bad optional XML is observable' ((Invoke-Fixture) -eq 0 -and (Read-Fixture).sources.$label.decodeErrors -eq 1)
    Check 'missing template fails ReportOnly' ((Invoke-Fixture -ReportOnly) -eq 1)
    $future = '{"tool":"BootView","schema":999,"boots":[]}'
    [IO.File]::WriteAllText($history, $future)
    Check 'future schema refused on both paths' ((Invoke-Fixture) -eq 1 -and (Invoke-Fixture -ReportOnly) -eq 1 -and $future -ceq [IO.File]::ReadAllText($history))
} finally {
    $env:ProgramData = $savedProgramData
    if ((Resolve-Path -LiteralPath $root).Path -eq $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
"PS $($PSVersionTable.PSVersion): $fail failure(s)"
if ($fail) { exit 1 }
