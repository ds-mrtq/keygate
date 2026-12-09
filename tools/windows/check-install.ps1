# Checks what KeyGate-Setup or install.ps1 -Autostart/-DesktopShortcut left on this machine (the
# Release workflow runs it on a throwaway Windows runner; it changes nothing).
#
#   check-install.ps1 -State Installed -Autostart $true -Desktop $true [-StartMenu $true]
#   check-install.ps1 -State Removed
#
# Installed: kg.exe and kgw.exe in -Dir, -Dir once in the user PATH, the task "KeyGate broker"
# running `<Dir>\kgw.exe tray` (interactive, not elevated, no time limit, one instance) with a
# sign-in trigger exactly when -Autostart, and KeyGate.lnk (kgw.exe start) on the desktop / in the
# Start menu exactly as asked. Removed: none of these is left.
param(
    [Parameter(Mandatory = $true)][ValidateSet('Installed', 'Removed')][string]$State,
    [string]$Dir = (Join-Path $env:LOCALAPPDATA 'Programs\KeyGate'),
    [bool]$Autostart = $false,
    [bool]$Desktop = $false,
    [bool]$StartMenu = $true
)
$ErrorActionPreference = 'Stop'
$failures = [Collections.Generic.List[string]]::new()
function Expect([bool]$ok, [string]$what) { if (-not $ok) { $failures.Add($what) } else { Write-Output "ok   $what" } }

$kgw = Join-Path $Dir 'kgw.exe'
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$inPath = @($userPath -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ieq $Dir.TrimEnd('\') }).Count
$task = Get-ScheduledTask -TaskName 'KeyGate broker' -TaskPath '\' -ErrorAction SilentlyContinue
$links = @{
    desktop      = @((Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'KeyGate.lnk'), $Desktop)
    'Start menu' = @((Join-Path ([Environment]::GetFolderPath('Programs')) 'KeyGate.lnk'), $StartMenu)
}

if ($State -eq 'Installed') {
    Expect (Test-Path -LiteralPath (Join-Path $Dir 'kg.exe')) "kg.exe in $Dir"
    Expect (Test-Path -LiteralPath $kgw) "kgw.exe in $Dir"
    Expect ($inPath -eq 1) "$Dir once in the user PATH (found $inPath)"
    Expect ([bool]$task) "task 'KeyGate broker' exists"
    if ($task) {
        $action = $task.Actions | Select-Object -First 1
        Expect ($action.Execute -ieq $kgw -and $action.Arguments -eq 'tray') "task runs $kgw tray (runs '$($action.Execute) $($action.Arguments)')"
        Expect ("$($task.Principal.LogonType)" -eq 'Interactive' -and "$($task.Principal.RunLevel)" -eq 'Limited') "task is interactive and not elevated ($($task.Principal.LogonType), $($task.Principal.RunLevel))"
        Expect ($task.Settings.ExecutionTimeLimit -eq 'PT0S') "task has no time limit ($($task.Settings.ExecutionTimeLimit))"
        Expect ("$($task.Settings.MultipleInstances)" -eq 'IgnoreNew') "task runs one instance ($($task.Settings.MultipleInstances))"
        $triggers = @($task.Triggers | Where-Object { $_ }) # no trigger: Triggers is $null, not empty
        $logon = @($triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }).Count
        $others = @($triggers | Where-Object { $_.CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger' }).Count
        Expect ($logon -eq [int]$Autostart -and $others -eq 0) "task has $([int]$Autostart) sign-in trigger(s) and no other (found $logon, $others)"
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($where in $links.Keys) {
        $path, $want = $links[$where]
        $exists = Test-Path -LiteralPath $path
        Expect ($exists -eq $want) "$where shortcut present: $want"
        if ($exists -and $want) {
            $lnk = $shell.CreateShortcut($path)
            Expect ($lnk.TargetPath -ieq $kgw -and $lnk.Arguments -eq 'start') "$where shortcut runs $kgw start (runs '$($lnk.TargetPath) $($lnk.Arguments)')"
        }
    }
} else {
    Expect (-not (Test-Path -LiteralPath (Join-Path $Dir 'kg.exe'))) "kg.exe removed from $Dir"
    Expect (-not (Test-Path -LiteralPath $kgw)) "kgw.exe removed from $Dir"
    Expect ($inPath -eq 0) "$Dir not in the user PATH (found $inPath)"
    Expect (-not $task) "task 'KeyGate broker' removed"
    foreach ($where in $links.Keys) { Expect (-not (Test-Path -LiteralPath $links[$where][0])) "$where shortcut removed" }
}

if ($failures.Count) {
    $failures | ForEach-Object { Write-Output "FAIL $_" }
    throw "check-install: $($failures.Count) check(s) failed"
}
