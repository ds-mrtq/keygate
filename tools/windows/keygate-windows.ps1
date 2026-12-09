# KeyGate on Windows: the "KeyGate broker" Scheduled Task and the KeyGate shortcuts.
# Shared by KeyGate-Setup (tools/windows/keygate.iss), install.ps1 (-Autostart, -DesktopShortcut)
# and tools/install-autostart.ps1. Ships next to kgw.exe in the release zip and the setup.
#
#   keygate-windows.ps1 -Action Register [-Autostart On|Off|Keep] [-Kgw <path to kgw.exe>]
#   keygate-windows.ps1 -Action Unregister
#   keygate-windows.ps1 -Action Shortcuts [-Desktop] [-StartMenu] [-Kgw <path to kgw.exe>]
#   keygate-windows.ps1 -Action RemoveShortcuts
#
# Register: the task runs `kgw.exe tray` as the current user (interactive, not elevated, no time
# limit, one instance). Agents restart the broker with Start-ScheduledTask -TaskName 'KeyGate broker'
# (a `kgw tray` started from an agent's shell dies with the agent's session). -Autostart On adds an
# at-logon trigger, Off leaves the task without a trigger (it still runs on demand), Keep (default)
# keeps whether an existing task has one (a new task gets none). Registering again replaces the
# task; a broker the task already runs keeps running.
# Shortcuts: KeyGate.lnk on the desktop and/or in the Start menu, running `kgw.exe start`: it does
# nothing when a broker is running, else runs the task (or the tray itself when there is no task).
# Nothing here reads or removes the vault (%USERPROFILE%\.keygate or KG_HOME).
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Register', 'Unregister', 'Shortcuts', 'RemoveShortcuts')]
    [string]$Action,
    [string]$Kgw,
    [ValidateSet('On', 'Off', 'Keep')]
    [string]$Autostart = 'Keep',
    [switch]$Desktop,
    [switch]$StartMenu,
    # Tests only: another task name, so a check never touches the real broker task.
    [string]$TaskName = 'KeyGate broker'
)
$ErrorActionPreference = 'Stop'

if (-not $Kgw -and $PSScriptRoot) { $Kgw = Join-Path $PSScriptRoot 'kgw.exe' }
$shortcutName = 'KeyGate.lnk'

function Import-ScheduledTasks {
    # Windows PowerShell 5.1 started from PowerShell 7 inherits a module path that hides its own
    # ScheduledTasks module; load it from System32 by path.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        Import-Module (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\ScheduledTasks')
    } else {
        Import-Module ScheduledTasks
    }
}

function Get-KgwPath {
    if (-not $Kgw -or -not (Test-Path -LiteralPath $Kgw -PathType Leaf)) { throw "keygate-windows: kgw.exe not found: $Kgw (pass -Kgw)" }
    (Resolve-Path -LiteralPath $Kgw).ProviderPath
}

function Get-ShortcutPaths {
    param([bool]$OnDesktop, [bool]$InStartMenu)
    $paths = @()
    if ($OnDesktop) { $paths += Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) $shortcutName }
    if ($InStartMenu) { $paths += Join-Path ([Environment]::GetFolderPath('Programs')) $shortcutName }
    $paths
}

switch ($Action) {
    'Register' {
        Import-ScheduledTasks
        $exe = Get-KgwPath
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        $logon = $Autostart -eq 'On'
        if ($Autostart -eq 'Keep') {
            $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
            $logon = [bool]($existing | ForEach-Object { $_.Triggers } |
                Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' })
        }
        $definition = @{
            Description = 'KeyGate broker in the notification area (kgw.exe tray). Start it again with Start-ScheduledTask -TaskName ''KeyGate broker''.'
            Action      = New-ScheduledTaskAction -Execute $exe -Argument 'tray' -WorkingDirectory (Split-Path -Parent $exe)
            Settings    = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
            Principal   = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        }
        if ($logon) { $definition.Trigger = New-ScheduledTaskTrigger -AtLogOn -User $user }
        # A whole definition, so registering again replaces the task's triggers too.
        Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -InputObject (New-ScheduledTask @definition) -Force | Out-Null
        $when = if ($logon) { 'at sign-in and on demand' } else { 'on demand only' }
        Write-Output "Registered task '$TaskName': $exe tray ($when)."
    }
    'Unregister' {
        Import-ScheduledTasks
        if (Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\' -Confirm:$false
            Write-Output "Removed task '$TaskName'."
        }
    }
    'Shortcuts' {
        $exe = Get-KgwPath
        $dir = Split-Path -Parent $exe
        $ico = Join-Path $dir 'keygate.ico'
        $icon = if (Test-Path -LiteralPath $ico -PathType Leaf) { "$ico,0" } else { "$exe,0" }
        $shell = New-Object -ComObject WScript.Shell
        foreach ($path in Get-ShortcutPaths $Desktop.IsPresent $StartMenu.IsPresent) {
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
            $lnk = $shell.CreateShortcut($path)
            $lnk.TargetPath = $exe
            $lnk.Arguments = 'start'
            $lnk.WorkingDirectory = $dir
            $lnk.IconLocation = $icon
            $lnk.Description = 'Start the KeyGate broker'
            $lnk.Save()
            Write-Output "Created shortcut $path"
        }
    }
    'RemoveShortcuts' {
        foreach ($path in Get-ShortcutPaths $true $true) {
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                Remove-Item -LiteralPath $path -Force
                Write-Output "Removed shortcut $path"
            }
        }
    }
}
