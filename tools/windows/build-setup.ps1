# Builds KeyGate-Setup-<Version>-<Arch>.exe from kg.exe and kgw.exe with Inno Setup 6 (ISCC).
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\build-setup.ps1 -Version v0.1.2 -Arch amd64 -BinDir raw\windows\amd64 -OutDir dist
#
# -Iscc (or env ISCC) is the path to ISCC.exe; default: PATH, then the usual Inno Setup 6 folders.
# -SignTool is an Authenticode command for ISCC with $f for the file (and $q for a quote); when set,
# the setup and its uninstaller are signed with it.
# Prints the path of the setup it wrote.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [ValidateSet('amd64', 'arm64')][string]$Arch = 'amd64',
    [Parameter(Mandatory = $true)][string]$BinDir,
    [string]$OutDir = 'dist',
    [string]$Iscc = $env:ISCC,
    [string]$SignTool
)
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^[A-Za-z0-9._-]+$') { throw "build-setup: invalid version: $Version" }
$BinDir = (Resolve-Path -LiteralPath $BinDir).ProviderPath
foreach ($name in 'kg.exe', 'kgw.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $BinDir $name) -PathType Leaf)) { throw "build-setup: $BinDir has no $name" }
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).ProviderPath

if (-not $Iscc) {
    $found = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($found) {
        $Iscc = $found.Source
    } else {
        $Iscc = @(
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
        ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
}
if (-not $Iscc -or -not (Test-Path -LiteralPath $Iscc -PathType Leaf)) {
    throw 'build-setup: ISCC.exe (Inno Setup 6) not found; pass -Iscc or set ISCC'
}

# VersionInfoVersion takes numbers only: v1.2.3 -> 1.2.3, anything else (dev-<sha>) -> 0.0.0.
$numeric = if ($Version -match '^v?(\d+)\.(\d+)\.(\d+)') { "$($Matches[1]).$($Matches[2]).$($Matches[3])" } else { '0.0.0' }
$isccArgs = @('/Q', "/DAppVer=$Version", "/DNumVer=$numeric", "/DArch=$Arch", "/DBinDir=$BinDir", "/DOutDir=$OutDir")
if ($SignTool) { $isccArgs += @('/DSign', "/Skg=$SignTool") }
$isccArgs += (Join-Path $PSScriptRoot 'keygate.iss')
& $Iscc @isccArgs
if ($LASTEXITCODE -ne 0) { throw "build-setup: ISCC failed with exit code $LASTEXITCODE" }
$setup = Join-Path $OutDir "KeyGate-Setup-$Version-$Arch.exe"
if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) { throw "build-setup: $setup was not written" }
Write-Output $setup
