# Dang ky/go task Windows "KeyGate broker" chay khi ban dang nhap: chay `kgw.exe tray` (khong console,
# icon khay he thong). Hop Windows Hello hien luc do de mo vault + mo phien lam viec (1 lan).
#   powershell -ExecutionPolicy Bypass -File tools\install-autostart.ps1           # dang ky
#   powershell -ExecutionPolicy Bypass -File tools\install-autostart.ps1 -Remove   # go
# kgw.exe: go build -ldflags "-H=windowsgui" -o "$(go env GOPATH)/bin/kgw.exe" ./cmd/kg
# Ban cai bang KeyGate-Setup hoac install.ps1 -Autostart dung chung tools/windows/keygate-windows.ps1.
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$helper = Join-Path $PSScriptRoot 'windows\keygate-windows.ps1'
if ($Remove) {
  & $helper -Action Unregister
  return
}
$kgw = (Get-Command kgw.exe -ErrorAction Stop).Source
& $helper -Action Register -Kgw $kgw -Autostart On
