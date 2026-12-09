//go:build windows

package brokerclient

// noBrokerHint: start the broker through the "KeyGate broker" scheduled task (KeyGate-Setup,
// install.ps1 -Autostart or tools/install-autostart.ps1). A `kgw tray` started from an agent's shell
// lives in that agent's job object and dies with its session.
const noBrokerHint = "chạy Start-ScheduledTask -TaskName 'KeyGate broker' (chưa có task thì cài bằng KeyGate-Setup, install.ps1 -Autostart hoặc tools/install-autostart.ps1, hoặc mở kgw tray từ Explorer)"
