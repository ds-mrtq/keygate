//go:build windows

package brokerclient

// noBrokerHint: start the broker through the scheduled task from tools/install-autostart.ps1. A
// `kgw tray` started from an agent's shell lives in that agent's job object and dies with its session.
const noBrokerHint = "chạy Start-ScheduledTask -TaskName 'KeyGate broker' (chưa cài task thì tools/install-autostart.ps1 hoặc kgw tray)"
