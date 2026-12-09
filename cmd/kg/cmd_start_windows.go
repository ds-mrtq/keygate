package main

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"keygate/internal/broker"
	"keygate/internal/wingui"
)

// brokerTaskName is the Scheduled Task that runs `kgw.exe tray` (KeyGate-Setup, keygate-windows.ps1).
const brokerTaskName = "KeyGate broker"

var errNoBrokerTask = errors.New("no broker task")

// cmdStart is what the KeyGate shortcut runs (kgw.exe start): nothing to do when a broker answers
// on the socket; otherwise run the "KeyGate broker" task, so the broker belongs to Task Scheduler
// and `Start-ScheduledTask` later sees it running. Without the task, kgw.exe started from a
// shortcut (Explorer's child, no console) becomes the tray itself.
func (a *app) cmdStart(args []string) error {
	fs := newFS("start", a.errw)
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	gui := noConsole()
	err := a.start(gui)
	if errors.Is(err, errNoBrokerTask) && gui {
		return a.cmdTray(nil) // reports its own start-up errors
	}
	if err != nil && gui {
		wingui.MessageBox("KeyGate", err.Error())
	}
	return err
}

func (a *app) start(gui bool) error {
	if c, err := net.DialTimeout("unix", broker.SockPath(a.home), time.Second); err == nil {
		c.Close()
		msg := "KeyGate đang chạy: biểu tượng ở khay hệ thống (góc phải thanh tác vụ, có thể nằm sau mũi tên ^)."
		if gui {
			wingui.InfoBox("KeyGate", msg)
		} else {
			fmt.Fprintln(a.out, msg)
		}
		return nil
	}
	run := a.brokerTask
	if run == nil {
		run = runBrokerTask
	}
	err := run()
	switch {
	case err == nil:
		if !gui {
			fmt.Fprintf(a.out, "Đã bật broker qua task %q; Windows Hello sẽ hỏi để mở khóa.\n", brokerTaskName)
		}
		return nil
	case errors.Is(err, errNoBrokerTask) && !gui:
		return fmt.Errorf("chưa có task %q: cài bằng KeyGate-Setup hoặc tools/install-autostart.ps1 (kgw tray chạy từ shell của agent sẽ chết theo phiên)", brokerTaskName)
	case errors.Is(err, errNoBrokerTask):
		return err
	default:
		return fmt.Errorf("bật task %q: %w", brokerTaskName, err)
	}
}

// runBrokerTask runs the broker task with schtasks.exe from System32, without a console window
// (kgw.exe has none to share). errNoBrokerTask when the task does not exist.
func runBrokerTask() error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	schtasks := filepath.Join(sys, "schtasks.exe")
	hidden := func(args ...string) *exec.Cmd {
		c := exec.Command(schtasks, args...)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		return c
	}
	if hidden("/query", "/tn", brokerTaskName).Run() != nil {
		return errNoBrokerTask
	}
	if out, err := hidden("/run", "/tn", brokerTaskName).CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
