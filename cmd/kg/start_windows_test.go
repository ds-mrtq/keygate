package main

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"

	"keygate/internal/broker"
)

// kg start must not touch the task when a broker already answers, run the task otherwise, and
// name the installer when there is no task.
func TestStart(t *testing.T) {
	newApp := func(t *testing.T, task error) (*app, *bytes.Buffer, *int) {
		var out bytes.Buffer
		calls := 0
		a := &app{home: t.TempDir(), out: &out, errw: &bytes.Buffer{}, getenv: func(string) string { return "" },
			brokerTask: func() error { calls++; return task }}
		return a, &out, &calls
	}

	t.Run("running", func(t *testing.T) {
		a, out, calls := newApp(t, nil)
		ln, err := net.Listen("unix", broker.SockPath(a.home))
		if err != nil {
			t.Skipf("no unix sockets here: %v", err)
		}
		defer ln.Close()
		go func() {
			if c, err := ln.Accept(); err == nil {
				c.Close()
			}
		}()
		if code := a.run([]string{"start"}); code != 0 || *calls != 0 || !strings.Contains(out.String(), "đang chạy") {
			t.Fatalf("exit %d, task runs %d, out %q", code, *calls, out.String())
		}
	})

	t.Run("task", func(t *testing.T) {
		a, out, calls := newApp(t, nil)
		if code := a.run([]string{"start"}); code != 0 || *calls != 1 || !strings.Contains(out.String(), "KeyGate broker") {
			t.Fatalf("exit %d, task runs %d, out %q", code, *calls, out.String())
		}
	})

	t.Run("no task", func(t *testing.T) {
		a, _, _ := newApp(t, errNoBrokerTask)
		if err := a.start(false); err == nil || !strings.Contains(err.Error(), "KeyGate-Setup") {
			t.Fatalf("err %v, want the installer named", err)
		}
	})

	t.Run("task fails", func(t *testing.T) {
		a, _, _ := newApp(t, errors.New("access denied"))
		if err := a.start(false); err == nil || !strings.Contains(err.Error(), "access denied") {
			t.Fatalf("err %v, want the schtasks error", err)
		}
	})
}
