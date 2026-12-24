package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"os"
	"testing"

	"keygate/internal/broker"
	"keygate/internal/broker/wire"
)

// --reason reaches the broker from every command that may ask a human.
func TestReasonReachesBroker(t *testing.T) {
	home, err := os.MkdirTemp("", "kg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	ln, err := net.Listen("unix", broker.SockPath(home))
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	defer ln.Close()
	got := make(chan wire.Request, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			var req wire.Request
			json.Unmarshal(line, &req)
			got <- req
			json.NewEncoder(c).Encode(wire.Frame{T: wire.FrameErr, Code: wire.CodeDenied, Msg: "no"})
			c.Close()
		}
	}()
	const why = "chạy thử ứng dụng demo"
	for _, args := range [][]string{
		{"run", "--secret", "demo/api-key", "--reason", why, "--", "tool"},
		{"resolve", "x.tmpl", "--reason", why, "--", "tool"},
		{"grant", "demo/api-key", "--reason", why, "--", "tool"},
		{"policy", "apply", "--reason", why},
		{"set", "demo/api-key", "--reason", why},
		{"import", "--dotenv", "demo.env", "--reason", why},
		{"import", "--dotenv", "demo.env", "--compare", "--reason", why},
		{"delete", "demo/api-key", "--reason", why},
		{"resolve-conflict", "demo/api-key", "--keep", "dev-b", "--reason", why},
		{"same", "demo/a", "demo/b", "--reason", why},
		{"cp", "demo/a", "demo/b", "--reason", why},
		{"reveal", "demo/api-key", "--reason", why},
		{"session", "start", "--reason", why},
	} {
		var out, errb bytes.Buffer
		a := &app{home: home, out: &out, errw: &errb, getenv: func(k string) string { return map[string]string{"KG_AGENT": "demo-agent"}[k] }}
		if code := a.run(args); code != 1 {
			t.Fatalf("%v: exit %d %s", args, code, errb.String())
		}
		req := <-got
		if req.Caller == nil || req.Caller.Reason != why || req.Caller.Agent != "demo-agent" || req.Caller.Dir == "" {
			t.Errorf("%v: caller %+v", args, req.Caller)
		}
	}
	var out, errb bytes.Buffer
	a := &app{home: home, out: &out, errw: &errb, getenv: func(string) string { return "" }}
	if code := a.run([]string{"policy", "apply", "extra"}); code != 1 || len(got) != 0 {
		t.Fatalf("policy apply must still refuse extra arguments: exit %d", code)
	}
}
