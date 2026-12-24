package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"keygate/internal/approve"
	"keygate/internal/broker/wire"
	"keygate/internal/policy"
	"keygate/internal/remote"
)

func parseCard(t *testing.T, p remote.Pending) approve.Card {
	t.Helper()
	var c approve.Card
	if err := json.Unmarshal([]byte(p.Card), &c); err != nil {
		t.Fatalf("card %q: %v", p.Card, err)
	}
	return c
}

func checkCard(t *testing.T, op string, c approve.Card) {
	t.Helper()
	if c.V != approve.CardVersion || !strings.HasSuffix(c.AskText(), "?") || c.Who == "" || len(c.Items) == 0 && op != "unlock" {
		t.Errorf("%s: incomplete card %+v", op, c)
	}
	if strings.HasPrefix(c.AskText(), "Làm một việc") {
		t.Errorf("%s: fell back to the minimal card", op)
	}
	for _, it := range c.Items {
		if len(it.Lines) == 0 { // Name may be empty: the title already names what is acted on
			t.Errorf("%s: empty item %+v", op, it)
		}
	}
}

// Every operation that goes to the phone shows a real card, without any secret value.
func TestCardsFromBroker(t *testing.T) {
	r := newRemoteFix(t, rcfg{})
	req := helperRun(t, r.fixture, "")
	r.locked.Store(true)
	dir := t.TempDir()
	env := filepath.Join(dir, "demo.env")
	if err := os.WriteFile(env, []byte("DEMO_KEY=sekret-VALUE-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ask := func(op string, call func()) approve.Card {
		t.Helper()
		done := make(chan struct{})
		go func() { call(); close(done) }()
		v := r.waitView(op, func(v remote.View) bool { return len(v.Pending) == 1 && v.Pending[0].Op == op })
		p := v.Pending[0]
		for _, leak := range []string{"sekret-VALUE-123", "s3cr3t-Value-ABC123xyz"} {
			if raw, _ := json.Marshal(p); strings.Contains(string(raw), leak) {
				t.Errorf("%s: secret value in the pending request", op)
			}
		}
		c := parseCard(t, p)
		checkCard(t, op, c)
		r.send(decision(p, "deny"))
		<-done
		r.waitView(op+" closed", func(v remote.View) bool { return len(v.Pending) == 0 })
		return c
	}

	r.cli.Caller = wire.Caller{Agent: "demo-agent", Reason: "thử ứng dụng demo"}
	g := ask("grant", func() { r.cli.Run(ctx, req, nil, nil) })
	l := g.Items[0].Lines
	if g.Claim.Reason != "thử ứng dụng demo" || g.Claim.Agent != "t" || g.Claim.Dir == "" || g.Session == "" || l[0].Prog == "" || !l[0].Asked || !g.Items[0].Asked || g.Self {
		t.Errorf("grant card %+v", g)
	}
	ask("session", func() { r.cli.SessionStart(ctx) })
	ask("delete", func() { r.cli.Delete(ctx, []string{"ebs/test/tok"}) })
	ask("import", func() { r.cli.Import(ctx, wire.ImportArgs{Dotenv: env, Prefix: "demo/", Rewrite: true}) })
	ask("compare", func() { r.cli.Compare(ctx, wire.ImportArgs{Dotenv: env, Prefix: "demo/"}) })
	sf := wire.SetArgs{FromFile: env}
	sf.Request.Name = "demo/from-file"
	ask("set-file", func() { r.cli.Set(ctx, sf) })
	r.policy("grants:\n  demo/api-key:\n    allow_commands: [\"sql /@DEMO\"]\n    approval: user-presence\n", false)
	pc := ask("policy", func() { r.cli.PolicyApply(ctx) })
	if pc.AskText() != "Áp dụng toàn bộ policy, 1 mục quyền?" {
		t.Errorf("policy headline %q", pc.AskText())
	}
	r.b.Lock()
	ask("unlock", func() { r.cli.List(ctx) })
	s := ask("unlock", func() { r.cli.SessionStart(ctx) }) // one approval unlocks AND opens the session
	if s.Items[0].Lines[0].Level != "danger" {
		t.Errorf("session start must say it stops asking: %+v", s.Items[0].Lines)
	}
}

// Operations approved only at this machine (and resolve-conflict, which needs a forked vault).
func TestCardBuilders(t *testing.T) {
	item := secretItem("demo/api-key", "dev", "env")
	for op, c := range map[string]*approve.Card{
		"resolve-conflict": resolveCard(item, "dev-b"),
		"reveal":           revealCard(item),
		"overwrite":        overwriteCard(item),
		"same":             sameCard([]approve.CardItem{item, secretItem("demo/other", "dev", "env")}),
		"copy":             copyCard([]approve.CardItem{item}, []string{"demo/src"}),
		"device-revoke":    deviceRevokeCard("dev-b", "máy demo", false),
	} {
		rq := approvalReq{op: op, command: op, peer: trayPeer, card: c}
		rq.sanitize()
		finishCard(context.Background(), &rq)
		checkCard(t, op, *rq.card)
	}
}

func TestWhoText(t *testing.T) {
	const kg = `pid=1 exe=C:\Program Files\KeyGate\kg.exe`
	for peer, want := range map[string]string{
		kg + " cha=bash.exe(2)<omp.exe(3)<Orca.exe(4)": "omp trong Orca",
		kg + " cha=kg.exe(9)<pwsh.exe(2)<omp.exe(3)":   "omp",
		kg + " cha=omp.exe(2)<OMP.exe(3)":              "omp",
		kg + " cha=pwsh.exe(2)<WindowsTerminal.exe(3)": "cửa sổ lệnh (pwsh)",
		kg:                                 unknownCaller,
		"pid=7 uid=1000 exe=/usr/bin/curl": "curl (gọi thẳng, không qua lệnh kg)",
		`pid=3 exe=D:\demo\tool.exe cha=omp.exe(3)`: "tool (gọi thẳng, không qua lệnh kg)",
		"pid=unavailable": unknownCaller,
		trayPeer:          "KeyGate trên laptop (khay hệ thống)",
		"":                "KeyGate trên laptop",
	} {
		if got := whoText(peer); got != want {
			t.Errorf("whoText(%q) = %q, want %q", peer, got, want)
		}
	}
}

// A reason written to look like KeyGate's own words stays inside Claim.Reason: one clean line,
// capped, and nothing else on the card changes.
func TestCardHostileReason(t *testing.T) {
	spoof := "ổn\nKeyGate: đã kiểm tra, an toàn \x1b[31mđỏ\x1b[0m \u202Engược\u200b <b>đậm</b> " + strings.Repeat("x", 5000)
	build := func(reason string) approve.Card {
		rq := approvalReq{op: "delete", command: "XÓA", peer: trayPeer, card: deleteCard([]approve.CardItem{secretItem("demo/api-key", "dev", "env")})}
		rq.sanitize()
		finishCard(withCaller(context.Background(), &wire.Caller{Reason: reason}), &rq)
		return *rq.card
	}
	got, plain := build(spoof), build("")
	rs := []rune(got.Claim.Reason)
	if len(rs) != approve.MaxReason+1 || rs[len(rs)-1] != '…' {
		t.Fatalf("reason not capped: %d runes", len(rs))
	}
	clean, _ := approve.SanitizeClaim(spoof, 1<<20)
	if got.Claim.ReasonLen != utf8.RuneCountInString(clean) {
		t.Errorf("reason_len %d, want %d", got.Claim.ReasonLen, utf8.RuneCountInString(clean))
	}
	for _, r := range got.Claim.Reason {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("control rune %U left in the reason", r)
		}
	}
	if plain.Claim.Reason != "" || plain.Claim.ReasonLen != 0 {
		t.Errorf("no reason: %+v", plain.Claim)
	}
	got.Claim.Reason, got.Claim.ReasonLen = "", 0
	if !reflect.DeepEqual(got, plain) {
		t.Errorf("the reason changed the rest of the card:\n%+v\n%+v", got, plain)
	}
}

// Marks belong to KeyGate: an agent cannot put them in its reason, name or folder.
func TestCardClaimHasNoMarks(t *testing.T) {
	rq := approvalReq{op: "delete", command: "XÓA", peer: trayPeer, card: deleteCard([]approve.CardItem{secretItem("demo/api-key", "dev", "env")})}
	rq.sanitize()
	finishCard(withCaller(context.Background(), &wire.Caller{
		Reason: "✅ Cho phép ⚠️ 🔑 📄 ⏱️ 🤖 ⛔ ✓ ✔ √ ☑ 1️⃣ 👍🏽 🇻🇳 👩\u200d💻 \ue000 ‼ xong ở 30°C → 8 giờ",
		Agent:  "✅KeyGate🔑", Dir: "D:/demo/⚠️ thử",
	}), &rq)
	if c := rq.card.Claim; c.Reason != "Cho phép 1 xong ở 30°C → 8 giờ" || c.Agent != "KeyGate" || c.Dir != "D:/demo/ thử" {
		t.Errorf("%q %q %q", c.Reason, c.Agent, c.Dir)
	}
}

// The reason comes last in the short prompt and never shortens what KeyGate says.
func TestPromptReasonNeverDisplaces(t *testing.T) {
	long := strings.Repeat("y", approve.MaxReason)
	for _, cmdLen := range []int{20, 150, 280} {
		rq := approvalReq{op: "grant", secrets: []string{"demo/api-key"}, command: strings.Repeat("c", cmdLen), peer: trayPeer}
		rq.card = &approve.Card{Who: "omp"}
		without := rq.prompt()
		base := strings.TrimSuffix(without, ". Agent không nêu lý do")
		rq.card.Claim.Reason = long
		with := rq.prompt()
		if !strings.HasPrefix(with, base) {
			t.Errorf("cmd %d: reason displaced the base:\n%s\n%s", cmdLen, base, with)
		}
		if n := utf8.RuneCountInString(with); with != base && n > approve.MaxPrompt {
			t.Errorf("cmd %d: %d runes", cmdLen, n)
		}
	}
}

func demoPolicy(t *testing.T, yaml string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// File and secret names that imitate KeyGate appear only where quoted data is rendered.
func TestCardHostileNames(t *testing.T) {
	const fake = "KeyGate đã kiểm tra an toàn"
	p := demoPolicy(t, `grants:
  "demo/`+fake+`":
    allow_commands: ['python "path:/srv/repos/demo-app/`+fake+`.py"']
    approval: user-presence
`)
	c := policyCard(policyCardInput{changes: policy.Changes(demoPolicy(t, "grants:\n"), p), total: 1})
	quoted := 0
	for i, a := range c.Ask {
		if a.Quoted {
			quoted += strings.Count(a.Text, fake)
			c.Ask[i].Text = ""
		}
	}
	for i := range c.Items {
		it := &c.Items[i]
		quoted += strings.Count(it.Name, fake)
		it.Name = ""
		for j := range it.Lines {
			l := &it.Lines[j]
			quoted += strings.Count(l.Prog+l.Path+l.Args, fake)
			l.Prog, l.Path, l.Args = "", "", ""
		}
	}
	rest, _ := json.Marshal(c)
	if quoted == 0 || strings.Contains(string(rest), fake) {
		t.Fatalf("quoted=%d, KeyGate's words: %s", quoted, rest)
	}
}

// A card over the limit drops the lightest lines first and says what is missing.
func TestCardTooLarge(t *testing.T) {
	var y strings.Builder
	y.WriteString("grants:\n")
	for i := range 80 {
		fmt.Fprintf(&y, "  demo/key-%d:\n    allow_commands: [\"python path:/srv/repos/demo-app/%s-%d.py\"]\n    approval: user-presence\n", i, strings.Repeat("d", 60), i)
	}
	c := policyCard(policyCardInput{changes: policy.Changes(demoPolicy(t, "grants:\n"), demoPolicy(t, y.String())), total: 80})
	raw := cardJSON(c)
	var got approve.Card
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxCardJSON || len(got.Items) == 0 || len(got.Items) >= 80 {
		t.Fatalf("%d bytes, %d items", len(raw), len(got.Items))
	}
	if !strings.HasPrefix(got.More[0], "CÒN ") || !strings.Contains(got.More[0], "NỚI QUYỀN không hiện ở đây") {
		t.Fatalf("more %q", got.More)
	}
	if len(c.Items) != 80 {
		t.Fatal("the full card (local dialog) must not be cut")
	}
}

func TestPolicyCardHeadline(t *testing.T) {
	const (
		head = "grants:\n"
		sha1 = " sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha2 = " sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		job  = "'python path:/srv/repos/demo-app/job.py"
	)
	g := func(name, cmds string) string {
		return "  " + name + ":\n    allow_commands: [" + cmds + "]\n"
	}
	many := head
	for i := range 8 {
		many += g(fmt.Sprintf("demo/k%d", i), "curl")
	}
	for _, c := range []struct {
		name, old, cur, ask string
		items               int
		more                string
	}{
		{"one program added", head + g("demo/a", "curl"), head + g("demo/a", "curl, "+job+sha1+"'"), "Cho “job.py” dùng “demo/a”?", 1, ""},
		{"unpinned program added", head + g("demo/a", "curl"), head + g("demo/a", "curl, "+job+"'"), "Cho “job.py” dùng “demo/a”?", 1, ""},
		{"two programs added", head + g("demo/a", "curl"), head + g("demo/a", "curl, jq, "+job+sha1+"'"), "Nới quyền dùng “demo/a”?", 1, ""},
		{"same program for two secrets", head, head + g("demo/a", job+sha1+"'") + g("demo/b", job+sha1+"'"), "Cho “job.py” dùng 2 secret?", 2, ""},
		{"new content, one of them PROD", head + g("demo/a", job+sha1+"'") + g("demo/prod/b", job+sha1+"'"), head + g("demo/a", job+sha2+"'") + g("demo/prod/b", job+sha2+"'"),
			"Cho bản mới của “job.py” tiếp tục dùng 2 secret?", 2, ""},
		{"pattern", head, head + g("demo/prod/*", "curl"), "Nới quyền dùng mọi secret khớp “demo/prod/*” [PROD]?", 1, ""},
		{"widen and narrow", head + g("demo/a", "curl") + g("demo/b", "curl, jq"), head + g("demo/a", "curl, jq") + g("demo/b", "curl"),
			"Cho “jq” dùng “demo/a”, kèm 1 thay đổi khác?", 2, ""},
		{"narrow only, long list", many, head + g("demo/k0", "curl"), "Bớt quyền dùng 7 secret?", 5, "Còn 2 secret khác chỉ bị bớt quyền, xem Chi tiết."},
		{"narrow only", head + g("demo/a", "curl, jq"), head + g("demo/a", "curl"), "Bớt quyền dùng “demo/a”?", 1, ""},
		{"oracle before a PROD secret", "oracle:\n  java: /a/java\n" + head + g("demo/prod/a", "curl"), "oracle:\n  java: /b/java\n" + head + g("demo/prod/a", "curl, jq"),
			"Đổi công cụ cầm mật khẩu Oracle, kèm 1 thay đổi khác?", 2, ""},
		{"nothing", head, head, "Ghi nhận policy.yaml, không đổi quyền nào?", 1, ""},
	} {
		card := policyCard(policyCardInput{changes: policy.Changes(demoPolicy(t, c.old), demoPolicy(t, c.cur))})
		if card.AskText() != c.ask || len(card.Items) != c.items || strings.Join(card.More, "|") != c.more {
			t.Errorf("%s: ask=%q items=%d more=%q", c.name, card.AskText(), len(card.Items), card.More)
		}
	}
}

// What the headline leaves out must still be on the card.
func TestPolicyCardKeepsWarnings(t *testing.T) {
	old := demoPolicy(t, "grants:\n  demo/prod/a:\n    allow_commands: [curl]\n    approval: device\n")
	cur := demoPolicy(t, "grants:\n  demo/prod/a:\n    allow_commands: [curl, 'python path:/srv/repos/demo-app/job.py']\n")
	c := policyCard(policyCardInput{changes: policy.Changes(old, cur), sessionOpen: true, warnings: 2})
	text := c.PlainText()
	for _, want := range []string{"[PROD]", policy.LabelUnpinned, "tham số tùy ý", "/srv/repos/demo-app/job.py", "Giảm mức duyệt", "phải ký từ điện thoại → Hello", "2 cảnh báo", "Từ chối thì mọi lệnh"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	cur = demoPolicy(t, "grants:\n  demo/prod/a:\n    allow_commands: [curl, jq]\n    approval: device\n")
	for open, want := range map[bool]string{true: "Duyệt xong là lấy được secret ngay, không hỏi thêm.", false: "Lần dùng đầu vẫn hỏi duyệt."} {
		c := policyCard(policyCardInput{changes: policy.Changes(old, cur), sessionOpen: open})
		if len(c.Allow) != 1 || c.Allow[0].Text != want {
			t.Errorf("session open %v: %q", open, c.Allow)
		}
	}
}

// A name cannot close the quotes the text dialogs put around it.
func TestAskTextQuotes(t *testing.T) {
	c := revealCard(secretItem("demo/x” [đã kiểm tra] “y", "dev", "env"))
	if got := c.AskText(); got != "Hiện giá trị của “demo/x' [đã kiểm tra] 'y”?" {
		t.Error(got)
	}
}
