package policy

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	hashA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	job   = "python path:/srv/repos/demo/tools/job.py "
)

// pinnable is an interpreter path this system calls absolute, as a content pin requires.
var pinnable = map[bool]string{true: "D:/py/python.exe", false: "/opt/py/python"}[runtime.GOOS == "windows"]

func onePolicy(t *testing.T, name, fields string, cmds ...string) *Policy {
	t.Helper()
	var q []string
	for _, c := range cmds {
		q = append(q, "'"+c+"'")
	}
	return parseDiffPolicy(t, "grants:\n  "+name+":\n    kind: env\n    env_name: DEMO_KEY\n    allow_commands: ["+strings.Join(q, ", ")+"]\n"+fields)
}

func hasEffect(x Explanation, l Level, label, text string) bool {
	for _, e := range x.Effects {
		if e.Level == l && e.Label == label && strings.Contains(e.Text+" | "+e.Args, text) {
			return true
		}
	}
	return false
}

func TestExplain(t *testing.T) {
	const s = "demo/api-key"
	type want struct {
		level       Level
		label, text string
	}
	cases := []struct {
		name     string
		old, cur *Policy
		want     []want
		not      []string // labels that must not appear
	}{
		{"new script", onePolicy(t, s, "", "curl"), onePolicy(t, s, "", "curl", job+hashA+" !exact"),
			[]want{{LevelWiden, "Thêm chương trình", "Sửa file là phải xin lại"}, {LevelWiden, LabelAdd, " | "}}, nil},
		{"new script without a pin", onePolicy(t, s, "", "curl"), onePolicy(t, s, "", "curl", job),
			[]want{{LevelDanger, LabelUnpinned, "Ai sửa file"}, {LevelWiden, LabelAdd, "tham số tùy ý"}}, nil},
		{"new script, only the interpreter pinned", onePolicy(t, s, "", "curl"), onePolicy(t, s, "", "curl", pinnable+" "+hashA+" path:/srv/repos/demo/job.py"),
			[]want{{LevelDanger, LabelUnpinned, "Ai sửa file"}, {LevelWiden, LabelAdd, "tham số tùy ý"}}, nil},
		{"same script, new content", onePolicy(t, s, "", job+hashA+" !exact"), onePolicy(t, s, "", job+hashB+" !exact"),
			[]want{{LevelChange, "Cùng script, nội dung đã đổi", ""}}, []string{"Thêm chương trình", "Gỡ quyền của chương trình"}},
		{"another version kept alongside", onePolicy(t, s, "", job+hashA), onePolicy(t, s, "", job+hashA, job+hashB),
			[]want{{LevelWiden, "Thêm một bản của script đang dùng", "1 bản cũ"}}, []string{"Thêm chương trình"}},
		{"an unpinned version alongside a pinned one", onePolicy(t, s, "", job+hashA), onePolicy(t, s, "", job+hashA, job),
			[]want{{LevelDanger, "Bỏ khóa nội dung file", "Ai sửa file"}}, nil},
		{"pin dropped", onePolicy(t, s, "", job+hashA), onePolicy(t, s, "", job),
			[]want{{LevelDanger, "Bỏ khóa nội dung file", "Ai sửa file"}}, []string{"Thêm chương trình"}},
		{"pin added", onePolicy(t, s, "", job), onePolicy(t, s, "", job+hashA), []want{{LevelNarrow, "Khóa nội dung file", ""}}, nil},
		{"exact dropped and content changed", onePolicy(t, s, "", job+hashA+" !exact"), onePolicy(t, s, "", job+hashB),
			[]want{{LevelDanger, "Bỏ giới hạn tham số", ""}, {LevelChange, "Cùng script, nội dung đã đổi", ""}}, nil},
		{"exact added", onePolicy(t, s, "", job+hashA), onePolicy(t, s, "", job+hashA+" !exact"), []want{{LevelNarrow, "Giới hạn tham số", ""}}, nil},
		{"arguments changed", onePolicy(t, s, "", job+hashA+" --env test !exact"), onePolicy(t, s, "", job+hashA+" --env live !exact"),
			[]want{{LevelWiden, "Đổi tham số được phép", "chỉ với: --env test → chỉ với: --env live"}}, nil},
		{"program removed", onePolicy(t, s, "", "curl", job+hashA), onePolicy(t, s, "", "curl"), []want{{LevelNarrow, "Gỡ quyền của chương trình", ""}}, nil},
		{"approval lowered to none", onePolicy(t, s, "    approval: user-presence\n", job+hashA), onePolicy(t, s, "    approval: none\n", job+hashA),
			[]want{{LevelDanger, "Giảm mức duyệt", "KHÔNG hỏi ai"}}, nil},
		{"approval device to hello", onePolicy(t, s, "    approval: device\n", "curl"), onePolicy(t, s, "", "curl"), []want{{LevelDanger, "Giảm mức duyệt", ""}}, nil},
		{"approval raised", onePolicy(t, s, "", "curl"), onePolicy(t, s, "    approval: device\n", "curl"), []want{{LevelNarrow, "Duyệt chặt hơn", ""}}, nil},
		{"ttl longer", onePolicy(t, s, "    ttl: 30m\n", "curl"), onePolicy(t, s, "    ttl: 8h\n", "curl"), []want{{LevelWiden, "Nhớ quyền lâu hơn", "30 phút → 8 giờ"}}, nil},
		{"ttl removed", onePolicy(t, s, "    ttl: 30m\n", "curl"), onePolicy(t, s, "", "curl"), []want{{LevelWiden, "Nhớ quyền lâu hơn", "30 phút → tới khi thu hồi"}}, nil},
		{"ttl added", onePolicy(t, s, "", "curl"), onePolicy(t, s, "    ttl: 30m\n", "curl"), []want{{LevelNarrow, "Nhớ quyền ngắn hơn", "tới khi thu hồi → 30 phút"}}, nil},
		{"max_runtime longer than the default", onePolicy(t, s, "", "curl"), onePolicy(t, s, "    max_runtime: 2h\n", "curl"), []want{{LevelWiden, "Cho chạy lâu hơn", "30 phút → 2 giờ"}}, nil},
		{"max_runtime removed", onePolicy(t, s, "    max_runtime: 2h\n", "curl"), onePolicy(t, s, "", "curl"), []want{{LevelNarrow, "Cho chạy ngắn hơn", "2 giờ → 30 phút"}}, nil},
		{"allow_as added", onePolicy(t, s, "", "curl"), onePolicy(t, s, "    allow_as: [file]\n", "curl"), []want{{LevelWiden, "Thêm cách lấy secret", "file"}}, nil},
		{"reorder", onePolicy(t, s, "", "curl", "jq"), onePolicy(t, s, "", "jq", "curl"), []want{{LevelChange, "Sắp xếp lại", ""}}, nil},
		{"secret removed", onePolicy(t, s, "", "curl"), &Policy{}, []want{{LevelNarrow, "Gỡ hết quyền", ""}}, nil},
		{"secret added", &Policy{}, onePolicy(t, s, "    ttl: 8h\n", job+hashA),
			[]want{{LevelWiden, "Thêm chương trình", "Sửa file là phải xin lại"}, {LevelInfo, "Mỗi lần duyệt nhớ 8 giờ", ""}}, nil},
		{"secret added, asks nobody", &Policy{}, onePolicy(t, s, "    approval: none\n", job+hashA), []want{{LevelDanger, "Dùng KHÔNG cần duyệt", ""}}, nil},
		{"wildcard added", &Policy{}, onePolicy(t, "demo/*", "", "curl"), []want{{LevelDanger, "Áp cho nhiều secret", ""}}, nil},
		{"PROD widened", onePolicy(t, "demo/prod/pw", "", job+hashA), onePolicy(t, "demo/prod/pw", "    ttl: 8h\n", job+hashB),
			[]want{{LevelDanger, "Cùng script, nội dung đã đổi", ""}, {LevelNarrow, "Nhớ quyền ngắn hơn", ""}}, nil},
		{"no trusted previous policy", nil, onePolicy(t, s, "", job+hashA), []want{{LevelWiden, "Thêm chương trình", "Sửa file"}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cs := Changes(c.old, c.cur)
			if len(cs) != 1 {
				t.Fatalf("changes: %+v", cs)
			}
			x := Explain(cs[0])
			for _, w := range c.want {
				if !hasEffect(x, w.level, w.label, w.text) {
					t.Errorf("missing %+v in %+v", w, x.Effects)
				}
			}
			for _, e := range x.Effects {
				for _, n := range c.not {
					if e.Label == n {
						t.Errorf("unexpected %+v", e)
					}
				}
			}
			for i := 1; i < len(x.Effects); i++ {
				if x.Effects[i].Level.Worse(x.Effects[i-1].Level) {
					t.Errorf("not riskiest first: %+v", x.Effects)
				}
			}
		})
	}
}

// Exact entry carved out of a wildcard, removed again, and a wildcard that starts to govern a
// blocked secret: "before" is the grant that really applied.
func TestExplainWildcardFallback(t *testing.T) {
	wild := parseDiffPolicy(t, "grants:\n  demo/*:\n    allow_commands: [curl]\n    ttl: 30m\n")
	both := parseDiffPolicy(t, "grants:\n  demo/*:\n    allow_commands: [curl]\n    ttl: 30m\n  demo/key:\n    allow_commands: [curl]\n    ttl: 8h\n")
	x := Explain(Changes(wild, both)[0])
	if !hasEffect(x, LevelChange, "Tách quyền riêng", "demo/*") || !hasEffect(x, LevelWiden, "Nhớ quyền lâu hơn", "30 phút → 8 giờ") {
		t.Fatalf("carved out: %+v", x)
	}
	x = Explain(Changes(both, wild)[0])
	if !hasEffect(x, LevelChange, "Bỏ quyền riêng", "demo/*") || !hasEffect(x, LevelNarrow, "Nhớ quyền ngắn hơn", "8 giờ → 30 phút") {
		t.Fatalf("fallback: %+v", x)
	}
	deny := parseDiffPolicy(t, "grants:\n  demo/a*:\n    approval: deny\n  demo/*:\n    allow_commands: [curl]\n")
	for _, c := range Changes(deny, wild, SecretRef{Name: "demo/abc"}) {
		if c.Secret == "demo/abc" {
			if x := Explain(c); !hasEffect(x, LevelWiden, "Hết bị chặn", "demo/*") {
				t.Fatalf("unblocked: %+v", x)
			}
			return
		}
	}
	t.Fatal("no change for demo/abc")
}

func TestExplainOracle(t *testing.T) {
	old := parseDiffPolicy(t, "oracle:\n  java: /opt/a/java\ngrants:\n  demo/x:\n    allow_commands: [curl]\n")
	cur := parseDiffPolicy(t, "oracle:\n  java: /opt/b/java\ngrants:\n  demo/x:\n    allow_commands: [curl]\n")
	if x := Explain(Changes(old, cur)[0]); !hasEffect(x, LevelDanger, "Đổi công cụ cầm mật khẩu Oracle", "/opt/a/java → /opt/b/java") {
		t.Fatalf("%+v", x)
	}
}

// What cannot be put into words must say so.
func TestExplainUnknown(t *testing.T) {
	g := func(cmd string) *Policy {
		return &Policy{Grants: []Grant{{Pattern: "demo/x", Approval: ApprovalUserPresence, AllowCommands: []string{cmd}}}}
	}
	for name, c := range map[string]Change{
		"unparsable entry":  Changes(g("curl"), g(`curl "open`))[0],
		"unknown field":     {Op: ChangeMod, Secret: "demo/x", Fields: []FieldChange{{"trường mới", "a", "b"}}},
		"empty change":      {Op: ChangeMod, Secret: "demo/x"},
		"unknown operation": {Op: "rename", Secret: "demo/x"},
		"rounded duration": Changes(&Policy{Grants: []Grant{{Pattern: "demo/x", TTL: time.Hour}}},
			&Policy{Grants: []Grant{{Pattern: "demo/x", TTL: time.Hour + time.Millisecond}}})[0],
	} {
		x := Explain(c)
		found := false
		for _, e := range x.Effects {
			found = found || e.Level == LevelUnknown && strings.Contains(e.Text, "xem Chi tiết")
		}
		if !found {
			t.Errorf("%s: %+v", name, x)
		}
	}
}

// A setting added to Grant later must reach the card, at least as "không diễn giải được".
func TestEveryGrantFieldChangeIsExplained(t *testing.T) {
	base := Grant{Pattern: "demo/x", Kind: "env", EnvName: "X", TNSAlias: "A", AllowCommands: []string{"curl"},
		Approval: ApprovalUserPresence, TTL: time.Hour, MaxRuntime: time.Minute, AllowAs: []string{"file"}}
	gt := reflect.TypeOf(base)
	for i := range gt.NumField() {
		name := gt.Field(i).Name
		if name == "Pattern" || name == "Entries" {
			continue
		}
		mod := base
		f := reflect.ValueOf(&mod).Elem().Field(i)
		switch f.Kind() {
		case reflect.String:
			f.SetString(f.String() + "x")
		case reflect.Int64:
			f.SetInt(f.Int() * 2)
		case reflect.Slice:
			f.Set(reflect.Append(reflect.ValueOf(slicesClone(f.Interface().([]string))), reflect.ValueOf("wallet")))
		}
		x := Explain(Changes(&Policy{Grants: []Grant{base}}, &Policy{Grants: []Grant{mod}})[0])
		ok := false
		for _, e := range x.Effects {
			ok = ok || e.Level != LevelInfo
		}
		if !ok {
			t.Errorf("change of %s not explained: %+v", name, x)
		}
	}
}

func TestProgramAndEnv(t *testing.T) {
	for p, want := range map[string]string{
		"D:/repos/demo-app/tools/job.py":         "dự án demo-app",
		"C:/Users/u/.orca/bots/helper/scripts/x": "bot helper",
		"C:/Users/u/.agent/skills/mail/send.py":  "skill mail",
		"/opt/reports/bin/run.sh":                "thư mục reports",
		"job.py":                                 "",
	} {
		if got := Project(p); got != want {
			t.Errorf("Project(%q)=%q, want %q", p, got, want)
		}
	}
	for _, c := range []struct {
		name, env, want string
		prod            bool
	}{
		{"erp/test1/pw", "dev", "TEST", false}, {"erp/prod/pw", "dev", "PROD", true}, {"erp/prod2/pw", "test", "PROD", true},
		{"erp/pw", "prod", "PROD", true}, {"mail/token", "dev", "DEV", false}, {"mail/token", "", "", false}, {"latest/pw", "", "", false},
	} {
		if l, p := EnvLabel(c.name, c.env); l != c.want || p != c.prod {
			t.Errorf("EnvLabel(%q,%q)=%q,%v", c.name, c.env, l, p)
		}
	}
	if s := fmt.Sprint(SecretNoun("a/api-key", "env"), "|", SecretNoun("a/db-password", ""), "|", SecretNoun("a/b", "oracle-wallet"), "|", SecretNoun("a/monkey", "")); s != "API key|mật khẩu|mật khẩu đăng nhập Oracle|secret" {
		t.Error(s)
	}
}
