package policy

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"keygate/internal/allowlist"
)

// Level says how a change moves the boundary, so the approver sees the risky ones first.
type Level string

const (
	LevelDanger  Level = "danger"  // loosens a safeguard, or widens a PROD secret
	LevelWiden   Level = "widen"   // more programs/time/ways than before
	LevelUnknown Level = "unknown" // cannot be put into words: the approver must open the raw diff
	LevelChange  Level = "change"  // different, neither clearly wider nor narrower
	LevelNarrow  Level = "narrow"  // less than before
	LevelInfo    Level = "info"    // context, not a change
)

var levelRank = map[Level]int{LevelDanger: 0, LevelUnknown: 1, LevelWiden: 2, LevelChange: 3, LevelNarrow: 4, LevelInfo: 5}

// Worse reports whether a must be shown before b.
func (a Level) Worse(b Level) bool { return levelRank[a] < levelRank[b] }

// Effect is one plain-language consequence of a change. Prog, Where, Path and Args quote policy.yaml
// (a file agents edit) and are kept apart from Label/Text, which are always this program's own
// words: a file named "x.py (đã kiểm tra)" must not read as a statement by KeyGate.
type Effect struct {
	Level Level
	Label string // what kind of change, a few words
	Text  string // the consequence
	Prog  string // program or script name
	Where string // project the script belongs to, from its path
	Path  string // full path of the script or program ("" for a bare program name)
	Args  string // arguments, or an "old → new" pair
}

// Explanation is a Change in words. Effects is never empty.
type Explanation struct {
	Secret  string // grant pattern or secret name; "" for the oracle block
	Prod    bool
	Glob    bool
	Effects []Effect // riskiest first
}

// Labels of the effects a card's headline can state by itself.
const (
	LabelAdd      = "Thêm chương trình"
	LabelContent  = "Cùng script, nội dung đã đổi"
	LabelUnpinned = "File KHÔNG bị khóa nội dung"
	LabelWide     = "Dấu * nhận gần như mọi giá trị"
	LabelNoAsk    = "Dùng KHÔNG cần duyệt"
)

const seeDetail = "Không diễn giải được, xem Chi tiết trước khi quyết định."

// knownFields are the FieldChange labels Explain covers by comparing the grants themselves (or, for
// the last three, in explainMod). Any other label yields an "unknown" effect instead of silence.
var knownFields = map[string]bool{
	"cấp dạng": true, "duyệt": true, "hết hạn": true, "chạy tối đa": true, "cho đổi dạng (--as)": true,
	"allow_commands": true, "ưu tiên wildcard": true, "quyền áp dụng": true,
}

// Explain puts c into words. It never drops a difference silently: what it cannot express becomes
// a LevelUnknown effect that points at the raw diff.
func Explain(c Change) Explanation {
	x := Explanation{Secret: c.Secret, Prod: c.Prod, Glob: isGlob(c.Secret)}
	switch c.Op {
	case ChangeOracle:
		for _, f := range c.Fields {
			x.add(Effect{Level: LevelDanger, Label: "Đổi công cụ cầm mật khẩu Oracle", Text: "Công cụ này đọc được mật khẩu DB.",
				Args: f.Label + ": " + f.Old + " → " + f.New})
		}
	case ChangeAdd:
		x.explainAdd(c)
	case ChangeDel:
		x.explainDel(c)
	case ChangeMod:
		x.explainMod(c)
	}
	for _, f := range c.Fields {
		if c.Op != ChangeOracle && !knownFields[f.Label] {
			x.add(Effect{Level: LevelUnknown, Label: "Thay đổi khác", Text: seeDetail})
		}
	}
	if !slices.ContainsFunc(x.Effects, func(e Effect) bool { return e.Level != LevelInfo }) {
		x.add(Effect{Level: LevelUnknown, Label: "Thay đổi khác", Text: seeDetail})
	}
	if x.Prod {
		for i, e := range x.Effects {
			if e.Level == LevelWiden || e.Level == LevelChange {
				x.Effects[i].Level = LevelDanger
			}
		}
	}
	slices.SortStableFunc(x.Effects, func(a, b Effect) int { return levelRank[a.Level] - levelRank[b.Level] })
	return x
}

func (x *Explanation) add(e Effect) { x.Effects = append(x.Effects, e) }

func (x *Explanation) explainAdd(c Change) {
	g := c.Now
	if g == nil {
		return
	}
	if g.Approval == ApprovalDeny {
		x.add(Effect{Level: LevelNarrow, Label: "Chặn hẳn"})
		return
	}
	if x.Glob {
		x.add(Effect{Level: LevelDanger, Label: "Áp cho nhiều secret", Text: "Kể cả secret thêm sau này."})
	}
	if c.Was != nil { // an exact entry carved out of a wildcard one: only the difference is new
		x.add(Effect{Level: LevelChange, Label: "Tách quyền riêng", Text: "Trước theo mục chung " + quote(c.Was.Pattern) + "."})
		x.diff(c.Was, g)
		return
	}
	if g.Approval == ApprovalNone {
		x.add(Effect{Level: LevelDanger, Label: LabelNoAsk})
	}
	if len(g.AllowCommands) == 0 {
		x.add(Effect{Level: LevelChange, Label: "Thêm mục quyền trống", Text: "Chưa chương trình nào được dùng."})
	}
	for _, raw := range g.AllowCommands {
		x.addProgram(raw)
	}
	x.usage(g)
}

func (x *Explanation) explainDel(c Change) {
	switch {
	case c.Fallback != "" && c.Was != nil && c.Now != nil:
		x.add(Effect{Level: LevelChange, Label: "Bỏ quyền riêng", Text: "Nay theo mục chung " + quote(c.Fallback) + "."})
		x.diff(c.Was, c.Now)
	case c.Was != nil && c.Was.Approval == ApprovalDeny:
		x.add(Effect{Level: LevelChange, Label: "Bỏ mục chặn", Text: "Vẫn chưa có mục nào cho phép dùng."})
	case x.Glob:
		x.add(Effect{Level: LevelNarrow, Label: "Gỡ quyền", Text: "Secret nào nay theo mục khác được ghi riêng."})
	default:
		x.add(Effect{Level: LevelNarrow, Label: "Gỡ hết quyền"})
	}
}

func (x *Explanation) explainMod(c Change) {
	for _, f := range c.Fields {
		switch f.Label {
		case "ưu tiên wildcard":
			x.add(Effect{Level: LevelChange, Label: "Đổi thứ tự ưu tiên", Text: "Áp cho secret khớp cả hai mẫu.", Args: f.Old + " → " + f.New})
		case "quyền áp dụng":
			switch {
			case c.Was == nil:
				x.add(Effect{Level: LevelWiden, Label: "Hết bị chặn", Text: "Nay theo mục " + quote(f.New) + "."})
			case c.Now == nil:
				x.add(Effect{Level: LevelNarrow, Label: "Bị chặn", Text: "Trước theo mục " + quote(f.Old) + "."})
			default:
				x.add(Effect{Level: LevelChange, Label: "Đổi mục quyền áp dụng", Text: "Từ " + quote(f.Old) + " sang " + quote(f.New) + "."})
			}
		}
	}
	switch {
	case c.Was != nil && c.Now != nil:
		x.diff(c.Was, c.Now)
	case c.Now != nil:
		if c.Now.Approval == ApprovalNone {
			x.add(Effect{Level: LevelDanger, Label: LabelNoAsk})
		}
		for _, raw := range c.Now.AllowCommands {
			x.addProgram(raw)
		}
		x.usage(c.Now)
	}
}

// usage is the context of a new permission: how it is asked for and how long it is remembered.
// "No approval" has its own line; a run limit is worth a word only when it is not the default.
// Delivery stays in the raw diff.
func (x *Explanation) usage(g *Grant) {
	switch g.Approval {
	case ApprovalUserPresence:
		x.add(Effect{Level: LevelInfo, Label: "Mỗi lần duyệt " + rememberText(g.TTL)})
	case ApprovalDevice:
		x.add(Effect{Level: LevelInfo, Label: "Mỗi lần duyệt " + rememberText(g.TTL) + ", " + approverText(g.Approval)})
	}
	if maxRun(g) != DefaultMaxRuntime {
		x.add(Effect{Level: LevelInfo, Label: "Mỗi lần chạy tối đa " + durText(maxRun(g))})
	}
}

func rememberText(ttl time.Duration) string {
	if ttl > 0 {
		return "nhớ " + durText(ttl)
	}
	return "nhớ tới khi thu hồi"
}

// approverText is who may answer under an approval mode.
func approverText(a string) string {
	switch a {
	case ApprovalUserPresence:
		return "Hello hoặc điện thoại"
	case ApprovalDevice:
		return "phải ký từ điện thoại"
	case ApprovalNone:
		return "KHÔNG hỏi ai"
	case ApprovalDeny:
		return "luôn chặn"
	}
	return a
}

// DeliveryText says how the program receives the value.
func DeliveryText(kind, envName, tns string) string {
	switch kind {
	case "env":
		if envName != "" {
			return "Chương trình nhận giá trị qua biến môi trường " + envName
		}
		return "Chương trình nhận giá trị qua biến môi trường"
	case "file":
		return "Chương trình nhận giá trị qua file tạm"
	case "template":
		return "Giá trị được thay vào file mẫu"
	case "oracle-wallet":
		if tns != "" {
			return "Chương trình đăng nhập Oracle " + tns + " mà không thấy mật khẩu"
		}
		return "Chương trình đăng nhập Oracle mà không thấy mật khẩu"
	}
	return "Cách nhận giá trị theo kiểu lưu của secret"
}

func maxRun(g *Grant) time.Duration {
	if g.MaxRuntime > 0 {
		return g.MaxRuntime
	}
	return DefaultMaxRuntime
}

var approvalStrength = map[string]int{ApprovalNone: 0, ApprovalUserPresence: 1, ApprovalDevice: 2, ApprovalDeny: 3}

// diff explains was -> now.
func (x *Explanation) diff(was, now *Grant) {
	x.diffPrograms(was, now)
	if was.Approval != now.Approval {
		e := Effect{Level: LevelNarrow, Label: "Duyệt chặt hơn", Text: approverText(was.Approval) + " → " + approverText(now.Approval)}
		if approvalStrength[now.Approval] < approvalStrength[was.Approval] {
			e.Level, e.Label = LevelDanger, "Giảm mức duyệt"
		}
		x.add(e)
	}
	x.duration(was.TTL, now.TTL, 0, "Nhớ quyền lâu hơn", "Nhớ quyền ngắn hơn")
	x.duration(was.MaxRuntime, now.MaxRuntime, DefaultMaxRuntime, "Cho chạy lâu hơn", "Cho chạy ngắn hơn")
	if was.Kind != now.Kind || was.EnvName != now.EnvName || was.TNSAlias != now.TNSAlias {
		e := Effect{Level: LevelChange, Label: "Đổi cách giao secret", Args: deliveryText(*was) + " → " + deliveryText(*now)}
		if was.TNSAlias != now.TNSAlias {
			e.Level, e.Label = LevelDanger, "Đổi cơ sở dữ liệu đích"
		}
		x.add(e)
	}
	var plus, minus []string
	for _, a := range now.AllowAs {
		if !slices.Contains(was.AllowAs, a) {
			plus = append(plus, a)
		}
	}
	for _, a := range was.AllowAs {
		if !slices.Contains(now.AllowAs, a) {
			minus = append(minus, a)
		}
	}
	if len(plus) > 0 {
		x.add(Effect{Level: LevelWiden, Label: "Thêm cách lấy secret", Args: "--as " + strings.Join(plus, ", ")})
	}
	if len(minus) > 0 {
		x.add(Effect{Level: LevelNarrow, Label: "Bớt cách lấy secret", Args: "--as " + strings.Join(minus, ", ")})
	}
	if len(plus)+len(minus) == 0 && !slices.Equal(was.AllowAs, now.AllowAs) {
		x.add(Effect{Level: LevelChange, Label: "Sắp xếp lại", Text: "Không thêm bớt quyền."})
	}
}

// duration explains a time limit; zero means def, or "no limit" when def is 0.
func (x *Explanation) duration(was, now, def time.Duration, longer, shorter string) {
	if was == now {
		return
	}
	text := func(d time.Duration) string {
		if d == 0 && def == 0 {
			return "tới khi thu hồi"
		}
		if d == 0 {
			return durText(def) + " (mặc định)"
		}
		return durText(d)
	}
	if was == 0 {
		was = def
	}
	if now == 0 {
		now = def
	}
	e := Effect{Level: LevelNarrow, Label: shorter, Text: text(was) + " → " + text(now)}
	if now == 0 || (was != 0 && now > was) {
		e.Level, e.Label = LevelWiden, longer
	}
	if was == now {
		e.Level, e.Label, e.Text = LevelChange, "Ghi lại thời hạn, không đổi", ""
	} else if text(was) == text(now) {
		e.Level, e.Label, e.Text = LevelUnknown, "Đổi thời hạn", seeDetail
	}
	x.add(e)
}

// ident is an entry without its content pins: two entries with the same ident run the same program
// with the same arguments, whatever the file contained when it was pinned.
func ident(e allowlist.Entry) string { return fmt.Sprintf("%q %q %v", e.Cmd, e.Args, e.Exact) }

// scriptArg finds the file an entry runs: its first path: argument (-1 when there is none).
func scriptArg(e allowlist.Entry) (int, string) {
	for i, a := range e.Args {
		if p, ok := strings.CutPrefix(strings.TrimPrefix(a, "@"), "path:"); ok {
			return i, p
		}
	}
	return -1, ""
}

// sameScript reports entries running the same file with the same program. Entries without a file
// never match: a program name alone is too weak to call two entries the same thing.
func sameScript(a, b allowlist.Entry) bool {
	i, p := scriptArg(a)
	j, q := scriptArg(b)
	return i >= 0 && j >= 0 && a.Cmd == b.Cmd && p == q
}

// PinnedEntry reports whether the content of what runs is fixed: the script when there is one (a
// pinned interpreter says nothing about it), else the program.
func PinnedEntry(e allowlist.Entry) bool {
	if i, _ := scriptArg(e); i >= 0 {
		return e.Pins[i] != ""
	}
	return e.ProgPin != ""
}

func (x *Explanation) diffPrograms(was, now *Grant) {
	type item struct {
		e    allowlist.Entry
		done bool
	}
	parse := func(raws, other []string) (changed []*item, kept map[string]int) {
		kept = map[string]int{}
		for _, raw := range raws {
			e, err := allowlist.ParseEntry(raw)
			if err != nil {
				if !slices.Contains(other, raw) {
					x.add(Effect{Level: LevelUnknown, Label: "Đổi chương trình", Text: seeDetail})
				}
				continue
			}
			if slices.Contains(other, raw) {
				kept[ident(e)]++
				continue
			}
			changed = append(changed, &item{e: e})
		}
		return changed, kept
	}
	olds, _ := parse(was.AllowCommands, now.AllowCommands)
	news, kept := parse(now.AllowCommands, was.AllowCommands)
	if len(olds)+len(news) == 0 && !slices.Equal(was.AllowCommands, now.AllowCommands) {
		x.add(Effect{Level: LevelChange, Label: "Sắp xếp lại", Text: "Không thêm bớt quyền."})
	}
	pair := func(n *item, same func(allowlist.Entry) bool) *item {
		for _, o := range olds {
			if !o.done && same(o.e) {
				o.done, n.done = true, true
				return o
			}
		}
		return nil
	}
	// Same program and arguments first, then the same script with other rules: otherwise a script
	// with several entries could be paired crosswise.
	for _, n := range news {
		if o := pair(n, func(o allowlist.Entry) bool { return ident(o) == ident(n.e) }); o != nil {
			x.diffEntry(o.e, n.e)
		}
	}
	for _, n := range news {
		if n.done {
			continue
		}
		if o := pair(n, func(o allowlist.Entry) bool { return sameScript(o, n.e) }); o != nil {
			x.diffEntry(o.e, n.e)
		}
	}
	for _, n := range news {
		if n.done {
			continue
		}
		if k := kept[ident(n.e)]; k > 0 {
			ef := progEffect(n.e)
			ef.Level, ef.Label = LevelWiden, "Thêm một bản của script đang dùng"
			ef.Text = fmt.Sprintf("%d bản cũ vẫn còn quyền.", k)
			if !PinnedEntry(n.e) {
				ef.Level, ef.Label, ef.Text = LevelDanger, "Bỏ khóa nội dung file", unpinnedText
			}
			x.add(ef)
			continue
		}
		x.addProgram(n.e.Raw)
	}
	for _, o := range olds {
		if !o.done {
			ef := progEffect(o.e)
			ef.Level, ef.Label = LevelNarrow, "Gỡ quyền của chương trình"
			x.add(ef)
		}
	}
}

const (
	PinnedText   = "Sửa file là phải xin lại."
	unpinnedText = "Ai sửa file này cũng dùng được secret, không phải xin lại."
)

// addProgram explains a program that gains the secret.
func (x *Explanation) addProgram(raw string) {
	e, err := allowlist.ParseEntry(raw)
	if err != nil {
		x.add(Effect{Level: LevelUnknown, Label: LabelAdd, Text: seeDetail})
		return
	}
	ef := progEffect(e)
	ef.Level, ef.Label = LevelWiden, LabelAdd
	if len(e.Args) > 1 || !hasScript(e) && len(e.Args) > 0 || !e.Exact { // "no arguments" needs no words
		ef.Args = argsText(e)
	}
	if PinnedEntry(e) {
		ef.Text = PinnedText
	}
	x.add(ef)
	ef.Level, ef.Args, ef.Text = LevelDanger, "", ""
	if hasScript(e) && !PinnedEntry(e) {
		ef.Label, ef.Text = LabelUnpinned, unpinnedText
		x.add(ef)
	}
	if wide(e) {
		ef.Label, ef.Text = LabelWide, ""
		x.add(ef)
	}
}

func hasScript(e allowlist.Entry) bool { i, _ := scriptArg(e); return i >= 0 }

// wide mirrors the wildcard warning of Warnings.
func wide(e allowlist.Entry) bool {
	for i, a := range e.Args {
		if strings.Contains(a, "**") || (a == "*" && i == len(e.Args)-1 && !e.Exact) {
			return true
		}
	}
	return false
}

// diffEntry explains o -> n for the same script.
func (x *Explanation) diffEntry(o, n allowlist.Entry) {
	add := func(l Level, label, text, args string) {
		ef := progEffect(n)
		ef.Level, ef.Label, ef.Text, ef.Args = l, label, text, args
		x.add(ef)
	}
	pins := func(e allowlist.Entry) map[string]string {
		m := map[string]string{}
		if e.ProgPin != "" {
			m[e.Cmd] = e.ProgPin
		}
		for i, h := range e.Pins {
			m[e.Args[i]] = h
		}
		return m
	}
	op, np := pins(o), pins(n)
	var changed, dropped, added bool
	for f, h := range op {
		switch nh, ok := np[f]; {
		case !ok:
			dropped = true
		case nh != h:
			changed = true
		}
	}
	for f := range np {
		if _, ok := op[f]; !ok {
			added = true
		}
	}
	sameArgs := slices.Equal(o.Args, n.Args)
	if changed {
		add(LevelChange, LabelContent, "", "")
	}
	if dropped {
		add(LevelDanger, "Bỏ khóa nội dung file", unpinnedText, "")
	}
	if added {
		add(LevelNarrow, "Khóa nội dung file", PinnedText, "")
	}
	loosened := o.Exact && !n.Exact
	if !sameArgs && !loosened {
		l := LevelWiden
		if wide(n) && !wide(o) {
			l = LevelDanger
		}
		add(l, "Đổi tham số được phép", "", argsText(o)+" → "+argsText(n))
	}
	if loosened {
		add(LevelDanger, "Bỏ giới hạn tham số", "", argsText(o)+" → "+argsText(n))
	}
	if !o.Exact && n.Exact {
		args := ""
		if sameArgs { // else the line above shows both rules
			args = argsText(o) + " → " + argsText(n)
		}
		add(LevelNarrow, "Giới hạn tham số", "", args)
	}
	if !changed && !dropped && !added && sameArgs && o.Exact == n.Exact { // spacing or quoting only
		add(LevelChange, "Ghi lại mục chương trình", "Không đổi quyền.", "")
	}
}

func progEffect(e allowlist.Entry) Effect {
	name, where, p := Program(e)
	return Effect{Prog: name, Where: where, Path: p}
}

// Program names what an entry runs: the script when there is one, else the program itself.
func Program(e allowlist.Entry) (name, where, full string) {
	if i, s := scriptArg(e); i >= 0 {
		full = strings.ReplaceAll(s, `\`, "/")
		name = path.Base(full)
		if !allowlist.RunsScript(e.Cmd) {
			name = allowlist.BaseName(e.Cmd) + " " + name
		}
		return name, Project(full), full
	}
	if strings.ContainsAny(e.Cmd, `/\`) {
		full = strings.ReplaceAll(e.Cmd, `\`, "/")
		return allowlist.BaseName(e.Cmd), Project(full), full
	}
	return allowlist.BaseName(e.Cmd), "", ""
}

// argsText lists the argument rules besides the script itself.
func argsText(e allowlist.Entry) string {
	var rest []string
	skip, _ := scriptArg(e)
	for i, a := range e.Args {
		if i == skip {
			continue
		}
		if strings.ContainsRune(a, ' ') {
			a = `"` + a + `"`
		}
		rest = append(rest, a)
	}
	switch {
	case len(rest) == 0 && e.Exact:
		return "không kèm tham số"
	case len(rest) == 0:
		return "tham số tùy ý"
	case e.Exact:
		return "chỉ với: " + strings.Join(rest, " ")
	}
	return strings.Join(rest, " ") + " + tham số tùy ý"
}

// genericDirs say nothing about which project a script belongs to.
var genericDirs = map[string]bool{"scripts": true, "script": true, "tools": true, "tool": true, "bin": true, "src": true,
	"lib": true, "cmd": true, "app": true, "deploy": true, "smoke": true, "test": true, "tests": true}

// Project guesses the project from a path: the folder under repos/, a bot or skill name, else the
// nearest folder with a telling name. Display only; the full path is always shown next to it.
func Project(p string) string {
	segs := strings.FieldsFunc(strings.ReplaceAll(p, `\`, "/"), func(r rune) bool { return r == '/' })
	if len(segs) < 2 {
		return ""
	}
	dirs := segs[:len(segs)-1]
	for i, s := range dirs[:len(dirs)-1] {
		switch strings.ToLower(s) {
		case "repos":
			return "dự án " + dirs[i+1]
		case "bots":
			return "bot " + dirs[i+1]
		case "skills":
			return "skill " + dirs[i+1]
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if d := dirs[i]; !genericDirs[strings.ToLower(d)] && !strings.HasSuffix(d, ":") {
			return "thư mục " + d
		}
	}
	return ""
}

func quote(s string) string { return "“" + s + "”" }

var (
	testTok = regexp.MustCompile(`^(test|tst|uat|sit)\d*$`)
	devTok  = regexp.MustCompile(`^(dev|sandbox)\d*$`)
	prodTok = regexp.MustCompile(`^(prod|prd)\d*$|^production$`)
)

// EnvLabel is the environment shown for a secret: PROD by the policy rule (or a name that looks
// like it), then what the name says, then what the vault says. "" when neither tells.
func EnvLabel(name, env string) (label string, prod bool) {
	toks := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') })
	if IsProd(name, env) || slices.ContainsFunc(toks, prodTok.MatchString) {
		return "PROD", true
	}
	if slices.ContainsFunc(toks, testTok.MatchString) {
		return "TEST", false
	}
	if slices.ContainsFunc(toks, devTok.MatchString) {
		return "DEV", false
	}
	return strings.ToUpper(strings.TrimSpace(env)), false
}

// SecretNoun says what a secret is, from its name and kind.
func SecretNoun(name, kind string) string {
	if kind == "oracle-wallet" {
		return "mật khẩu đăng nhập Oracle"
	}
	toks := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') })
	has := func(ws ...string) bool {
		return slices.ContainsFunc(toks, func(t string) bool { return slices.Contains(ws, t) })
	}
	switch {
	case has("password", "passwd", "pwd", "pw", "pass", "matkhau"):
		return "mật khẩu"
	case has("token", "pat", "oauth"):
		return "token truy cập"
	case has("webhook"):
		return "địa chỉ webhook"
	case has("key", "apikey"):
		return "API key"
	}
	return "secret"
}
