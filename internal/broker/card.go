package broker

// The approval card (approve.Card): what a human reads before deciding. Every Label, Text, Allow,
// Deny, More and unquoted Ask span is a fixed string of this program plus counts and durations;
// anything an agent can influence goes only into quoted spans, Name, Prog, Where, Path, Args and Claim.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"keygate/internal/allowlist"
	"keygate/internal/approve"
	"keygate/internal/broker/wire"
	"keygate/internal/execwrap"
	"keygate/internal/kcrypto"
	"keygate/internal/policy"
)

// maxCardJSON caps Pending.Card; lines are dropped (and counted in More) to stay under it.
const maxCardJSON = 16 << 10

type callerKey struct{}

// withCaller remembers what the client says about itself, for the card's Claim.
func withCaller(ctx context.Context, c *wire.Caller) context.Context {
	if c == nil {
		return ctx
	}
	return context.WithValue(ctx, callerKey{}, c)
}

func cardOf(ask []approve.Span, items ...approve.CardItem) *approve.Card {
	return &approve.Card{Ask: ask, Items: items}
}

// ask builds a headline: strings are KeyGate's own words, spans are names or counts.
func ask(parts ...any) []approve.Span {
	var out []approve.Span
	for _, p := range parts {
		switch p := p.(type) {
		case string:
			out = append(out, approve.Span{Text: p})
		case approve.Span:
			out = append(out, p)
		}
	}
	return out
}

func quotedSpan(s string) approve.Span { return approve.Span{Text: s, Quoted: true} }

// secretsSpans names the only item (and marks it as stated by the headline), or counts them.
func secretsSpans(items []approve.CardItem) (words string, span approve.Span) {
	if len(items) != 1 {
		return "", approve.Span{Text: strconv.Itoa(len(items)) + " secret"}
	}
	it := &items[0]
	it.Asked = true
	if it.Glob {
		words = "mọi secret khớp "
	}
	return words, approve.Span{Text: it.Name, Quoted: true, Prod: it.Prod}
}

// askedLine is a line whose label the headline already says.
func askedLine(level policy.Level, label string) approve.CardLine {
	l := cardLine(level, label, "")
	l.Asked = true
	return l
}

func leadsTo(s string) []approve.CardNote {
	return []approve.CardNote{{Kind: approve.KindLeads, Text: s}}
}

func cardLine(level policy.Level, label, text string) approve.CardLine {
	return approve.CardLine{Level: string(level), Label: label, Text: text}
}

func sortLines(ls []approve.CardLine) {
	slices.SortStableFunc(ls, func(a, b approve.CardLine) int {
		switch la, lb := policy.Level(a.Level), policy.Level(b.Level); {
		case la.Worse(lb):
			return -1
		case lb.Worse(la):
			return 1
		}
		return 0
	})
}

// secretItem labels a secret from its name, env and kind.
func secretItem(name, env, kind string, lines ...approve.CardLine) approve.CardItem {
	label, prod := policy.EnvLabel(name, env)
	return approve.CardItem{Noun: policy.SecretNoun(name, kind), Name: name, Env: label, Prod: prod || policy.IsProd(name, env), Lines: lines}
}

// durationVN writes a duration as "8 giờ", "1 giờ 30 phút", "45 giây".
func durationVN(d time.Duration) string {
	var p []string
	if h := int(d / time.Hour); h > 0 {
		p = append(p, fmt.Sprintf("%d giờ", h))
	}
	if m := int(d % time.Hour / time.Minute); m > 0 {
		p = append(p, fmt.Sprintf("%d phút", m))
	}
	if s := int(d % time.Minute / time.Second); s > 0 || len(p) == 0 {
		p = append(p, fmt.Sprintf("%d giây", s))
	}
	return strings.Join(p, " ")
}

// ttlVN is how long a grant is remembered; zero means until revoked.
func ttlVN(d time.Duration) string {
	if d <= 0 {
		return "tới khi thu hồi"
	}
	return durationVN(d)
}

// ---- cards per operation ----

func unlockCard(opensSession bool) *approve.Card {
	if opensSession { // start-up and `kg session start`: this one approval also opens the work session
		return cardOf(ask("Mở khóa vault và mở phiên làm việc?"), sessionItem())
	}
	c := cardOf(ask("Mở khóa vault?"))
	c.Allow = leadsTo("Quyền đã nhớ chạy ngay, quyền mới vẫn hỏi.")
	return c
}

func sessionCard() *approve.Card { return cardOf(ask("Mở phiên làm việc?"), sessionItem()) }

const sessionReach = "Mọi chương trình trong policy lấy được secret của mình, kể cả PROD"

// sessionItem has no name: the headline already says what is opened.
func sessionItem() approve.CardItem {
	return approve.CardItem{Lines: []approve.CardLine{cardLine(policy.LevelDanger, sessionReach, ""),
		{Level: string(policy.LevelInfo), Text: "Không hỏi nữa tới khi bấm Kết thúc phiên hoặc Khóa.", Kind: approve.KindLeads}}}
}

func setFileCard(item approve.CardItem, file string) *approve.Card {
	l := askedLine(policy.LevelChange, "Đọc giá trị từ file")
	l.Path = file
	item.Lines, item.Asked = []approve.CardLine{l}, true
	return cardOf(ask("Lưu giá trị trong file vào ", approve.Span{Text: item.Name, Quoted: true, Prod: item.Prod}, "?"), item)
}

func overwriteCard(item approve.CardItem) *approve.Card {
	item.Lines, item.Asked = []approve.CardLine{cardLine(policy.LevelDanger, "Mất giá trị đang dùng", "")}, true
	return cardOf(ask("Ghi đè ", approve.Span{Text: item.Name, Quoted: true, Prod: item.Prod}, "?"), item)
}

func revealCard(item approve.CardItem) *approve.Card {
	item.Lines, item.Asked = []approve.CardLine{cardLine(policy.LevelDanger, "Ai nhìn màn hình laptop đều đọc được", "")}, true
	c := cardOf(ask("Hiện giá trị của ", approve.Span{Text: item.Name, Quoted: true, Prod: item.Prod}, "?"), item)
	c.Allow = leadsTo("Giá trị không gửi cho agent.")
	return c
}

// nameList joins names for Args, saying how many did not fit.
func nameList(names []string) string {
	var b strings.Builder
	n := 0
	for i, s := range names {
		n += utf8.RuneCountInString(s) + 2
		if n > approve.MaxPrompt-30 && i > 0 {
			fmt.Fprintf(&b, " và %d tên khác", len(names)-i)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(s)
	}
	return b.String()
}

// importCard: file is the dotenv file or the gitleaks report.
func importCard(names []string, file string, overwrites int, rewrite, gitleaks, prod bool) *approve.Card {
	in := askedLine(policy.LevelChange, "Nhập vào vault")
	in.Args, in.Path = nameList(names), file
	item := approve.CardItem{Prod: prod, Asked: true, Lines: []approve.CardLine{in}}
	if overwrites > 0 {
		item.Lines = append(item.Lines, cardLine(policy.LevelDanger, fmt.Sprintf("Ghi đè %d tên đã có", overwrites), ""))
	}
	if rewrite {
		label := "Thay giá trị trong file bằng tham chiếu"
		if gitleaks {
			label = "Thay giá trị trong các file mà báo cáo gitleaks chỉ ra bằng tham chiếu"
		}
		item.Lines = append(item.Lines, cardLine(policy.LevelDanger, label, ""))
	}
	sortLines(item.Lines)
	return cardOf(ask("Nhập ", approve.Span{Text: strconv.Itoa(len(names)) + " secret", Prod: prod}, " từ file?"), item)
}

// compareCard: n is how many vault secrets will be decrypted.
func compareCard(file string, n int, prod bool) *approve.Card {
	l := askedLine(policy.LevelChange, "So sánh")
	l.Path = file
	c := cardOf(ask("So file với ", approve.Span{Text: strconv.Itoa(n) + " secret", Prod: prod}, " trong vault?"),
		approve.CardItem{Prod: prod, Asked: true, Lines: []approve.CardLine{l}})
	c.Allow = leadsTo("Chỉ trả giống hay khác, không trả giá trị.")
	return c
}

const maxDeleteItems = 12

func deleteCard(items []approve.CardItem) *approve.Card {
	for i := range items {
		items[i].Lines = []approve.CardLine{askedLine(policy.LevelDanger, "Xóa")}
	}
	_, what := secretsSpans(items)
	rest := 0
	if n := len(items); n > maxDeleteItems {
		items, rest = items[:maxDeleteItems], n-maxDeleteItems
	}
	c := cardOf(ask("Xóa ", what, "?"), items...)
	c.Allow = leadsTo("Xóa trên mọi máy, chương trình đang dùng sẽ lỗi.")
	if rest > 0 {
		c.More = append(c.More, fmt.Sprintf("Còn %d secret khác cũng bị xóa, xem Chi tiết.", rest))
	}
	c.More = append(c.More, "Thiết bị đã ghép và khóa giấy vẫn đọc được giá trị cũ; đổi mật khẩu/token thật nếu có thể đã lộ.")
	return c
}

func resolveCard(item approve.CardItem, keep string) *approve.Card {
	l := cardLine(policy.LevelChange, "Bản được giữ", "")
	l.Args = keep
	item.Lines, item.Asked = []approve.CardLine{l}, true
	c := cardOf(ask("Giữ một bản của ", approve.Span{Text: item.Name, Quoted: true, Prod: item.Prod}, ", bỏ các bản khác?"), item)
	c.Deny = "Từ chối thì secret này vẫn bị chặn."
	return c
}

func sameCard(items []approve.CardItem) *approve.Card {
	for i := range items {
		items[i].Lines = []approve.CardLine{askedLine(policy.LevelChange, "So sánh")}
	}
	c := cardOf(ask(fmt.Sprintf("So giá trị của %d secret?", len(items))), items...)
	c.Allow = leadsTo("Chỉ trả giống hay khác tên đầu, không trả giá trị.")
	return c
}

// copyCard: items are the destinations, srcs their sources in the same order.
func copyCard(items []approve.CardItem, srcs []string) *approve.Card {
	if len(items) == 1 {
		it := &items[0]
		it.Lines, it.Asked = []approve.CardLine{askedLine(policy.LevelWiden, "Tạo bản sao")}, true
		return cardOf(ask("Sao chép ", quotedSpan(srcs[0]), " thành ", approve.Span{Text: it.Name, Quoted: true, Prod: it.Prod}, "?"), items...)
	}
	for i := range items {
		l := cardLine(policy.LevelWiden, "Sao chép từ", "")
		l.Args = srcs[i]
		items[i].Lines = []approve.CardLine{l}
	}
	return cardOf(ask(fmt.Sprintf("Sao chép %d secret?", len(items))), items...)
}

func deviceRevokeCard(dev, label string, holdsKeys bool) *approve.Card {
	l := askedLine(policy.LevelChange, "Thu hồi")
	l.Args = dev
	c := cardOf(ask("Thu hồi thiết bị ", quotedSpan(label), "?"), approve.CardItem{Name: label, Asked: true, Lines: []approve.CardLine{l}})
	if holdsKeys {
		c.Allow = leadsTo("Cần thêm khóa chủ, mọi secret được mã hóa lại bằng khóa mới.")
	}
	return c
}

// ---- grant ----

const grantBindLabel = "kg/v1/grant-bind\x00"

// scriptIndex is the first path: argument of an entry (-1 when it runs no file).
func scriptIndex(e allowlist.Entry) int {
	return slices.IndexFunc(e.Args, func(a string) bool { return strings.HasPrefix(strings.TrimPrefix(a, "@"), "path:") })
}

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?[") }

// grantCard describes the grants of names[idx] and returns the hash of exactly the terms it shows,
// so a late decision never applies to a permission with another lifetime, pattern or delivery.
func (b *Broker) grantCard(s *session, zs []*authz, names []string, idx []int, rq authReq) (*approve.Card, string, error) {
	// What really runs is the first secret's match, whichever secrets still need approval.
	run := zs[0].match
	cargs := run.Argv[len(run.Argv)-(len(rq.argv)-1):]
	shown := run.Entry
	rest := cargs
	if i := scriptIndex(run.Entry); i >= 0 && i < len(cargs) {
		rest = slices.Concat(cargs[:i], cargs[i+1:])
		if pat := run.Entry.Args[i]; hasWildcard(pat) {
			at := ""
			if strings.HasPrefix(pat, "@") {
				at = "@"
			}
			shown.Args = slices.Clone(shown.Args)
			shown.Args[i] = at + "path:" + strings.TrimPrefix(cargs[i], "@")
		}
	}
	prog := askedLine(policy.LevelWiden, "Chương trình nhận secret")
	prog.Prog, prog.Where, prog.Path = policy.Program(shown)
	if len(rest) > 0 {
		prog.Args = argsText(rest)
	}

	enc := kcrypto.NewEnc(grantBindLabel)
	only := uint64(0)
	if rq.grantOnly {
		only = 1
	}
	enc.U64(only).U64(uint64(len(idx)))
	card := &approve.Card{}
	unpinned := false // said once: every secret goes to the same file
	sameCommand := true
	var delivery []approve.CardFact
	var minTTL, maxTTL time.Duration // 0 = never expires, the longest
	for n, i := range idx {
		z, name := zs[i], names[i]
		g, entry := z.g, z.match.Entry
		p, _, err := s.st.Get(z.info.Item)
		if err != nil {
			return nil, "", err
		}
		kind, envName, tns := z.kind, p.EnvName, p.TNS
		if g.EnvName != "" {
			envName = g.EnvName
		}
		if g.TNSAlias != "" {
			tns = g.TNSAlias
		}
		if envName == "" {
			envName = "KG_" + execwrap.EnvVarName(name)
		}
		if rq.resolve {
			kind = "template"
		}
		maxRun := g.MaxRuntime
		if maxRun == 0 {
			maxRun = policy.DefaultMaxRuntime
		}
		enc.LPS(name).LPS(z.info.Env).LPS(entry.Raw).LPS(z.match.Path).LPS(z.dir).LPS(g.Approval).
			U64(uint64(g.TTL)).U64(uint64(g.MaxRuntime)).LPS(kind).LPS(envName).LPS(tns)

		item := secretItem(name, z.info.Env, z.kind)
		first := prog
		if n > 0 {
			first = askedLine(policy.LevelWiden, "Cùng chương trình ở trên")
		}
		if item.Prod {
			first.Level = string(policy.LevelDanger)
		}
		item.Lines = []approve.CardLine{first}
		if scriptIndex(entry) >= 0 && !policy.PinnedEntry(entry) && !unpinned {
			unpinned = true
			l := cardLine(policy.LevelDanger, policy.LabelUnpinned, "Ai sửa file này cũng dùng được secret, không phải xin lại.")
			l.Prog, l.Path = prog.Prog, prog.Path
			item.Lines = append(item.Lines, l)
		}
		give := policy.DeliveryText(kind, envName, tns) + ". Mỗi lần chạy tối đa " + durationVN(maxRun) + "."
		if len(idx) > 1 {
			give = name + ": " + give
		}
		delivery = append(delivery, approve.CardFact{Label: "Cách giao", Value: give})
		sortLines(item.Lines)
		card.Items = append(card.Items, item)

		sameCommand = sameCommand && entry.Exact && !slices.ContainsFunc(entry.Args, hasWildcard)
		switch {
		case n == 0:
			minTTL, maxTTL = g.TTL, g.TTL
		default:
			if g.TTL > 0 && (minTTL == 0 || g.TTL < minTTL) {
				minTTL = g.TTL
			}
			if g.TTL == 0 || (maxTTL != 0 && g.TTL > maxTTL) {
				maxTTL = g.TTL
			}
		}
	}
	_, what := secretsSpans(card.Items)
	if rq.grantOnly {
		card.Ask = ask("Cho ", quotedSpan(prog.Prog), " dùng ", what, "?")
		card.Allow = leadsTo("Chỉ cấp quyền, chưa chạy gì.")
	} else {
		card.Ask = ask("Cho ", quotedSpan(prog.Prog), " chạy và dùng ", what, "?")
	}
	keep := "Không hỏi lại "
	switch {
	case minTTL != maxTTL:
		keep += "theo thời hạn từng secret, ngắn nhất " + ttlVN(minTTL) + ", dài nhất " + ttlVN(maxTTL)
	case minTTL > 0:
		keep += "trong " + ttlVN(minTTL)
	default:
		keep += ttlVN(minTTL)
	}
	if sameCommand {
		keep += " khi chạy đúng lệnh này trong cùng thư mục."
	} else {
		keep += " khi chạy trong cùng thư mục, kể cả với tham số khác."
	}
	card.Allow = append(card.Allow, approve.CardNote{Kind: approve.KindKeep, Text: keep})
	card.Tech = append([]approve.CardFact{{Label: "Thư mục chạy", Value: zs[0].dir}}, delivery...)
	if utf8.RuneCountInString(prog.Args) > approve.MaxPrompt { // cut on the face and in the command
		card.Tech = append(card.Tech, fullArgs(rest)...)
	}
	sum := sha256.Sum256(enc.Bytes())
	return card, "sha256:" + hex.EncodeToString(sum[:]), nil
}

// argsText writes arguments as a shell line, quoting any that a plain space-separated reading would
// get wrong.
func argsText(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if q[i] = a; a == "" || strings.ContainsFunc(a, func(r rune) bool { return r <= ' ' || r == '"' || r == '\'' || r == '`' || !unicode.IsPrint(r) }) {
			q[i] = strconv.Quote(a)
		}
	}
	return strings.Join(q, " ")
}

// fullArgs spreads arguments too long for the card over Chi tiết entries.
func fullArgs(args []string) []approve.CardFact {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = strconv.Quote(approve.Sanitize(a, 0))
	}
	const chunk, max = 600, 10
	rs := []rune(strings.Join(q, " "))
	var out []approve.CardFact
	for len(rs) > 0 && len(out) < max {
		n := min(chunk, len(rs))
		out = append(out, approve.CardFact{Label: "Toàn bộ tham số", Value: string(rs[:n])})
		rs = rs[n:]
	}
	if len(rs) > 0 {
		out = append(out, approve.CardFact{Label: "Toàn bộ tham số", Value: fmt.Sprintf("còn %d ký tự không hiện", len(rs))})
	}
	return out
}

// ---- policy ----

// heaviest is the most serious level of an explanation (effects are sorted riskiest first).
func heaviest(x policy.Explanation) policy.Level { return x.Effects[0].Level }

// maxNarrowItems is how many secrets that only lose rights are listed on the face of a card; the
// rest are counted. Anything that widens or changes a right is always listed.
const maxNarrowItems = 5

// single reports what one policy change comes down to when a headline can say it whole: one program
// added, or new content of one script. line is that effect; the others only qualify it.
func single(it approve.CardItem) (line approve.CardLine, ok bool) {
	for _, l := range it.Lines {
		switch lv := policy.Level(l.Level); {
		case lv == policy.LevelNarrow || lv == policy.LevelInfo:
		case l.Label == policy.LabelAdd || l.Label == policy.LabelContent:
			if ok || l.Prog == "" {
				return line, false
			}
			line, ok = l, true
		case l.Label != policy.LabelUnpinned && l.Label != policy.LabelWide:
			return line, false
		}
	}
	return line, ok
}

// askOne is the headline when every item is the same single change of the same program.
func askOne(items []approve.CardItem) []approve.Span {
	var first approve.CardLine
	for i, it := range items {
		l, ok := single(it)
		if i == 0 {
			first = l
		}
		if !ok || l.Label != first.Label || l.Prog != first.Prog || l.Path != first.Path {
			return nil
		}
	}
	for i := range items {
		for j := range items[i].Lines {
			if l := &items[i].Lines[j]; l.Label == first.Label {
				l.Asked = true
			}
		}
	}
	words, what := secretsSpans(items)
	if first.Label == policy.LabelContent {
		return ask("Cho bản mới của ", quotedSpan(first.Prog), " tiếp tục dùng "+words, what)
	}
	return ask("Cho ", quotedSpan(first.Prog), " dùng "+words, what)
}

// policyCardInput is what policyCard needs besides the changes.
type policyCardInput struct {
	changes     []policy.Change
	noBase      bool
	total       int // grants in the new policy
	warnings    int // new warnings
	secrets     map[string]policy.SecretRef
	kinds       map[string]string
	sessionOpen bool
	unchanged   bool // policy.yaml is byte for byte the approved version
}

func policyCard(in policyCardInput) *approve.Card {
	type entry struct {
		x    policy.Explanation
		item approve.CardItem
	}
	var items []entry
	asks, none, noneSaid := false, false, false
	for _, c := range in.changes {
		ref, inVault := in.secrets[c.Secret]
		c.Prod = c.Prod || (inVault && policy.IsProd(ref.Name, ref.Env))
		x := policy.Explain(c)
		var it approve.CardItem
		if c.Op == policy.ChangeOracle {
			it = approve.CardItem{Name: "Công cụ Oracle"}
		} else {
			label, prod := policy.EnvLabel(x.Secret, ref.Env)
			it = approve.CardItem{Name: x.Secret, Env: label, Prod: x.Prod || prod || policy.IsProd(x.Secret, ref.Env)}
			if it.Glob = x.Glob; x.Glob {
				it.Noun = "mọi secret khớp"
			} else {
				it.Noun = policy.SecretNoun(x.Secret, in.kinds[x.Secret])
			}
		}
		for _, e := range x.Effects {
			l := approve.CardLine{Level: string(e.Level), Label: e.Label, Text: e.Text, Prog: e.Prog, Where: e.Where, Path: e.Path, Args: e.Args}
			if e.Text == policy.PinnedText {
				l.Kind = approve.KindLock
			}
			it.Lines = append(it.Lines, l)
		}
		if c.Op != policy.ChangeOracle && !x.Glob && !inVault {
			it.Lines = append(it.Lines, cardLine(policy.LevelInfo, "Chưa có trong vault", ""))
		}
		if h := heaviest(x); h != policy.LevelNarrow && h != policy.LevelInfo {
			if c.Now != nil {
				switch c.Now.Approval {
				case policy.ApprovalUserPresence, policy.ApprovalDevice:
					asks = true
				case policy.ApprovalNone:
					none = true
					noneSaid = noneSaid || c.Was == nil || c.Was.Approval != policy.ApprovalNone // an effect says so
				}
			}
		}
		items = append(items, entry{x, it})
	}
	slices.SortStableFunc(items, func(a, b entry) int { // the Oracle tools ("") first, then riskiest first
		if oa, ob := a.x.Secret == "", b.x.Secret == ""; oa != ob {
			if oa {
				return -1
			}
			return 1
		}
		switch la, lb := heaviest(a.x), heaviest(b.x); {
		case la.Worse(lb):
			return -1
		case lb.Worse(la):
			return 1
		}
		return 0
	})

	card := &approve.Card{
		Warnings: in.warnings,
		Deny:     "Từ chối thì mọi lệnh cần secret vẫn dừng tới khi trả policy.yaml về bản cũ hoặc xin lại.",
	}
	// items are sorted heaviest first: wider rights, then other changes, then what only loses rights.
	wider, changed := 0, 0
	for _, e := range items {
		switch heaviest(e.x) {
		case policy.LevelDanger, policy.LevelUnknown, policy.LevelWiden:
			wider++
			changed++
		case policy.LevelChange:
			changed++
		}
		if len(card.Items) < changed+maxNarrowItems {
			card.Items = append(card.Items, e.item)
		}
	}
	if n := len(items) - len(card.Items); n > 0 {
		card.More = append(card.More, fmt.Sprintf("Còn %d secret khác chỉ bị bớt quyền, xem Chi tiết.", n))
	}
	said := 0 // items the headline covers
	generic := func(verb string, n int) {
		words, what := secretsSpans(card.Items[:n])
		card.Ask, said = ask(verb+words, what), n
	}
	switch {
	case in.noBase:
		card.Ask, said = ask(fmt.Sprintf("Áp dụng toàn bộ policy, %d mục quyền", in.total)), len(items)
		card.More = append(card.More, "Không có bản đã duyệt để so sánh: đây là duyệt lại toàn bộ policy.")
	case len(items) == 0:
		card.Ask = ask("Ghi nhận policy.yaml, không đổi quyền nào")
	case items[0].x.Secret == "": // the Oracle tools
		card.Items[0].Asked, said = true, 1
		card.Ask = ask("Đổi công cụ cầm mật khẩu Oracle")
	case changed > 0:
		if card.Ask, said = askOne(card.Items[:changed]), changed; card.Ask != nil {
			break
		}
		if wider > 0 {
			if card.Ask, said = askOne(card.Items[:wider]), wider; card.Ask != nil {
				break
			}
		}
		switch {
		case wider == 0:
			generic("Cập nhật quyền dùng ", changed)
		case heaviest(items[0].x) == policy.LevelUnknown:
			card.Ask, said = ask("Đổi policy, có phần KeyGate không diễn giải được"), len(items)
		default:
			generic("Nới quyền dùng ", wider)
		}
	default:
		_, what := secretsSpans(card.Items)
		if len(items) > 1 {
			what.Text = strconv.Itoa(len(items)) + " secret"
		}
		card.Ask, said = ask("Bớt quyền dùng ", what), len(items)
	}
	if rest := len(items) - said; rest > 0 && len(items) > 0 {
		card.Ask = append(card.Ask, approve.Span{Text: fmt.Sprintf(", kèm %d thay đổi khác", rest)})
	}
	card.Ask = append(card.Ask, approve.Span{Text: "?"})
	if len(card.Items) == 0 {
		l := askedLine(policy.LevelChange, "Chỉ đổi ghi chú hoặc định dạng")
		if in.noBase {
			l = cardLine(policy.LevelChange, "Không chương trình nào được dùng secret", "")
		}
		card.Items = []approve.CardItem{{Name: "policy.yaml", Asked: true, Lines: []approve.CardLine{l}}}
	}
	if asks {
		if in.sessionOpen {
			card.Allow = append(card.Allow, approve.CardNote{Kind: approve.KindNow, Text: "Duyệt xong là lấy được secret ngay, không hỏi thêm."})
		} else {
			card.Allow = append(card.Allow, approve.CardNote{Kind: approve.KindLeads, Text: "Lần dùng đầu vẫn hỏi duyệt."})
		}
	}
	if none && !noneSaid {
		card.Allow = append(card.Allow, approve.CardNote{Kind: approve.KindLeads, Text: "Chương trình tự lấy secret khi chạy, KHÔNG hỏi ai."})
	}
	if in.unchanged {
		card.Deny = "Từ chối thì bản đã duyệt vẫn được dùng."
	}
	return card
}

// ---- common part ----

var wrapperPrograms = map[string]bool{"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true, "pwsh": true, "powershell": true,
	"cmd": true, "conhost": true, "node": true, "python": true, "python3": true, "windowsterminal": true, "wt": true}

const unknownCaller = "chương trình không rõ tên"

func isKG(name string) bool { return strings.EqualFold(name, "kg") || strings.EqualFold(name, "kgw") }

// whoText names the calling program from the peer string the OS gave ("pid=N exe=P cha=a(1)<b(2)").
func whoText(peer string) string {
	switch peer {
	case "":
		return "KeyGate trên laptop"
	case trayPeer:
		return "KeyGate trên laptop (khay hệ thống)"
	}
	_, exe, chain, ok := parsePeer(peer)
	if !ok || exe == "?" {
		return unknownCaller
	}
	if base := allowlist.BaseName(exe); !isKG(base) {
		return base + " (gọi thẳng, không qua lệnh kg)"
	}
	var names []string
	if chain != "" {
		for _, n := range strings.Split(chain, "<") {
			if i := strings.LastIndexByte(n, '('); i > 0 {
				n = n[:i]
			}
			n = allowlist.BaseName(n)
			if len(names) == 0 && isKG(n) {
				continue
			}
			names = append(names, n)
		}
	}
	prog := ""
	for _, n := range names {
		switch {
		case wrapperPrograms[strings.ToLower(n)]:
		case prog == "":
			prog = n
		case !strings.EqualFold(n, prog):
			return prog + " trong " + n
		}
	}
	switch {
	case prog != "":
		return prog
	case len(names) > 0:
		return "cửa sổ lệnh (" + names[0] + ")"
	}
	return unknownCaller
}

// cutMiddle keeps the start and the last tail runes of a too long path: the file name matters most.
func cutMiddle(s string, max, tail int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max-tail-1]) + "…" + string(rs[len(rs)-tail:])
}

// finishCard fills what every card shares (who asks, the caller's claim, technical facts) and
// sanitizes every string. rq has been sanitized; the card must not change afterwards.
func finishCard(ctx context.Context, rq *approvalReq) {
	c := rq.card
	if c == nil {
		c = cardOf(ask("Làm một việc KeyGate không diễn giải được?"), approve.CardItem{Name: rq.op, Lines: []approve.CardLine{
			cardLine(policy.LevelUnknown, "Xem Chi tiết trước khi quyết định", "")}})
		rq.card = c
	}
	c.V = approve.CardVersion
	c.Who = whoText(rq.peer)
	c.Self = rq.peer == "" || rq.peer == trayPeer
	if rq.peer == "" && rq.op != "unlock" {
		c.Who, c.Self = unknownCaller, false
	}

	caller, _ := ctx.Value(callerKey{}).(*wire.Caller)
	if caller == nil {
		caller = &wire.Caller{}
	}
	agent := rq.agent
	if agent == "" || agent == "cli" { // "cli" is the CLI's default label, not a claim
		agent = caller.Agent
	}
	if agent == "cli" {
		agent = ""
	}
	c.Claim.Reason, c.Claim.ReasonLen = approve.SanitizeClaim(caller.Reason, approve.MaxReason)
	c.Claim.Agent, _ = approve.SanitizeClaim(agent, 60)
	c.Claim.Dir, _ = approve.SanitizeClaim(caller.Dir, 160)

	c.Tech = append(c.Tech, approve.CardFact{Label: "Lệnh", Value: rq.command})
	if pid, exe, chain, ok := parsePeer(rq.peer); ok {
		c.Tech = append(c.Tech, approve.CardFact{Label: "Tiến trình", Value: "pid " + pid + " " + exe},
			approve.CardFact{Label: "Chạy từ", Value: strings.ReplaceAll(chain, "<", " ← ")})
	} else {
		c.Tech = append(c.Tech, approve.CardFact{Label: "Tiến trình", Value: rq.peer})
	}
	c.Tech = append(c.Tech, approve.CardFact{Label: "Dữ liệu được duyệt (sha256)", Value: rq.bind})
	if rq.session && !rq.startup { // a start-up card already says so for both answers
		c.Session = sessionReach + ", không hỏi nữa tới khi kết thúc phiên."
	}

	clean := func(s *string, max int) { *s = approve.Sanitize(*s, max) }
	for i := range c.Ask {
		clean(&c.Ask[i].Text, 200)
	}
	clean(&c.Who, 200)
	clean(&c.Session, 400)
	clean(&c.Deny, 400)
	if c.Items == nil {
		c.Items = []approve.CardItem{}
	}
	for i := range c.Items {
		it := &c.Items[i]
		rq.prod = rq.prod || it.Prod
		clean(&it.Noun, 60)
		clean(&it.Name, 200)
		clean(&it.Env, 20)
		if it.Lines == nil {
			it.Lines = []approve.CardLine{}
		}
		for j := range it.Lines {
			l := &it.Lines[j]
			clean(&l.Label, 80)
			clean(&l.Prog, 100)
			clean(&l.Where, 80)
			l.Path = cutMiddle(approve.Sanitize(l.Path, 0), 260, 150)
			l.Args = approve.Sanitize(l.Args, 0)
			if utf8.RuneCountInString(l.Args) > approve.MaxPrompt {
				l.Args = approve.Sanitize(l.Args, approve.MaxPrompt)
				l.Text = strings.TrimSpace(l.Text + " Tham số quá dài, xem đủ ở Chi tiết.")
			}
			clean(&l.Text, 400)
		}
	}
	if c.More == nil {
		c.More = []string{}
	}
	for i := range c.More {
		clean(&c.More[i], 400)
	}
	if c.Allow == nil {
		c.Allow = []approve.CardNote{}
	}
	for i := range c.Allow {
		clean(&c.Allow[i].Text, 400)
	}
	facts := c.Tech[:0]
	for _, f := range c.Tech {
		if clean(&f.Value, 600); f.Value != "" {
			facts = append(facts, f)
		}
	}
	c.Tech = facts
}

// ---- wire form ----

var levelWords = []struct {
	level policy.Level
	word  string
}{
	{policy.LevelDanger, "nguy hiểm"}, {policy.LevelUnknown, "không rõ"}, {policy.LevelWiden, "mở thêm"},
	{policy.LevelChange, "thay đổi"}, {policy.LevelNarrow, "thu hẹp"}, {policy.LevelInfo, "thông tin"},
}

func marshalCard(c approve.Card) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		return "" // a struct of strings, ints and bools always encodes
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// cardJSON is Pending.Card. A card over maxCardJSON loses lines, lightest first and never silently.
func cardJSON(c *approve.Card) string {
	if s := marshalCard(*c); len(s) <= maxCardJSON {
		return s
	}
	type ref struct{ item, line, rank int }
	var order []ref
	for i, it := range c.Items {
		for j, l := range it.Lines {
			rank := slices.IndexFunc(levelWords, func(w struct {
				level policy.Level
				word  string
			}) bool {
				return string(w.level) == l.Level
			})
			order = append(order, ref{i, j, rank})
		}
	}
	slices.SortFunc(order, func(a, b ref) int { // removal order: lightest level, then from the end
		if a.rank != b.rank {
			return b.rank - a.rank
		}
		if a.item != b.item {
			return b.item - a.item
		}
		return b.line - a.line
	})
	without := func(k int) string {
		gone := map[[2]int]bool{}
		count := make([]int, len(levelWords))
		wide := map[int]bool{}
		for _, r := range order[:k] {
			gone[[2]int{r.item, r.line}] = true
			if r.rank >= 0 {
				count[r.rank]++
				if l := levelWords[r.rank].level; l == policy.LevelDanger || l == policy.LevelUnknown || l == policy.LevelWiden {
					wide[r.item] = true
				}
			}
		}
		out := *c
		out.Items = []approve.CardItem{}
		for i, it := range c.Items {
			lines := []approve.CardLine{}
			for j, l := range it.Lines {
				if !gone[[2]int{i, j}] {
					lines = append(lines, l)
				}
			}
			if len(lines) > 0 {
				it.Lines = lines
				out.Items = append(out.Items, it)
			}
		}
		var parts []string
		for i, n := range count {
			if n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, levelWords[i].word))
			}
		}
		note := "Thẻ quá dài, đã bỏ bớt dòng: " + strings.Join(parts, ", ") + ". Xem Chi tiết."
		var more []string
		if len(wide) > 0 {
			more = append(more, fmt.Sprintf("CÒN %d thay đổi NỚI QUYỀN không hiện ở đây: mở Chi tiết trước khi duyệt.", len(wide)))
		}
		out.More = append(append(more, c.More...), note)
		return marshalCard(out)
	}
	k := sort.Search(len(order), func(k int) bool { return len(without(k)) <= maxCardJSON })
	return without(k)
}
