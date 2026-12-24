package approve

import (
	"strconv"
	"strings"
	"unicode"
)

// Card is what a human reads before deciding: the question itself, what the names in it leave out,
// how that differs from before, and what an answer leads to when that is not obvious. Everything except Claim is
// computed by the broker from the policy, the vault and the calling process. The phone gets it as
// one JSON string bound into the decision digest (remote.Pending.Card).
type Card struct {
	V        int        `json:"v"`        // CardVersion
	Ask      []Span     `json:"ask"`      // the headline: the question Cho phép answers yes to
	Who      string     `json:"who"`      // calling program, from the OS ("omp trong Orca")
	Self     bool       `json:"self"`     // KeyGate itself asks: there is no agent and no reason to expect
	Items    []CardItem `json:"items"`    // one per secret (or per thing acted on)
	More     []string   `json:"more"`     // what the face leaves out, and other notes
	Warnings int        `json:"warnings"` // warnings listed under Chi tiết
	Allow    []CardNote `json:"allow"`    // what Cho phép leads to beyond the question itself
	Session  string     `json:"session"`  // consequence of "Cho phép và mở phiên", "" when not offered
	Deny     string     `json:"deny"`     // what Từ chối leads to, "" when that is simply "not done"
	Claim    Claim      `json:"claim"`
	Tech     []CardFact `json:"tech"` // pid, exe, ancestors…: shown only under Chi tiết
}

// Span is a piece of the headline. Quoted pieces are names an agent may control: every renderer
// must set them apart from KeyGate's own words.
type Span struct {
	Text   string `json:"text"`
	Quoted bool   `json:"quoted"`
	Prod   bool   `json:"prod"` // followed by the PROD mark
}

// CardVersion is the current Card.V. A phone app shows the old layout for a version it does not know.
const CardVersion = 1

// CardItem is one secret (or file, vault, device) with what happens to it.
type CardItem struct {
	Noun  string     `json:"noun"`  // "API key", "mật khẩu", "" when Name is not a secret
	Name  string     `json:"name"`  // exact name
	Env   string     `json:"env"`   // "PROD", "TEST", "DEV", "" when unknown
	Prod  bool       `json:"prod"`  // render as PROD
	Glob  bool       `json:"glob"`  // Name is a pattern for many secrets
	Asked bool       `json:"asked"` // the headline names it
	Lines []CardLine `json:"lines"` // riskiest first
}

// CardLine is one consequence. Label and Text are KeyGate's words; Prog, Where, Path and Args quote
// data an agent may control and must be rendered as quoted data, never merged into the sentence.
type CardLine struct {
	Level string `json:"level"` // danger|unknown|widen|change|narrow|info
	Label string `json:"label"`
	Text  string `json:"text"`
	Prog  string `json:"prog"`
	Where string `json:"-"` // project guessed from Path, for text dialogs; the phone shows Path itself
	Path  string `json:"path"`
	Args  string `json:"args"`
	Asked bool   `json:"asked"` // the headline already says Label and Prog
	Kind  string `json:"kind"`  // which icon goes with Text: KindLock, KindLeads or ""
}

// CardNote is one sentence with its icon.
type CardNote struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// Icons of a CardLine or CardNote. A renderer shows its plain icon for a kind it does not know.
const (
	KindLock  = "lock"  // the file is pinned by content
	KindNow   = "now"   // the secret goes out at once
	KindKeep  = "keep"  // how long the answer is remembered
	KindLeads = "leads" // any other thing the answer leads to
)

// Claim is what the caller says about itself. KeyGate cannot check it.
type Claim struct {
	Agent     string `json:"agent"`      // KG_AGENT / --agent, "" when not given
	Dir       string `json:"dir"`        // directory `kg` says it was started in, "" when not given
	Reason    string `json:"reason"`     // --reason, "" when the agent gave none
	ReasonLen int    `json:"reason_len"` // length before cutting, 0 when Reason is complete
}

// CardFact is one technical detail.
type CardFact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// MaxReason caps the reason on the card: long enough for two sentences, short enough that it
// cannot push the broker's own part off a phone screen.
const MaxReason = 240

// isMark reports a pictograph: emoji and their parts, check marks, warning signs, private-use glyphs.
// The phone app marks KeyGate's own statements with them (relay/public/app/card.js has the same set).
func isMark(r rune) bool {
	switch {
	case r == '°' || r == '©' || r == '®' || r == '™' || r == '℃':
		return false
	case r == '√' || r == '‼' || r == '⁉' || r == 0x20E3 || r == 0xFE0E || r == 0xFE0F: // 20E3: keycap
		return true
	case r >= 0x2600 && r <= 0x27BF || r >= 0x1F000 && r <= 0x1FAFF: // unassigned ones included
		return true
	}
	return unicode.In(r, unicode.So, unicode.Co)
}

// SanitizeClaim cleans text an agent wrote to be read next to KeyGate's own: one line, no control,
// bidi or invisible characters, no pictographs that could pass for KeyGate's marks, no stacks of combining marks, at most max runes. fullLen is the
// cleaned length when the text was cut, else 0.
func SanitizeClaim(s string, max int) (out string, fullLen int) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.Is(unicode.Z, r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Map(func(r rune) rune {
		if isMark(r) {
			return -1
		}
		return r
	}, Sanitize(s, 0))
	var b strings.Builder
	marks, space := 0, true // space: drop leading blanks
	for _, r := range s {
		switch {
		case r == ' ':
			if space {
				continue
			}
			space, marks = true, 0
		case r == 0x2800 || r == 0x3164 || r == 0xFFA0 || r == 0x115F || r == 0x1160: // letters that draw nothing
			continue
		case unicode.Is(unicode.M, r):
			if marks++; marks > 2 { // decomposed Vietnamese needs two
				continue
			}
		default:
			space, marks = false, 0
		}
		b.WriteRune(r)
	}
	rs := []rune(strings.TrimSpace(b.String()))
	if len(rs) > max {
		return strings.TrimSpace(string(rs[:max])) + "…", len(rs)
	}
	return string(rs), 0
}

// PlainText renders the card for dialogs and terminals that show text only.
func (c Card) PlainText() string {
	var b strings.Builder
	line := func(parts ...string) {
		for _, p := range parts {
			b.WriteString(p)
		}
		b.WriteByte('\n')
	}
	line(c.AskText())
	line("Ai xin: ", c.Who)
	for _, it := range c.Items {
		line()
		head := it.Name // empty when the title says it all
		if it.Noun != "" && head != "" {
			head = it.Noun + " " + head
		}
		if it.Env != "" {
			head += " [" + it.Env + "]"
		}
		if head = strings.TrimSpace(head); head != "" {
			line(head)
		}
		for _, l := range it.Lines {
			mark := "  - "
			if l.Level == "danger" || l.Level == "unknown" {
				mark = "  ! "
			}
			if l.Text == "" || l.Label == "" {
				line(mark, l.Label, l.Text)
			} else {
				line(mark, l.Label, ": ", l.Text)
			}
			if l.Prog != "" {
				p := "      chương trình: " + l.Prog
				if l.Where != "" {
					p += " (" + l.Where + ")"
				}
				line(p)
			}
			if l.Path != "" {
				line("      đường dẫn: ", l.Path)
			}
			if l.Args != "" {
				line("      ", l.Args)
			}
		}
	}
	line()
	for _, m := range c.More {
		line(m)
	}
	if c.Warnings > 0 {
		line(strconv.Itoa(c.Warnings), " cảnh báo, xem chi tiết.")
	}
	if n := c.Note(); n != "" {
		line(n)
	}
	line()
	line(c.Claim.PlainText())
	return b.String()
}

// AskText is the headline as plain text; names stand in curly quotes no name can contain.
func (c Card) AskText() string {
	var b strings.Builder
	for _, s := range c.Ask {
		if s.Quoted {
			b.WriteString("“" + strings.NewReplacer("“", "'", "”", "'").Replace(s.Text) + "”")
		} else {
			b.WriteString(s.Text)
		}
		if s.Prod {
			b.WriteString(" [PROD]")
		}
	}
	return b.String()
}

// Note is what each answer leads to, one line per answer.
func (c Card) Note() string {
	var b strings.Builder
	for _, a := range c.Allow {
		b.WriteString(a.Text + " ")
	}
	return strings.TrimSpace(strings.TrimSpace(b.String()) + "\n" + c.Deny)
}

// PlainText is the claim as one labelled line.
func (c Claim) PlainText() string {
	s := "Agent tự khai, chưa kiểm chứng: "
	if c.Reason != "" {
		s += "“" + c.Reason + "”."
	} else {
		s += "không nêu lý do."
	}
	if c.Agent != "" {
		s += " Tên: “" + c.Agent + "”."
	}
	if c.Dir != "" {
		s += " Thư mục: “" + c.Dir + "”."
	}
	return s
}
