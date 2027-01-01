// Package patch turns a unified diff (git show, git format-patch, GitHub
// .patch) into hunks that can be searched for in another source tree.
package patch

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode"
)

// Line is one normalised source line. Num is its 1-based number in the file
// it was read from (0 for lines that come from a patch).
type Line struct {
	Text string
	Num  int
	// Section is the last line before this one that starts in column 0 with a
	// letter: what git prints after "@@" as the enclosing function.
	Section string
}

// Kind tells what a hunk line does.
type Kind byte

const (
	Context Kind = ' '
	Removed Kind = '-'
	Added   Kind = '+'
)

// Entry is a hunk line with its role.
type Entry struct {
	Kind Kind
	Text string
}

// Hunk is one changed region of one file, reduced to meaningful lines.
type Hunk struct {
	File    string // path in the upstream project
	Family  string
	Section string // enclosing function as printed by git, may be empty
	Entries []Entry
}

// Signature is everything one patch says about one vulnerability.
type Signature struct {
	ID     string // CVE, GHSA or a free name
	Source string // patch file name
	Hunks  []Hunk
	// Unusable counts hunks in source files that carry too little context to
	// search for. They are reported, never silently treated as "fixed".
	Unusable int
}

var families = map[string]string{
	".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".hxx": "c", ".inc": "c", ".inl": "c", ".m": "c", ".mm": "c",
	".go": "go", ".rs": "rust", ".swift": "swift",
	".java": "jvm", ".kt": "jvm", ".scala": "jvm", ".groovy": "jvm",
	".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
	".py": "py", ".rb": "rb", ".php": "php", ".cs": "cs", ".pl": "pl", ".pm": "pl", ".lua": "lua",
}

// SectionKey makes section lines comparable. Git cuts them at 80 bytes.
func SectionKey(s string) string {
	s = strings.TrimRight(s, "\r\n")
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.Join(strings.Fields(s), "")
}

func startsSection(s []byte) bool {
	if len(s) == 0 {
		return false
	}
	c := s[0]
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// Family groups extensions whose files may hold copies of each other.
// An empty result means the file is not searched.
func Family(name string) string {
	return families[strings.ToLower(path.Ext(strings.ReplaceAll(name, "\\", "/")))]
}

func isTest(name string) bool {
	l := strings.ToLower(name)
	for _, p := range strings.Split(l, "/") {
		switch p {
		case "test", "tests", "testing", "testdata", "fuzz", "fuzzing", "examples", "doc", "docs":
			return true
		}
	}
	b := path.Base(l)
	return strings.Contains(b, "_test.") || strings.Contains(b, ".test.") || strings.Contains(b, ".spec.") || strings.HasPrefix(b, "test_")
}

// Normalizer removes comments and white space. It keeps state, because block
// comments span lines. The same rules run on the patch and on the scanned
// file, so a rule that is a little wrong is wrong on both sides.
type Normalizer struct {
	family  string
	inBlock bool
}

func NewNormalizer(family string) *Normalizer { return &Normalizer{family: family} }

func (n *Normalizer) hashComments() bool {
	switch n.family {
	case "py", "rb", "pl":
		return true
	}
	return false
}

func (n *Normalizer) slashComments() bool {
	switch n.family {
	case "py", "rb", "pl", "lua":
		return false
	}
	return true
}

// Line returns the normalised text, or "" when the line says too little
// (blank, comment, lone brace).
func (n *Normalizer) Line(s string) string {
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if n.inBlock {
			if c == '*' && i+1 < len(s) && s[i+1] == '/' {
				n.inBlock = false
				i++
			}
			continue
		}
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch {
		case c == '"' || c == '\'' || c == '`':
			quote = c
			b.WriteByte(c)
		case n.slashComments() && c == '/' && i+1 < len(s) && s[i+1] == '/':
			i = len(s)
		case n.slashComments() && c == '/' && i+1 < len(s) && s[i+1] == '*':
			n.inBlock = true
			i++
		case n.hashComments() && c == '#':
			i = len(s)
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
		default:
			b.WriteByte(c)
		}
	}
	out := b.String()
	// A continuation line of a block comment whose start is outside the hunk.
	if n.slashComments() && strings.HasPrefix(out, "*") && !strings.ContainsAny(out, ";=(") {
		return ""
	}
	word := 0
	for _, r := range out {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			word++
		}
	}
	if word < 3 {
		return ""
	}
	return out
}

// Low reports lines so common that they prove nothing on their own.
func Low(t string) bool {
	switch strings.TrimRight(t, ";:{}") {
	case "else", "break", "continue", "return", "}else", "#endif", "#else", "return0", "return1", "return-1",
		"returnNULL", "returnnil", "returnerr", "returnfalse", "returntrue", "gotoout", "gotoerr", "gotoerror",
		"do", "try", "default", "pass", "end", "gotofail", "gotodone", "iferr!=nil", "})", "returnerr)":
		return true
	}
	return false
}

// MinLines is the least number of distinctive old lines a hunk needs.
const MinLines = 3

// longLine is long enough to be found by chance only rarely.
const longLine = 24

// Min is the number of old lines that must be found for this hunk. A fix that
// replaces one long line needs less around it.
func (h *Hunk) Min() int {
	ctx := map[string]bool{}
	for _, e := range h.Entries {
		if e.Kind != Removed {
			ctx[e.Text] = true
		}
	}
	for _, e := range h.Entries {
		if e.Kind == Removed && len(e.Text) >= longLine && !ctx[e.Text] {
			return MinLines - 1
		}
	}
	return MinLines
}

// Parse reads one patch. Test files, documents and build files are skipped.
func Parse(r io.Reader, id, source string) (*Signature, error) {
	sig := &Signature{ID: id, Source: source}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var (
		file, family     string
		oldLeft, newLeft int
		cur              *Hunk
		oldN, newN       *Normalizer
		sawHunk          bool
	)
	flush := func() {
		if cur == nil {
			return
		}
		h := *cur
		cur = nil
		if !h.changes() {
			return // comments or white space only
		}
		if h.distinctive() < h.Min() {
			sig.Unusable++
			return
		}
		sig.Hunks = append(sig.Hunks, h)
	}
	for sc.Scan() {
		t := sc.Text()
		if oldLeft > 0 || newLeft > 0 {
			k, body := Context, ""
			if t != "" {
				k, body = Kind(t[0]), t[1:]
			}
			switch k {
			case Context:
				oldLeft--
				newLeft--
			case Removed:
				oldLeft--
			case Added:
				newLeft--
			case '\\':
				continue
			default:
				return nil, fmt.Errorf("%s: broken hunk in %s", source, file)
			}
			if cur != nil {
				var s string
				switch k {
				case Removed:
					s = oldN.Line(body)
				case Added:
					s = newN.Line(body)
				default:
					s = oldN.Line(body)
					newN.Line(body)
				}
				if s != "" {
					cur.Entries = append(cur.Entries, Entry{k, s})
				}
			}
			continue
		}
		flush()
		switch {
		case strings.HasPrefix(t, "+++ "):
			name := strings.TrimSpace(strings.SplitN(t[4:], "\t", 2)[0])
			name = strings.Trim(name, `"`)
			if name == "/dev/null" {
				file, family = "", ""
				continue
			}
			file = strings.TrimPrefix(name, "b/")
			family = Family(file)
			if isTest(file) {
				family = ""
			}
		case strings.HasPrefix(t, "@@ "):
			var err error
			oldLeft, newLeft, err = hunkHeader(t)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", source, err)
			}
			sawHunk = true
			if family != "" {
				_, sec, _ := strings.Cut(t[3:], "@@")
				cur = &Hunk{File: file, Family: family, Section: SectionKey(strings.TrimSpace(sec))}
				oldN, newN = NewNormalizer(family), NewNormalizer(family)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if oldLeft > 0 || newLeft > 0 {
		return nil, fmt.Errorf("%s: patch is cut off", source)
	}
	flush()
	if !sawHunk {
		return nil, fmt.Errorf("%s: no diff found", source)
	}
	return sig, nil
}

func hunkHeader(t string) (o, n int, err error) {
	f := strings.Fields(t)
	if len(f) < 3 || !strings.HasPrefix(f[1], "-") || !strings.HasPrefix(f[2], "+") {
		return 0, 0, fmt.Errorf("bad hunk header %q", t)
	}
	count := func(s string) (int, error) {
		_, c, ok := strings.Cut(s[1:], ",")
		if !ok {
			return 1, nil
		}
		v := 0
		if _, err := fmt.Sscanf(c, "%d", &v); err != nil || v < 0 {
			return 0, fmt.Errorf("bad hunk header %q", t)
		}
		return v, nil
	}
	if o, err = count(f[1]); err != nil {
		return
	}
	n, err = count(f[2])
	return
}

// Side returns the lines of the old (Removed) or new (Added) version.
func (h *Hunk) Side(change Kind) []Entry {
	out := make([]Entry, 0, len(h.Entries))
	for _, e := range h.Entries {
		if e.Kind == Context || e.Kind == change {
			out = append(out, e)
		}
	}
	return out
}

func (h *Hunk) changes() bool {
	bal := map[string]int{}
	for _, e := range h.Entries {
		switch e.Kind {
		case Removed:
			bal[e.Text]--
		case Added:
			bal[e.Text]++
		}
	}
	for _, v := range bal {
		if v != 0 {
			return true
		}
	}
	return false
}

func (h *Hunk) distinctive() int {
	seen := map[string]bool{}
	for _, e := range h.Entries {
		if e.Kind != Added && !Low(e.Text) {
			seen[e.Text] = true
		}
	}
	return len(seen)
}

// ReadLines normalises a whole file.
func ReadLines(data []byte, family string) []Line {
	n := NewNormalizer(family)
	var out []Line
	num, sec := 0, ""
	for len(data) > 0 {
		num++
		var l []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			l, data = data[:i], data[i+1:]
		} else {
			l, data = data, nil
		}
		if s := n.Line(string(l)); s != "" {
			out = append(out, Line{s, num, sec})
		}
		if startsSection(l) {
			sec = SectionKey(string(l))
		}
	}
	return out
}
