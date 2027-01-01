package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Phuc1/stalecopy/internal/match"
)

func TestUntrustedNames(t *testing.T) {
	d := &Doc{Command: "tree", Copies: []match.Result{{ID: "CVE-1", File: "a\x1b[2J\n::set-output name=x::y.c", Verdict: match.Missing}}}
	var b bytes.Buffer
	Text(&b, d, false)
	if s := b.String(); strings.ContainsAny(s, "\x1b") || strings.Contains(s, "\n::") || strings.Contains(s, "::") {
		t.Errorf("%q", s)
	}
}
