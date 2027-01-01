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

func TestHowToFix(t *testing.T) {
	const p = "CVE-2022-37434__madler_zlib__eff308af425b.patch"
	const l = "https://github.com/madler/zlib/commit/eff308af425b.patch"
	for _, c := range []struct{ patch, file, up, link, cmd string }{
		{p, "deps/zlib/inflate.c", "inflate.c", l, "git apply --directory=deps/zlib --include=deps/zlib/inflate.c fix.patch"},
		{p, "inflate.c", "inflate.c", l, "git apply --include=inflate.c fix.patch"},
		{p, "deps/myinflate.c", "inflate.c", l, ""},
		{p, "deps/inflate.cpp", "inflate.c", l, ""},
		{p, "a;rm -rf x/inflate.c", "inflate.c", l, ""},
		{p, "$(id)/inflate.c", "inflate.c", l, ""},
		{p, "../x/inflate.c", "inflate.c", l, ""},
		{p, "-x/inflate.c", "inflate.c", l, ""},
		{"GHSA-a__o_my_repo.js__0123456789ab.patch", "v/a.c", "a.c", "https://github.com/o/my_repo.js/commit/0123456789ab.patch", "git apply --directory=v --include=v/a.c fix.patch"},
		{"MYBUG-1__fix.patch", "v/a.c", "a.c", "", ""},
	} {
		link, cmd := howToFix(match.Result{Patch: c.patch, File: c.file, Upstream: c.up})
		if link != c.link || cmd != c.cmd {
			t.Errorf("%s: %q %q", c.file, link, cmd)
		}
	}
}

func TestPartlyCheckedFixesAreOneLine(t *testing.T) {
	d := &Doc{Command: "tree", NotAssessed: []string{"a.patch: 1 hunk(s) " + match.TooLittle, "b.patch: 2 hunk(s) " + match.TooLittle, "x: cannot read"}}
	var b, c bytes.Buffer
	Text(&b, d, false)
	if s := b.String(); strings.Contains(s, "a.patch") || !strings.Contains(s, "of 2 fixes") || !strings.Contains(s, "x: cannot read") {
		t.Error(s)
	}
	Text(&c, d, true)
	if s := c.String(); !strings.Contains(s, "a.patch") || !strings.Contains(s, "b.patch") {
		t.Error(s)
	}
}
