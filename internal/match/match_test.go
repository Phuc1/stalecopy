package match

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Phuc1/stalecopy/internal/patch"
)

const addGuard = `diff --git a/lib/buf.c b/lib/buf.c
--- a/lib/buf.c
+++ b/lib/buf.c
@@ -10,6 +10,10 @@ int buf_append(struct buf *b, const char *src, size_t len)
   size_t room = b->cap - b->used;
   /* copy the new bytes */
   char *dst = b->data + b->used;
+  if (len > room) {
+    b->error = BUF_TOO_SMALL;
+    return -1;
+  }
   memcpy(dst, src, len);
   b->used += len;
   b->dirty = 1;
`

const vulnerable = `#include "buf.h"

int buf_append(struct buf *b, const char *src, size_t len)
{
	size_t room = b->cap - b->used;
	char *dst = b->data + b->used;
	memcpy(dst, src, len);   // indentation and comments differ
	b->used += len;
	b->dirty = 1;
	return 0;
}
`

var fixedSrc = strings.Replace(vulnerable, "\tmemcpy", "\tif (len > room) {\n\t\tb->error = BUF_TOO_SMALL;\n\t\treturn -1;\n\t}\n\tmemcpy", 1)

func index(t *testing.T, patches ...string) *Index {
	t.Helper()
	var s []*patch.Signature
	for _, p := range patches {
		x, err := patch.Parse(strings.NewReader(p), "CVE-0000-0001", "a.patch")
		if err != nil {
			t.Fatal(err)
		}
		s = append(s, x)
	}
	return NewIndex(s, Options{})
}

func verdict(ix *Index, name, src string) Verdict {
	r := ix.File(name, []byte(src))
	if len(r) == 0 {
		return none
	}
	return r[0].Verdict
}

func TestVerdicts(t *testing.T) {
	ix := index(t, addGuard)
	other := strings.Replace(vulnerable, "\tmemcpy", "\tif (my_own_check(b, len))\n\t\treturn -9;\n\tmemcpy", 1)
	lookalike := strings.Replace(vulnerable, "int buf_append(struct buf *b, const char *src, size_t len)", "int buf_prepend(struct buf *b)", 1)
	for _, c := range []struct {
		name, file, src string
		want            Verdict
	}{
		{"old copy", "vendor/buf/buf.c", vulnerable, Missing},
		{"old copy, Windows line ends", "buf.c", strings.ReplaceAll(vulnerable, "\n", "\r\n"), Missing},
		{"old copy in a renamed file", "thirdparty/all.c", vulnerable, Missing},
		{"fixed copy", "vendor/buf/buf.c", fixedSrc, Fixed},
		{"another fix at the same place", "buf.c", other, Review},
		{"other language", "buf.py", vulnerable, none},
		{"unrelated file", "x.c", "int main(void)\n{\n  puts(\"hello\");\n  puts(\"world\");\n  return 0;\n}\n", none},
		{"fixed function, similar code in another function", "buf.c", fixedSrc + lookalike, Fixed},
		{"function was renamed", "buf.c", lookalike, Missing},
	} {
		if got := verdict(ix, c.file, c.src); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestLineNumber(t *testing.T) {
	r := index(t, addGuard).File("buf.c", []byte(vulnerable))
	if len(r) != 1 || r[0].Line != 5 || r[0].TotalHunks != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestReplacedLine(t *testing.T) {
	p := `--- a/u.js
+++ b/u.js
@@ -3,5 +3,5 @@ function setPath(obj, keys, value) {
   for (let i = 0; i < keys.length - 1; i++) {
     const key = keys[i];
-    if (key === '__proto__') return obj;
+    if (key === '__proto__' || key === 'constructor') return obj;
     obj = obj[key];
   }
`
	old := "function setPath(obj, keys, value) {\n  for (let i = 0; i < keys.length - 1; i++) {\n    const key = keys[i];\n    if (key === '__proto__') return obj;\n    obj = obj[key];\n  }\n}\n"
	ix := index(t, p)
	if v := verdict(ix, "u.js", old); v != Missing {
		t.Errorf("old: %q", v)
	}
	if v := verdict(ix, "u.js", strings.Replace(old, "'__proto__')", "'__proto__' || key === 'constructor')", 1)); v != Fixed {
		t.Errorf("new: %q", v)
	}
}

func TestDeletedLine(t *testing.T) {
	p := "--- a/s.go\n+++ b/s.go\n@@ -1,6 +1,5 @@ func serve(w http.ResponseWriter, r *http.Request) {\n \tuser := r.Header.Get(\"X-User\")\n \tlog.Printf(\"request from %s\", user)\n-\tw.Header().Set(\"X-Debug-Token\", token)\n \tw.WriteHeader(200)\n \tio.WriteString(w, body)\n \tmetrics.Add(1)\n"
	old := "func serve(w http.ResponseWriter, r *http.Request) {\n\tuser := r.Header.Get(\"X-User\")\n\tlog.Printf(\"request from %s\", user)\n\tw.Header().Set(\"X-Debug-Token\", token)\n\tw.WriteHeader(200)\n\tio.WriteString(w, body)\n\tmetrics.Add(1)\n}\n"
	ix := index(t, p)
	if v := verdict(ix, "s.go", old); v != Missing {
		t.Errorf("old: %q", v)
	}
	if v := verdict(ix, "s.go", strings.Replace(old, "\tw.Header().Set(\"X-Debug-Token\", token)\n", "", 1)); v != Fixed {
		t.Errorf("new: %q", v)
	}
}

func TestTree(t *testing.T) {
	dir, sigs := t.TempDir(), t.TempDir()
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(sigs, "CVE-0000-0001__o_r__abc.patch"), addGuard)
	write(filepath.Join(sigs, "CVE-0000-0002__docs.patch"), "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n")
	write(filepath.Join(dir, "a", "buf.c"), vulnerable)
	write(filepath.Join(dir, "b", "buf.c"), fixedSrc)
	write(filepath.Join(dir, "big.c"), strings.Repeat("x", 5000))
	write(filepath.Join(dir, ".git", "buf.c"), vulnerable)
	sg, warn, err := Load(sigs)
	if err != nil || len(sg) != 1 || sg[0].ID != "CVE-0000-0001" {
		t.Fatalf("%v %v %v", sg, warn, err)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "NOT checked") {
		t.Fatalf("a patch that cannot be used must be named: %v", warn)
	}
	res, st, err := NewIndex(sg, Options{}).Tree(dir, 4000)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[0].File != "a/buf.c" || res[0].Verdict != Missing || res[1].Verdict != Fixed {
		t.Fatalf("%+v", res)
	}
	if st.Scanned != 2 || len(st.Skipped) != 1 {
		t.Fatalf("%+v", st)
	}
	if _, _, err := Load(t.TempDir()); err == nil {
		t.Fatal("an empty signature folder must be an error, not a clean result")
	}
}

func TestSuperseded(t *testing.T) {
	second := strings.ReplaceAll(addGuard, "+  if (len > room) {", "+  if (len > room || len > MAX_APPEND_BYTES) {")
	second = strings.ReplaceAll(second, "+    b->error = BUF_TOO_SMALL;", "+    buf_set_error(b, BUF_TOO_SMALL, len);")
	second = strings.ReplaceAll(second, "+    return -1;\n", "+    return buf_fail(b);\n")
	a, _ := patch.Parse(strings.NewReader(addGuard), "CVE-1", "1.patch")
	b, _ := patch.Parse(strings.NewReader(second), "CVE-1", "2.patch")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "buf.c"), []byte(fixedSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, _, err := NewIndex([]*patch.Signature{a, b}, Options{}).Tree(dir, MaxFile)
	if err != nil || len(res) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, r := range res {
		if (r.Verdict == Review) != r.Superseded {
			t.Errorf("%+v", r)
		}
	}
}

func FuzzFile(f *testing.F) {
	s, err := patch.Parse(strings.NewReader(addGuard), "CVE-1", "1.patch")
	if err != nil {
		f.Fatal(err)
	}
	ix := NewIndex([]*patch.Signature{s}, Options{})
	f.Add(vulnerable)
	f.Add(fixedSrc)
	f.Fuzz(func(_ *testing.T, src string) { ix.File("buf.c", []byte(src)) })
}
