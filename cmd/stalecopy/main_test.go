package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Phuc1/stalecopy/internal/osv"
	"github.com/Phuc1/stalecopy/signatures"
)

const fix = `From 0123456789abcdef Mon Sep 17 00:00:00 2001
Subject: [PATCH] check the length

diff --git a/buf.c b/buf.c
--- a/buf.c
+++ b/buf.c
@@ -3,5 +3,7 @@ int buf_append(struct buf *b, const char *src, size_t len)
   size_t room = b->cap - b->used;
   char *dst = b->data + b->used;
+  if (len > room)
+    return BUF_TOO_SMALL;
   memcpy(dst, src, len);
   b->used += len;
   return 0;
`

const oldCode = "int buf_append(struct buf *b, const char *src, size_t len)\n{\n  size_t room = b->cap - b->used;\n  char *dst = b->data + b->used;\n  memcpy(dst, src, len);\n  b->used += len;\n  return 0;\n}\n"

const sha = "0123456789abcdef0123456789abcdef01234567"

func fake(t *testing.T, fail *bool) *osv.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch id := r.PathValue("id"); id {
		case "CVE-2000-0001":
			fmt.Fprintf(w, `{"id":%q,"references":[{"type":"WEB","url":"https://github.com/o/r/commit/%s"},{"type":"WEB","url":"https://github.com/../x/commit/%s"},{"type":"WEB","url":"https://evil.example/o/r/commit/%s"}],"affected":[{"ranges":[{"type":"GIT","repo":"https://github.com/o/r","events":[{"introduced":"0"},{"fixed":%q},{"fixed":"ffffffffffffffffffffffffffffffffffffffff"}]}]}]}`, id, sha, sha, sha, sha)
		case "CVE-2000-0002":
			fmt.Fprintf(w, `{"id":%q}`, id)
		case "GHSA-aaaa-bbbb-cccc":
			fmt.Fprintf(w, `{"id":%q,"aliases":["CVE-2000-0003"],"summary":"bad","database_specific":{"severity":"high"},"affected":[{"package":{"ecosystem":"npm","name":"left"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}`, id)
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		if *fail {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		var q struct {
			Queries []struct {
				Token   string `json:"page_token"`
				Package struct{ Name string }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
		}
		var res []string
		for _, x := range q.Queries {
			switch {
			case x.Package.Name == "left" && x.Token == "":
				res = append(res, `{"next_page_token":"p2"}`) // the hit is on page 2
			case x.Package.Name == "left":
				res = append(res, `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc"}]}`)
			default:
				res = append(res, `{}`)
			}
		}
		fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(res, ","))
	})
	mux.HandleFunc("GET /o/r/commit/{f}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, fix) })
	mux.HandleFunc("GET /kev", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2000-0003"}]}`)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return &osv.Client{API: s.URL, GitHub: s.URL, KEV: s.URL + "/kev", HTTP: s.Client()}
}

func TestEndToEnd(t *testing.T) {
	fail := false
	c := fake(t, &fail)
	dir := t.TempDir()
	sigs, src := filepath.Join(dir, "sigs"), filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	put := func(n, s string) {
		if err := os.WriteFile(filepath.Join(src, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(want int, args ...string) string {
		t.Helper()
		var o, e bytes.Buffer
		code, err := realMain(context.Background(), args, &o, &e, c)
		if code != want {
			t.Fatalf("%v: exit %d, want %d (%v)\n%s%s", args, code, want, err, o.String(), e.String())
		}
		if (code == exitOK || code == exitFound) && err != nil {
			t.Fatal(err)
		}
		return o.String() + e.String()
	}

	run(2, "tree", "-sigs", sigs, src) // no signatures yet
	run(0, "pull", "-sigs", sigs, "CVE-2000-0001")
	if f, _ := filepath.Glob(filepath.Join(sigs, "*")); len(f) != 1 || filepath.Base(f[0]) != "CVE-2000-0001__o_r__0123456789ab.patch" {
		t.Fatalf("%v", f)
	}
	run(2, "pull", "-sigs", sigs, "CVE-2000-0002") // the record names no commit
	run(2, "pull", "-sigs", sigs, "../../etc/passwd")
	run(2, "pull", "-sigs", sigs)
	pinned := filepath.Join(dir, "pinned")
	run(0, "pull", "-sigs", pinned, "CVE-2000-0002=o/r@"+sha)
	run(0, "tree", "-sigs", pinned, src)
	run(2, "pull", "-sigs", pinned, "CVE-2000-0002=o/../r@"+sha)
	run(2, "pull", "-sigs", pinned, "CVE-2000-0002=o/r@main")

	put("buf.c", oldCode)
	if s := run(1, "tree", "-sigs", sigs, src); !strings.Contains(s, "MISSING_FIX") || !strings.Contains(s, "buf.c:") {
		t.Error(s)
	}
	run(0, "tree", "-sigs", sigs, "-fail-on", "never", src)
	var sarif struct {
		Runs []struct {
			Results []struct{ RuleID, Level string }
		}
	}
	if err := json.Unmarshal([]byte(run(1, "tree", "-sigs", sigs, "-format", "sarif", src)), &sarif); err != nil {
		t.Fatal(err)
	}
	if r := sarif.Runs[0].Results; len(r) != 1 || r[0].RuleID != "CVE-2000-0001" || r[0].Level != "error" {
		t.Errorf("%+v", sarif)
	}
	put("buf.c", strings.Replace(oldCode, "  memcpy", "  if (len > room)\n    return BUF_TOO_SMALL;\n  memcpy", 1))
	if s := run(0, "tree", "-sigs", sigs, src); !strings.Contains(s, "1 already fixed") {
		t.Error(s)
	}

	if s := run(0, "deps", src); !strings.Contains(s, "no package list was found") {
		t.Error(s)
	}
	put("package-lock.json", `{"packages":{"node_modules/left":{"version":"1.0.0"},"node_modules/ok":{"version":"1.0.0"}}}`)
	if s := run(1, "deps", src); !strings.Contains(s, "KNOWN EXPLOITED") || !strings.Contains(s, "fixed in 1.0.1") || !strings.Contains(s, "2 package(s) checked, 1 finding") {
		t.Error(s)
	}
	fail = true
	run(2, "deps", src) // no answer is never "0 findings"

	run(2)
	run(2, "nonsense")
	run(2, "tree", "-context", "0.1", src)
	run(2, "tree", "-format", "xml", src)
	run(2, "tree", "-sigs", sigs, filepath.Join(dir, "missing"))
	run(0, "version")
}

func TestBuiltInList(t *testing.T) {
	fail := false
	c := fake(t, &fail)
	old := builtin
	defer func() { builtin = old }()
	cache, src := t.TempDir(), t.TempDir()
	t.Setenv("STALECOPY_CACHE", cache)
	if err := os.WriteFile(filepath.Join(src, "buf.c"), []byte(oldCode), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(want int, args ...string) string {
		t.Helper()
		var o, e bytes.Buffer
		code, err := realMain(context.Background(), args, &o, &e, c)
		if code != want {
			t.Fatalf("%v: exit %d, want %d (%v)\n%s%s", args, code, want, err, o.String(), e.String())
		}
		return o.String() + e.String()
	}
	// Nothing can be downloaded: no clean result, and the other checks still run.
	builtin = "CVE-2000-0009=no/where@" + sha + "  # gone\n"
	run(exitError, "tree", src)
	if s := run(exitError, "scan", src); !strings.Contains(s, "copied source code: no fix commit") || !strings.Contains(s, "nginx or HAProxy file(s) checked") {
		t.Error(s)
	}
	// One of two: it is used, and the other one is named.
	builtin += "CVE-2000-0001=o/r@" + sha + "\n"
	if s := run(exitFound, "scan", src); !strings.Contains(s, "MISSING_FIX") || !strings.Contains(s, "NOT searched for: CVE-2000-0009") {
		t.Error(s)
	}
	run(exitError, "pull")
	// Complete: the second run downloads nothing.
	builtin = "CVE-2000-0001=o/r@" + sha + "\n"
	if s := run(exitFound, "tree", src); !strings.Contains(s, "downloading 1") {
		t.Error(s)
	}
	if s := run(exitFound, "tree", src); strings.Contains(s, "downloading") {
		t.Error(s)
	}
	run(exitOK, "pull")
	// osv.dev is down: the copy is still reported, but not as a complete answer.
	if err := os.WriteFile(filepath.Join(src, "requirements.txt"), []byte("left==1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fail = true
	if s := run(exitError, "scan", src); !strings.Contains(s, "MISSING_FIX") || !strings.Contains(s, "osv.dev did not answer") {
		t.Error(s)
	}
}

func TestListIsPinned(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range signatures.Entries(signatures.List) {
		n, ok := osv.PinnedName(e)
		if !ok || seen[n] {
			t.Errorf("%s: not pinned to one commit, or listed twice", e)
		}
		seen[n] = true
	}
	if len(seen) < 100 {
		t.Errorf("only %d entries", len(seen))
	}
}

func TestAttackCommands(t *testing.T) {
	d := t.TempDir()
	web, rep, kept := filepath.Join(d, "web"), filepath.Join(d, "r.json"), filepath.Join(d, "case")
	page := filepath.Join(web, "Upload", "x.aspx")
	if err := os.MkdirAll(filepath.Dir(page), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(web, "home.html"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(want int, in string, args ...string) string {
		t.Helper()
		old := stdin
		stdin = strings.NewReader(in)
		defer func() { stdin = old }()
		var o, e bytes.Buffer
		code, err := realMain(context.Background(), args, &o, &e, osv.New())
		if code != want {
			t.Fatalf("%v: exit %d, want %d (%v)\n%s%s", args, code, want, err, o.String(), e.String())
		}
		return o.String()
	}
	run(exitOK, "", "hunt", web)
	run(exitError, "", "baseline", web)
	run(exitOK, "", "baseline", "-o", filepath.Join(d, "clean.json"), web)
	run(exitOK, "", "compare", "-to", filepath.Join(d, "clean.json"), web)
	run(exitError, "", "compare", web)
	if err := os.WriteFile(page, []byte(`not a page: Request["c"] ProcessStartInfo`), 0o644); err != nil {
		t.Fatal(err)
	}
	if s := run(exitFound, "", "compare", "-to", filepath.Join(d, "clean.json"), web); !strings.Contains(s, "changed-new-file") {
		t.Error(s)
	}
	if s := run(exitFound, "", "hunt", "-lang", "vi", web); !strings.Contains(s, "hunt-web-shell") || !strings.Contains(s, "VIỆC CẦN LÀM") {
		t.Error(s)
	}
	run(exitFound, "", "hunt", "-format", "json", "-o", rep, web)
	run(exitOK, "n\n", "quarantine", "-case", kept, rep)
	if _, err := os.Stat(page); err != nil {
		t.Fatal("moved without a yes")
	}
	run(exitOK, "y\n", "quarantine", "-case", kept, rep)
	if _, err := os.Stat(page); err == nil {
		t.Fatal("still there")
	}
	run(exitOK, "", "hunt", web)
	run(exitOK, "", "restore", "-case", kept, "all")
	run(exitFound, "", "hunt", web)
	run(exitError, "", "quarantine", rep)
	run(exitError, "", "logs")
}
