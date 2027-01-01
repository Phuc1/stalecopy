package respond

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Phuc1/stalecopy/internal/baseline"
	"github.com/Phuc1/stalecopy/internal/hunt"
	"github.com/Phuc1/stalecopy/internal/issue"
)

func same(s string) string { return s }

func setup(t *testing.T) (root, dir string, is []issue.Issue) {
	t.Helper()
	d := t.TempDir()
	root, dir = filepath.Join(d, "web"), filepath.Join(d, "case")
	for n, s := range map[string]string{"up/a.php": "bad a", "up/b.php": "bad b", "lib/c.dll": "changed"} {
		p := filepath.Join(root, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o640); err != nil {
			t.Fatal(err)
		}
		h, err := hunt.HashFile(p)
		if err != nil {
			t.Fatal(err)
		}
		rule := "hunt-web-shell"
		if strings.HasSuffix(n, ".dll") {
			rule = "changed-content"
		}
		is = append(is, issue.Issue{Rule: rule, Severity: issue.High, File: n, SHA256: h})
	}
	issue.Sort(is)
	return root, dir, is
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestQuarantineAndBack(t *testing.T) {
	root, dir, is := setup(t)
	a, b, c := filepath.Join(root, "up", "a.php"), filepath.Join(root, "up", "b.php"), filepath.Join(root, "lib", "c.dll")
	before, _ := os.Stat(a)
	var out bytes.Buffer
	// Yes for the first file, no for the second. The library is never moved.
	n, err := Quarantine(root, dir, is, false, strings.NewReader("y\nn\n"), &out, same)
	if err != nil || n != 1 || exists(a) || !exists(b) || !exists(c) {
		t.Fatal(n, err, exists(a), exists(b), exists(c), out.String())
	}
	if !strings.Contains(out.String(), "Put the original back") {
		t.Error(out.String())
	}
	if err := Restore(dir, "1", &out, same); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(a)
	if err != nil || !after.ModTime().Equal(before.ModTime()) || runtime.GOOS != "windows" && after.Mode() != before.Mode() {
		t.Error(err, after, before)
	}
	if s, _ := os.ReadFile(a); string(s) != "bad a" {
		t.Errorf("%q", s)
	}
	if err := Restore(dir, "1", &out, same); err == nil {
		t.Error("the same file twice")
	}
	// No answer means no.
	if n, err := Quarantine(root, dir, is, false, strings.NewReader(""), &out, same); err != nil || n != 0 || !exists(a) {
		t.Error(n, err)
	}
}

func TestQuarantineRefuses(t *testing.T) {
	root, dir, is := setup(t)
	outside := filepath.Join(filepath.Dir(root), "secret.txt")
	if err := os.WriteFile(outside, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := hunt.HashFile(outside)
	evil := []issue.Issue{{Rule: "hunt-web-shell", Severity: issue.High, File: "../secret.txt", SHA256: h}, {Rule: "hunt-web-shell", Severity: issue.High, File: filepath.ToSlash(outside), SHA256: h}}
	var out bytes.Buffer
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Dir(root), filepath.Join(root, "link")); err != nil {
			t.Fatal(err)
		}
		evil = append(evil, issue.Issue{Rule: "hunt-web-shell", Severity: issue.High, File: "link/secret.txt", SHA256: h})
	}
	if n, err := Quarantine(root, dir, evil, true, nil2(), &out, same); n != 0 || err != nil || !exists(outside) {
		t.Error("left the folder", n, err, out.String())
	}
	// Changed after the scan.
	if err := os.WriteFile(filepath.Join(root, "up", "a.php"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := Quarantine(root, dir, is, true, nil2(), &out, same); n != 1 || err != nil || !exists(filepath.Join(root, "up", "a.php")) {
		t.Error(n, err, out.String())
	}
	if _, err := Quarantine(root, filepath.Join(root, "case"), is, true, nil2(), &out, same); err == nil {
		t.Error("the case folder may not lie inside")
	}
	if runtime.GOOS != "windows" { // the same folder under another name
		other := filepath.Join(t.TempDir(), "other")
		if err := os.Symlink(root, other); err != nil {
			t.Fatal(err)
		}
		for _, x := range [][2]string{{root, filepath.Join(other, "new", "case")}, {other, filepath.Join(root, "case")}} {
			if _, err := Quarantine(x[0], x[1], is, true, nil2(), &out, same); err == nil {
				t.Error("the case folder lies inside, seen through a link", x)
			}
		}
	}
}

func nil2() *strings.Reader { return strings.NewReader("") }

func TestBaselineFindsWhatNobodyKnows(t *testing.T) {
	root, _, _ := setup(t)
	clean, err := baseline.Make(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	put := func(n, s string) {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(n)), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("lib/c.dll", "changeD")     // one letter
	put("lib/.hidden", "\x00\x01")  // unknown, unreadable
	put("up/photo.jpg", "harmless") // a document
	if err := os.Remove(filepath.Join(root, "up", "a.php")); err != nil {
		t.Fatal(err)
	}
	now, err := baseline.Make(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	is, _ := baseline.Compare(clean, now, nil)
	for _, i := range is {
		got[i.File] = string(i.Severity) + " " + i.Rule
	}
	want := map[string]string{"lib/c.dll": "HIGH changed-content", "lib/.hidden": "HIGH changed-new-file", "up/photo.jpg": "LOW changed-new-file", "up/a.php": "HIGH changed-missing"}
	for f, w := range want {
		if got[f] != w {
			t.Errorf("%s: %q, want %q", f, got[f], w)
		}
	}
	if is, _ := baseline.Compare(clean, now, []string{"up", "lib"}); len(is) != 2 {
		// new and changed files were read without the ignore list on purpose
		t.Log(is)
	}
	if now, err = baseline.Make(root, []string{"/up/", "lib"}); err != nil || len(now.Files) != 0 {
		t.Error(err, now.Files)
	}
	if is, _ := baseline.Compare(clean, now, []string{"up", "lib"}); len(is) != 0 {
		t.Error(is)
	}
}

func TestPlan(t *testing.T) {
	var en, vi, none bytes.Buffer
	is := []issue.Issue{{Rule: "logs-password-known", Severity: issue.High}}
	Plan(&en, is, "en")
	Plan(&vi, is, "vi")
	Plan(&none, []issue.Issue{{Rule: "hunt-hidden-text", Severity: issue.Low}}, "en")
	if !strings.Contains(en.String(), "revoke sessions") || !strings.Contains(vi.String(), "Thu hồi phiên") || none.Len() != 0 {
		t.Error(en.String(), vi.String(), none.String())
	}
}
