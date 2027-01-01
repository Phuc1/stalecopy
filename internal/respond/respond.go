// Package respond acts on findings, one file at a time and only after a yes.
// A file is never deleted: it is copied to a case folder, the copy is checked,
// and then it is moved away. Restore puts it back.
package respond

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Phuc1/stalecopy/internal/hunt"
	"github.com/Phuc1/stalecopy/internal/issue"
)

// Entry is one file in the case folder.
type Entry struct {
	N        int       `json:"n"`
	From     string    `json:"from"`
	Stored   string    `json:"stored"`
	SHA256   string    `json:"sha256"`
	Mode     uint32    `json:"mode"`
	Modified time.Time `json:"modified"`
	Moved    time.Time `json:"moved"`
	Rule     string    `json:"rule"`
	Message  string    `json:"message"`
	Restored bool      `json:"restored,omitempty"`
}

func load(dir string) ([]Entry, error) {
	b, err := os.ReadFile(filepath.Join(dir, "case.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var es []Entry
	return es, json.Unmarshal(b, &es)
}

func save(dir string, es []Entry) error {
	b, err := json.MarshalIndent(es, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "case.json.part")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "case.json"))
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Sync(), out.Close())
}

// resolve follows links and short names in the part of a path that exists, so
// that two spellings of one folder are seen as the same.
func resolve(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for q := p; ; {
		if r, err := filepath.EvalSymlinks(q); err == nil {
			return filepath.Join(r, rest), nil
		}
		up := filepath.Dir(q)
		if up == q {
			return p, nil
		}
		rest = filepath.Join(filepath.Base(q), rest)
		q = up
	}
}

// Quarantine asks for each file of a report. target is the folder that was
// scanned; paths in the report are below it.
func Quarantine(target, dir string, is []issue.Issue, yes bool, in io.Reader, out io.Writer, clean func(string) string) (moved int, err error) {
	target, err = filepath.EvalSymlinks(target)
	if err != nil {
		return 0, err
	}
	if target, err = filepath.Abs(target); err != nil {
		return 0, err
	}
	if dir, err = resolve(dir); err != nil {
		return 0, err
	}
	if r, err := filepath.Rel(target, dir); err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return 0, errors.New("the case folder must lie outside the scanned folder")
	}
	es, err := load(dir)
	if err != nil {
		return 0, err
	}
	ask := bufio.NewScanner(in)
	done := map[string]bool{}
	for _, i := range is {
		if i.SHA256 == "" || i.Severity.Rank() < issue.Medium.Rank() || done[i.File] {
			continue
		}
		done[i.File] = true
		if !filepath.IsLocal(filepath.FromSlash(i.File)) {
			fmt.Fprintf(out, "skipped, the path leaves the scanned folder: %s\n", clean(i.File))
			continue
		}
		p := filepath.Join(target, filepath.FromSlash(i.File))
		real, err := filepath.EvalSymlinks(filepath.Dir(p))
		if err != nil || real != filepath.Dir(p) {
			fmt.Fprintf(out, "skipped, not there any more or behind a link: %s\n", clean(i.File))
			continue
		}
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			fmt.Fprintf(out, "skipped, not there any more or no plain file: %s\n", clean(i.File))
			continue
		}
		if s, err := hunt.HashFile(p); err != nil || s != i.SHA256 {
			fmt.Fprintf(out, "skipped, changed since the scan, scan again: %s\n", clean(i.File))
			continue
		}
		fmt.Fprintf(out, "\n%s  %s\n  %s\n  %d bytes, changed %s, SHA-256 %s\n", i.Severity, clean(i.File), clean(i.Message), st.Size(), st.ModTime().Format("2006-01-02 15:04:05"), i.SHA256)
		if strings.HasPrefix(i.Rule, "hunt-system-file") || i.Rule == "changed-content" {
			fmt.Fprintln(out, "  not moved: the system or the program needs a file here. Put the original back instead.")
			continue
		}
		if !yes {
			fmt.Fprint(out, "  Move it to the case folder? It can be put back. [y/N/q] ")
			if !ask.Scan() {
				fmt.Fprintln(out)
				return moved, ask.Err()
			}
			a := strings.ToLower(strings.TrimSpace(ask.Text()))
			if a == "q" {
				return moved, nil
			}
			if a != "y" && a != "yes" {
				continue
			}
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return moved, err
		}
		n := len(es) + 1
		e := Entry{N: n, From: p, Stored: fmt.Sprintf("%04d-%s.quarantined", n, i.SHA256[:16]), SHA256: i.SHA256, Mode: uint32(st.Mode().Perm()), Modified: st.ModTime(), Moved: time.Now(), Rule: i.Rule, Message: i.Message}
		to := filepath.Join(dir, e.Stored)
		if err := copyFile(p, to); err != nil {
			return moved, err
		}
		if s, err := hunt.HashFile(to); err != nil || s != i.SHA256 {
			return moved, fmt.Errorf("the copy of %s is not equal, the file was left where it is", p)
		}
		es = append(es, e)
		if err := save(dir, es); err != nil { // written before the file goes away
			return moved, err
		}
		if err := os.Remove(p); err != nil {
			return moved, fmt.Errorf("copied, but not moved away: %w", err)
		}
		moved++
		fmt.Fprintf(out, "  moved, number %d\n", n)
	}
	return moved, nil
}

// Restore puts one file ("3") or all files ("all") back.
func Restore(dir, which string, out io.Writer, clean func(string) string) error {
	es, err := load(dir)
	if err != nil {
		return err
	}
	if len(es) == 0 {
		return errors.New("no case in " + dir)
	}
	hit := false
	for k := range es {
		e := &es[k]
		if e.Restored || (which != "all" && which != strconv.Itoa(e.N)) {
			continue
		}
		hit = true
		from := filepath.Join(dir, filepath.Base(e.Stored))
		if s, err := hunt.HashFile(from); err != nil || s != e.SHA256 {
			return fmt.Errorf("number %d: the stored copy is missing or changed", e.N)
		}
		if err := copyFile(from, e.From); err != nil {
			return err
		}
		_ = os.Chmod(e.From, os.FileMode(e.Mode))
		_ = os.Chtimes(e.From, e.Modified, e.Modified)
		e.Restored = true
		if err := save(dir, es); err != nil {
			return err
		}
		fmt.Fprintf(out, "put back: %s\n", clean(e.From))
	}
	if !hit {
		return errors.New("nothing to put back for " + which)
	}
	return nil
}
