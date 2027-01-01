// Package baseline remembers how a folder looked when it was clean and shows
// every difference later. It needs no knowledge about attacks: hidden,
// encrypted or unknown code is found because it was not there before.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Phuc1/stalecopy/internal/hunt"
	"github.com/Phuc1/stalecopy/internal/issue"
)

// List is the content of a baseline file.
type List struct {
	Tool    string            `json:"tool"`
	Made    time.Time         `json:"made"`
	Root    string            `json:"root"`
	Files   map[string]string `json:"files"`   // path -> SHA-256
	Links   map[string]string `json:"links"`   // path -> target
	Skipped []string          `json:"skipped"` // not readable
}

// Make reads a folder. Paths in ignore (prefixes with / separators) are left out.
func Make(root string, ignore []string) (*List, error) {
	l := &List{Tool: "stalecopy", Made: time.Now().UTC().Truncate(time.Second), Root: root, Files: map[string]string{}, Links: map[string]string{}}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		for _, i := range ignore {
			if i = strings.Trim(i, "/"); i != "" && (rel == i || strings.HasPrefix(rel, i+"/")) {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if err != nil {
			if p == root {
				return err
			}
			l.Skipped = append(l.Skipped, rel)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err == nil {
				l.Links[rel] = t
			}
		case d.Type().IsRegular():
			s, err := hunt.HashFile(p)
			if err != nil {
				l.Skipped = append(l.Skipped, rel)
				return nil
			}
			l.Files[rel] = s
		}
		return nil
	})
	return l, err
}

// Load reads a baseline file, or makes the list of a clean folder.
func Load(p string, ignore []string) (*List, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return Make(p, ignore)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	l := &List{}
	if err := json.Unmarshal(b, l); err != nil {
		return nil, err
	}
	if l.Tool != "stalecopy" || len(l.Files) == 0 {
		return nil, errors.New(p + " is not a baseline file")
	}
	return l, nil
}

var runs = map[string]bool{".exe": true, ".dll": true, ".so": true, ".sys": true, ".aspx": true, ".ashx": true, ".asmx": true, ".ascx": true, ".asp": true, ".cshtml": true, ".svc": true, ".php": true, ".phtml": true, ".jsp": true, ".jspx": true, ".war": true, ".jar": true, ".js": true, ".mjs": true, ".py": true, ".pl": true, ".rb": true, ".sh": true, ".ps1": true, ".bat": true, ".cmd": true, ".vbs": true, ".config": true, ".htaccess": true, ".node": true, ".dylib": true, "": true}

// Compare tells what differs from the clean state.
func Compare(clean, now *List, ignore []string) (is []issue.Issue, skipped []string) {
	skip := func(p string) bool {
		for _, i := range ignore {
			if i = strings.Trim(i, "/"); i != "" && (p == i || strings.HasPrefix(p, i+"/")) {
				return true
			}
		}
		return false
	}
	sev := func(p string) issue.Severity {
		if runs[strings.ToLower(path.Ext(p))] || strings.HasPrefix(path.Base(p), ".") {
			return issue.High
		}
		return issue.Low
	}
	gone := 0
	goneEx := ""
	for p, s := range now.Files {
		old, ok := clean.Files[p]
		switch {
		case !ok:
			is = append(is, issue.Issue{Rule: "changed-new-file", Severity: sev(p), File: p, SHA256: s, Message: "was not in the clean state", Fix: "if nobody of you put it there, keep a copy as evidence and remove it"})
		case old != s:
			is = append(is, issue.Issue{Rule: "changed-content", Severity: sev(p), File: p, SHA256: s, Message: "differs from the clean state", Fix: "compare both files, then put the clean one back"})
		}
	}
	for p, t := range now.Links {
		if old, ok := clean.Links[p]; !ok || old != t {
			is = append(is, issue.Issue{Rule: "changed-link", Severity: issue.Medium, File: p, Message: "link to " + t + " was not in the clean state", Fix: "check where it leads"})
		}
	}
	for p := range clean.Files {
		if _, ok := now.Files[p]; !ok && !skip(p) {
			gone++
			if goneEx == "" || p < goneEx {
				goneEx = p
			}
		}
	}
	if gone > 0 {
		s := issue.Low
		if gone*5 > len(clean.Files) {
			s = issue.High
		}
		is = append(is, issue.Issue{Rule: "changed-missing", Severity: s, File: goneEx, Message: fmt.Sprintf("%d of %d files of the clean state are missing, this one is the first", gone, len(clean.Files)), Fix: "put them back from the release"})
	}
	sort.Strings(now.Skipped)
	for _, p := range now.Skipped {
		skipped = append(skipped, p+": cannot read")
	}
	issue.Sort(is)
	return is, skipped
}
