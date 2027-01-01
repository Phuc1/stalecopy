package match

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/Phuc1/stalecopy/internal/patch"
)

// MaxFile is the largest file that is read. Larger ones are counted as skipped.
const MaxFile = 16 << 20 // the sqlite3.c amalgamation is about 9 MB

// Stats says what was covered, so that "no finding" can be judged.
type Stats struct {
	Scanned int      `json:"files_scanned"`
	Skipped []string `json:"files_not_scanned"`
}

// TooLittle ends the warning about places of a patch that cannot be searched for.
const TooLittle = "have too little context and are not checked"

// Load reads every *.patch and *.diff file of a directory. The ID is the file
// name up to "__" (or up to the extension).
func Load(dir string) (sigs []*patch.Signature, warn []string, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range ents {
		ext := filepath.Ext(e.Name())
		if e.IsDir() || (ext != ".patch" && ext != ".diff") {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		id, _, _ := strings.Cut(strings.TrimSuffix(e.Name(), ext), "__")
		s, err := patch.Parse(f, id, e.Name())
		f.Close()
		if err != nil {
			warn = append(warn, err.Error())
			continue
		}
		if len(s.Hunks) == 0 {
			warn = append(warn, fmt.Sprintf("%s: no usable hunk, this patch is NOT checked", e.Name()))
			continue
		}
		if s.Unusable > 0 {
			warn = append(warn, fmt.Sprintf("%s: %d hunk(s) %s", e.Name(), s.Unusable, TooLittle))
		}
		sigs = append(sigs, s)
	}
	if len(sigs) == 0 {
		return nil, warn, errors.New("no usable signature in " + dir)
	}
	return sigs, warn, nil
}

// Tree compares all source files below root. Symlinks are not followed and
// nothing from the tree is executed.
func (ix *Index) Tree(root string, maxFile int64) ([]Result, Stats, error) {
	type job struct{ path, rel string }
	var (
		jobs = make(chan job)
		mu   sync.Mutex
		wg   sync.WaitGroup
		out  []Result
		st   Stats
	)
	skip := func(rel, why string) {
		mu.Lock()
		st.Skipped = append(st.Skipped, rel+": "+why)
		mu.Unlock()
	}
	for range runtime.NumCPU() {
		wg.Go(func() {
			for j := range jobs {
				data, err := os.ReadFile(j.path)
				if err != nil {
					skip(j.rel, "cannot read")
					continue
				}
				res := ix.File(j.rel, data)
				mu.Lock()
				st.Scanned++
				out = append(out, res...)
				mu.Unlock()
			}
		})
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, e := filepath.Rel(root, p)
		if e != nil || rel == "." {
			rel = filepath.Base(p)
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == root {
				return err
			}
			skip(rel, "cannot read")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && (d.Name() == ".git" || d.Name() == ".hg" || d.Name() == ".svn") {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || patch.Family(d.Name()) == "" {
			return nil
		}
		if in, err := d.Info(); err == nil && in.Size() > maxFile {
			skip(rel, "larger than -max-file")
			return nil
		}
		jobs <- job{p, rel}
		return nil
	})
	close(jobs)
	wg.Wait()
	fixed := map[string]bool{}
	for _, r := range out {
		if r.Verdict == Fixed {
			fixed[r.ID+"\x00"+r.File] = true
		}
	}
	for i := range out {
		if r := &out[i]; r.Verdict == Review && fixed[r.ID+"\x00"+r.File] {
			r.Superseded = true
		}
	}
	sort.Strings(st.Skipped)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if r, q := order(a.Verdict), order(b.Verdict); r != q {
			return r < q
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Patch+a.Upstream < b.Patch+b.Upstream
	})
	return out, st, err
}

func order(v Verdict) int {
	switch v {
	case Missing:
		return 0
	case Partial:
		return 1
	case Review:
		return 2
	}
	return 3
}
