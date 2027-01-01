package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Phuc1/stalecopy/internal/osv"
	"github.com/Phuc1/stalecopy/signatures"
)

// builtin can be replaced in tests.
var builtin = signatures.List

// ensure returns the folder with the patches of the built-in list and
// downloads what is missing. Later runs need no network.
func ensure(ctx context.Context, c *osv.Client, stderr io.Writer) (dir string, notes []string, err error) {
	base := os.Getenv("STALECOPY_CACHE")
	if base == "" {
		if base, err = os.UserCacheDir(); err != nil {
			return "", nil, fmt.Errorf("no cache folder, set STALECOPY_CACHE: %w", err)
		}
		base = filepath.Join(base, "stalecopy")
	}
	dir = filepath.Join(base, signatures.Key(builtin))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", nil, err
	}
	var todo []string
	for _, e := range signatures.Entries(builtin) {
		if name, ok := osv.PinnedName(e); ok {
			if st, err := os.Stat(filepath.Join(dir, name)); err == nil && st.Size() > 0 {
				continue
			}
		}
		todo = append(todo, e)
	}
	if len(todo) == 0 {
		return dir, nil, nil
	}
	fmt.Fprintf(stderr, "downloading %d fix commits from github.com to %s (only the first time)\n", len(todo), dir)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		jobs = make(chan string)
		bad  []string
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range jobs {
				_, warn, err := c.Pull(ctx, e, dir, 40)
				if err == nil {
					continue
				}
				mu.Lock()
				id, _, _ := strings.Cut(e, "=")
				bad = append(bad, id)
				if len(notes) == 0 {
					notes = append(notes, "first download error: "+strings.Join(append(warn, err.Error()), "; "))
				}
				mu.Unlock()
			}
		}()
	}
	for _, e := range todo {
		jobs <- e
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if len(bad) == len(signatures.Entries(builtin)) {
		return "", nil, errors.New("no fix commit could be downloaded; " + notes[0])
	}
	if len(bad) > 0 {
		notes = append(notes, fmt.Sprintf("%d fix(es) not downloaded, NOT searched for: %s", len(bad), strings.Join(bad, ", ")))
	}
	return dir, notes, nil
}
