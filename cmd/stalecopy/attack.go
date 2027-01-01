package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Phuc1/stalecopy/internal/baseline"
	"github.com/Phuc1/stalecopy/internal/edge"
	"github.com/Phuc1/stalecopy/internal/hunt"
	"github.com/Phuc1/stalecopy/internal/logs"
	"github.com/Phuc1/stalecopy/internal/report"
	"github.com/Phuc1/stalecopy/internal/respond"
)

func (r *run) hunt(target string) error {
	h, err := hunt.Tree(target)
	if err != nil {
		return err
	}
	r.issues(h.Issues, h.Skipped)
	r.d.Files = h.Files
	if st, err := os.Stat(target); err == nil && !st.IsDir() {
		r.d.Target = filepath.Dir(target)
	}
	return nil
}

func (r *run) compare(to, target string, skip []string) error {
	if to == "" {
		return errors.New("compare needs -to with a baseline file or a clean folder")
	}
	clean, err := baseline.Load(to, skip)
	if err != nil {
		return err
	}
	now, err := baseline.Make(target, skip)
	if err != nil {
		return err
	}
	r.issues(baseline.Compare(clean, now, skip))
	r.d.Files = len(now.Files)
	return nil
}

func (r *run) logs(files []string, cdn string) error {
	var ps []netip.Prefix
	switch cdn {
	case "":
	case "cloudflare":
		var err error
		if ps, err = edge.New().Cloudflare(r.ctx); err != nil {
			r.incomplete("visitors around the CDN: " + err.Error())
		}
	default:
		return fmt.Errorf("unknown -cdn %q", cdn)
	}
	for _, f := range files {
		l, err := logs.Open(f, ps)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		r.issues(l.Issues, l.Skipped)
		r.d.Files += l.Lines
	}
	return nil
}

func makeBaseline(target, out string, skip []string, stdout io.Writer) (int, error) {
	if out == "" {
		return exitError, errors.New("baseline needs -o FILE. Keep that file on another machine: who changes the folder could change the list as well")
	}
	l, err := baseline.Make(target, skip)
	if err != nil {
		return exitError, err
	}
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return exitError, err
	}
	if err := os.WriteFile(out, b, 0o600); err != nil {
		return exitError, err
	}
	fmt.Fprintf(stdout, "%d files remembered in %s. Keep it on another machine.\n", len(l.Files), out)
	if len(l.Skipped) > 0 {
		return exitError, fmt.Errorf("%d file(s) could not be read and are not in the list: %s", len(l.Skipped), strings.Join(l.Skipped[:min(3, len(l.Skipped))], ", "))
	}
	return exitOK, nil
}

func quarantine(args []string, dir string, yes bool, in io.Reader, out io.Writer) (int, error) {
	if len(args) != 1 || dir == "" {
		return exitError, errors.New("quarantine needs -case DIR and a report made with: stalecopy hunt -format json -o report.json PATH")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return exitError, err
	}
	var d report.Doc
	if err := json.Unmarshal(b, &d); err != nil {
		return exitError, err
	}
	if d.Tool != "stalecopy" || (d.Command != "hunt" && d.Command != "compare") {
		return exitError, errors.New("this is not a report of hunt or compare")
	}
	n, err := respond.Quarantine(d.Target, dir, d.Issues, yes, in, out, report.Clean)
	fmt.Fprintf(out, "\n%d file(s) moved to %s. Put back with: stalecopy restore -case DIR N|all\n", n, dir)
	if err != nil {
		return exitError, err
	}
	return exitOK, nil
}
