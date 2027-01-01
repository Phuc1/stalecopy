// Command stalecopy finds copied code and packages that miss a known
// security fix. It only reads; it never changes or runs what it scans.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Phuc1/stalecopy/internal/aicheck"
	"github.com/Phuc1/stalecopy/internal/config"
	"github.com/Phuc1/stalecopy/internal/edge"
	"github.com/Phuc1/stalecopy/internal/inventory"
	"github.com/Phuc1/stalecopy/internal/issue"
	"github.com/Phuc1/stalecopy/internal/match"
	"github.com/Phuc1/stalecopy/internal/osv"
	"github.com/Phuc1/stalecopy/internal/report"
	"github.com/Phuc1/stalecopy/internal/respond"
	"github.com/Phuc1/stalecopy/signatures"
)

var version = "dev"

const usage = `stalecopy finds code that misses a known security fix, and settings that open a hole.
It only reads. The one exception is quarantine, and it asks first.

  stalecopy scan  [PATH]                    everything below for one folder: tree, deps, config, ai
  stalecopy tree  [-sigs DIR] [PATH]        find copied source code without a known fix
  stalecopy pull  [-sigs DIR] [ID...|@FILE] download fix commits: the built-in list, or CVE/GHSA/OSV ids,
                                            or exactly one with ID=owner/repo@commit
  stalecopy deps  [PATH]                    check lock files, .NET, Java and Python packages with osv.dev
  stalecopy config [PATH]                   check nginx and HAProxy files
  stalecopy ai    [PATH]                    check model files, MCP servers and AI server settings
  stalecopy host  [-root DIR]               check the operating system packages and .NET runtimes
  stalecopy edge  [-origin IP] [-token T] DOMAIN
                                            check your own domain behind Cloudflare (needs a DNS record as proof)

  Was somebody already in? These look for traces of an attack:
  stalecopy hunt  [PATH]                    web shells, disguised or changed programs, encrypted files,
                                            strange jobs, a Kubernetes export (kubectl get ... -o json)
  stalecopy baseline -o FILE [PATH]         remember the clean state of a folder
  stalecopy compare  -to CLEAN [PATH]       show every difference to a baseline file or a clean folder
  stalecopy logs  [-cdn cloudflare] FILE... stolen passwords, sprays, mass reading (IIS, nginx, Apache,
                                            Cloudflare JSON lines, Entra sign-in CSV)
  stalecopy quarantine -case DIR REPORT     move files of a JSON report away, asks for each one
  stalecopy restore    -case DIR N|all      put them back
  stalecopy version

Options come before the path. Common: -format text|json|sarif  -o FILE  -fail-on missing|review|never
The fix commits are downloaded once. Folder: $STALECOPY_CACHE, or the cache folder of the user.
Exit code: 0 nothing found, 1 something found, 2 error (the answer is not complete)
`

// stdin can be replaced in tests.
var stdin io.Reader = os.Stdin

const (
	exitOK = iota
	exitFound
	exitError
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	code, err := realMain(ctx, os.Args[1:], os.Stdout, os.Stderr, osv.New())
	if err != nil {
		fmt.Fprintln(os.Stderr, "stalecopy:", err)
	}
	stop()
	os.Exit(code)
}

func realMain(ctx context.Context, args []string, stdout, stderr io.Writer, c *osv.Client) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError, nil
	}
	cmd := args[0]
	fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		format  = fl.String("format", "text", "text, json or sarif")
		outFile = fl.String("o", "", "write the report to this file")
		sigs    = fl.String("sigs", "", "folder with your own *.patch files instead of the built-in list")
		ctxMin  = fl.Float64("context", match.DefaultContext, "share of lines around the fix that must match, 0.5 to 1")
		maxFile = fl.Int64("max-file", match.MaxFile, "skip source files larger than this many bytes")
		all     = fl.Bool("all", false, "also list places that are already fixed")
		failOn  = fl.String("fail-on", "missing", "exit 1 on 'missing', 'review' (also unsure copies) or 'never'")
		origin  = fl.String("origin", "", "edge: IP address of your origin server")
		to      = fl.String("to", "", "compare: baseline file or clean folder")
		ignore  = fl.String("ignore", "", "baseline, compare: folders to leave out, separated by commas")
		cdn     = fl.String("cdn", "", "logs: 'cloudflare' reports visitors that did not come through it")
		caseDir = fl.String("case", "", "quarantine, restore: folder for the evidence")
		yes     = fl.Bool("yes", false, "quarantine: do not ask for each file")
		lang    = fl.String("lang", "en", "language of the steps after an attack: en or vi")
		token   = fl.String("token", "", "edge: value of the proof record")
		root    = fl.String("root", "/", "host: mounted file system to read")
		maxFix  = fl.Int("max-files", 40, "pull: ignore commits that change more files than this")
	)
	switch cmd {
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "stalecopy", version)
		return exitOK, nil
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK, nil
	case "pull", "tree", "deps", "host", "scan", "config", "ai", "edge", "hunt", "baseline", "compare", "logs", "quarantine", "restore":
	default:
		fmt.Fprint(stderr, usage)
		return exitError, fmt.Errorf("unknown command %q", cmd)
	}
	if err := fl.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK, nil
		}
		return exitError, nil
	}
	switch *format {
	case "text", "json", "sarif":
	default:
		return exitError, fmt.Errorf("unknown format %q", *format)
	}
	switch *failOn {
	case "missing", "review", "never":
	default:
		return exitError, fmt.Errorf("unknown -fail-on %q", *failOn)
	}
	if *ctxMin < 0.5 || *ctxMin > 1 {
		return exitError, errors.New("-context must be between 0.5 and 1")
	}
	if cmd == "pull" {
		if fl.NArg() == 0 && *sigs == "" {
			dir, notes, err := ensure(ctx, c, stderr)
			if err == nil && len(notes) > 0 {
				err = errors.New(strings.Join(notes, "; "))
			}
			if err != nil {
				return exitError, err
			}
			fmt.Fprintln(stdout, "fix commits are ready in", dir)
			return exitOK, nil
		}
		if *sigs == "" {
			*sigs = "signatures"
		}
		return pull(ctx, c, fl.Args(), *sigs, *maxFix, stderr)
	}

	switch cmd {
	case "quarantine":
		return quarantine(fl.Args(), *caseDir, *yes, stdin, stdout)
	case "restore":
		if fl.NArg() != 1 || *caseDir == "" {
			return exitError, errors.New("restore needs -case DIR and a number or 'all'")
		}
		if err := respond.Restore(*caseDir, fl.Arg(0), stdout, report.Clean); err != nil {
			return exitError, err
		}
		return exitOK, nil
	}
	target := "."
	switch {
	case cmd == "logs":
		if fl.NArg() == 0 {
			return exitError, errors.New("logs needs at least one file, after the options")
		}
		target = fl.Arg(0)
	case cmd == "host":
		target = *root
		if fl.NArg() > 0 {
			return exitError, errors.New("host takes no path, use -root")
		}
	case fl.NArg() == 1:
		target = fl.Arg(0)
	case fl.NArg() > 1:
		return exitError, errors.New("give one path, after the options")
	case cmd == "edge":
		return exitError, errors.New("edge needs a domain, after the options")
	}
	if cmd == "edge" {
		if *token == "" {
			fmt.Fprint(stdout, edge.Proof(target, edge.NewToken()))
			return exitError, errors.New("nothing was checked yet: the proof record is missing")
		}
	} else if st, err := os.Stat(target); err != nil {
		return exitError, err
	} else if cmd == "host" && !st.IsDir() {
		return exitError, fmt.Errorf("%s is not a folder", target)
	}

	if cmd == "hunt" || cmd == "compare" {
		// quarantine needs to find the files again from any folder.
		if abs, err := filepath.Abs(target); err == nil {
			target = abs
		}
	}
	skip := strings.Split(*ignore, ",")
	if cmd == "baseline" {
		return makeBaseline(target, *outFile, skip, stdout)
	}
	d := &report.Doc{Tool: "stalecopy", Version: version, Command: cmd, Target: target}
	rn := &run{ctx: ctx, c: c, d: d, failOn: *failOn}
	var steps []func() error
	tree := func() error {
		dir := *sigs
		if dir == "" {
			var err error
			if dir, d.NotAssessed, err = ensure(ctx, c, stderr); err != nil {
				if cmd == "scan" { // the other checks are still useful
					rn.incomplete("copied source code: " + err.Error())
					return nil
				}
				return err
			}
		}
		return rn.tree(dir, target, *ctxMin, *maxFile)
	}
	deps := func() error { return rn.packages(func() (*inventory.Result, error) { return inventory.Deps(target) }) }
	conf := func() error { return rn.config(target) }
	ai := func() error { return rn.ai(target) }
	switch cmd {
	case "tree":
		steps = append(steps, tree)
	case "deps":
		steps = append(steps, deps)
	case "config":
		steps = append(steps, conf)
	case "ai":
		steps = append(steps, ai)
	case "scan":
		steps = append(steps, tree, deps, conf, ai)
	case "hunt":
		steps = append(steps, func() error { return rn.hunt(target) })
	case "compare":
		steps = append(steps, func() error { return rn.compare(*to, target, skip) })
	case "logs":
		steps = append(steps, func() error { return rn.logs(fl.Args(), *cdn) })
	case "host":
		steps = append(steps, func() error {
			return rn.packages(func() (*inventory.Result, error) { return inventory.Host(target) })
		})
	case "edge":
		steps = append(steps, func() error {
			r, err := edge.New().Run(ctx, target, *origin, *token)
			if err == nil {
				d.Passed = r.Passed
				rn.issues(r.Issues, r.Skipped)
			}
			return err
		})
	}
	for _, f := range steps {
		if err := f(); err != nil {
			return exitError, err
		}
	}
	if err := ctx.Err(); err != nil {
		return exitError, err
	}
	issue.Sort(d.Issues)

	w := stdout
	var f *os.File
	if *outFile != "" {
		var err error
		if f, err = os.Create(*outFile); err != nil {
			return exitError, err
		}
		w = f
	}
	var err error
	switch *format {
	case "json":
		err = report.JSON(w, d)
	case "sarif":
		err = report.SARIF(w, d)
	default:
		report.Text(w, d, *all)
		respond.Plan(w, d.Issues, *lang)
	}
	if f != nil {
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		return exitError, err
	}
	if rn.missing > 0 {
		return exitError, fmt.Errorf("%d check(s) could not run, see NOT CHECKED", rn.missing)
	}
	if rn.found && *failOn != "never" {
		return exitFound, nil
	}
	return exitOK, nil
}

// run collects the answers of several checks in one report.
type run struct {
	ctx     context.Context
	c       *osv.Client
	d       *report.Doc
	failOn  string
	found   bool
	missing int // parts of a full scan that failed
}

// incomplete keeps the rest of a full scan when one part fails. The exit code
// says that the answer is not complete.
func (r *run) incomplete(why string) {
	r.missing++
	r.d.NotAssessed = append(r.d.NotAssessed, why)
}

func (r *run) issues(is []issue.Issue, skipped []string) {
	r.d.Issues = append(r.d.Issues, is...)
	r.d.NotAssessed = append(r.d.NotAssessed, skipped...)
	for _, i := range is {
		if i.Severity.Rank() >= issue.Medium.Rank() {
			r.found = true
		}
	}
}

// tree compares source files with the patches.
func (r *run) tree(sigs, target string, ctxMin float64, maxFile int64) error {
	sg, warn, err := match.Load(sigs)
	r.d.NotAssessed = append(r.d.NotAssessed, warn...)
	if err != nil {
		return fmt.Errorf("%w (run 'stalecopy pull CVE-...' first)", err)
	}
	res, st, err := match.NewIndex(sg, match.Options{Context: ctxMin}).Tree(target, maxFile)
	if err != nil {
		return err
	}
	// One patch often changes a source file and its built copies; the same place
	// is named once.
	seen := map[string]bool{}
	res = slices.DeleteFunc(res, func(x match.Result) bool {
		k := fmt.Sprintf("%s\x00%s\x00%d\x00%s", x.ID, x.File, x.Line, x.Verdict)
		dup := seen[k]
		seen[k] = true
		return dup
	})
	r.d.Copies, r.d.Scanned, r.d.Signatures = res, st.Scanned, len(sg)
	r.d.NotAssessed = append(r.d.NotAssessed, st.Skipped...)
	if st.Scanned == 0 {
		r.d.NotAssessed = append(r.d.NotAssessed, "no source file of a supported language was found")
	}
	for _, x := range res {
		if !x.Superseded && (x.Verdict == match.Missing || x.Verdict == match.Partial || (r.failOn == "review" && x.Verdict == match.Review)) {
			r.found = true
		}
	}
	return nil
}

func (r *run) packages(read func() (*inventory.Result, error)) error {
	inv, err := read()
	if err != nil {
		return err
	}
	r.issues(inv.Issues, inv.NotAssessed)
	r.d.Packages = len(inv.Packages)
	if len(inv.Packages) == 0 {
		r.d.NotAssessed = append(r.d.NotAssessed, "no package list was found")
		return nil
	}
	if r.d.Findings, err = r.c.Query(r.ctx, inv.Packages); err != nil {
		if r.d.Command == "scan" {
			r.d.Findings = nil
			r.incomplete("known vulnerabilities of packages: osv.dev did not answer: " + err.Error())
			return nil
		}
		return fmt.Errorf("osv.dev did not answer completely, no result: %w", err)
	}
	if len(r.d.Findings) > 0 {
		r.found = true
		if err := r.c.MarkKEV(r.ctx, r.d.Findings); err != nil {
			r.d.NotAssessed = append(r.d.NotAssessed, "CISA list of exploited CVEs: "+err.Error())
		}
	}
	return nil
}

func (r *run) config(target string) error {
	is, n, skipped, err := config.Tree(target)
	if err != nil {
		return err
	}
	r.issues(is, skipped)
	r.d.Configs = n
	if n == 0 {
		r.d.NotAssessed = append(r.d.NotAssessed, "no nginx or HAProxy file was found")
	}
	return nil
}

func (r *run) ai(target string) error {
	a, err := aicheck.Tree(target)
	if err != nil {
		return err
	}
	r.issues(a.Issues, a.Skipped)
	r.d.Models = a.Models
	return nil
}

func pull(ctx context.Context, c *osv.Client, args []string, dir string, maxFiles int, stderr io.Writer) (int, error) {
	var ids []string
	for _, a := range args {
		f, ok := strings.CutPrefix(a, "@")
		if !ok {
			ids = append(ids, a)
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return exitError, err
		}
		ids = append(ids, signatures.Entries(string(b))...)
	}
	if len(ids) == 0 {
		return exitError, errors.New("pull needs at least one id")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return exitError, err
	}
	bad := 0
	for _, id := range ids {
		files, warn, err := c.Pull(ctx, id, dir, maxFiles)
		for _, w := range warn {
			fmt.Fprintln(stderr, "warning:", w)
		}
		if err != nil {
			bad++
			fmt.Fprintln(stderr, "error:", err)
			continue
		}
		fmt.Fprintf(stderr, "%s: %d patch(es)\n", id, len(files))
	}
	if bad > 0 {
		return exitError, fmt.Errorf("%d of %d id(s) have no patch and will NOT be checked", bad, len(ids))
	}
	return exitOK, nil
}
