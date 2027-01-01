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
	"strings"

	"github.com/Phuc1/stalecopy/internal/inventory"
	"github.com/Phuc1/stalecopy/internal/match"
	"github.com/Phuc1/stalecopy/internal/osv"
	"github.com/Phuc1/stalecopy/internal/report"
)

var version = "dev"

const usage = `stalecopy finds code that misses a known security fix. It only reads.

  stalecopy pull  [-sigs DIR] ID...|@FILE   download the fix commits of CVE/GHSA/OSV ids,
                                            or exactly one with ID=owner/repo@commit
  stalecopy tree  [-sigs DIR] [PATH]        find copied source code without these fixes
  stalecopy deps  [PATH]                    check lock files and installed Python packages with osv.dev
  stalecopy host  [-root DIR]               check the operating system packages with osv.dev
  stalecopy version

Common options: -format text|json|sarif  -o FILE
Exit code: 0 nothing found, 1 something found, 2 error (the answer is not complete)
`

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
		sigs    = fl.String("sigs", "signatures", "folder with *.patch files")
		ctxMin  = fl.Float64("context", match.DefaultContext, "share of lines around the fix that must match, 0.5 to 1")
		maxFile = fl.Int64("max-file", match.MaxFile, "skip source files larger than this many bytes")
		all     = fl.Bool("all", false, "also list places that are already fixed")
		failOn  = fl.String("fail-on", "missing", "tree: exit 1 on 'missing', 'review' or 'never'")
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
	case "pull", "tree", "deps", "host":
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
		return pull(ctx, c, fl.Args(), *sigs, *maxFix, stderr)
	}

	target := "."
	switch {
	case cmd == "host":
		target = *root
		if fl.NArg() > 0 {
			return exitError, errors.New("host takes no path, use -root")
		}
	case fl.NArg() == 1:
		target = fl.Arg(0)
	case fl.NArg() > 1:
		return exitError, errors.New("give one path, after the options")
	}
	if st, err := os.Stat(target); err != nil {
		return exitError, err
	} else if cmd == "host" && !st.IsDir() {
		return exitError, fmt.Errorf("%s is not a folder", target)
	}

	d := &report.Doc{Tool: "stalecopy", Version: version, Command: cmd, Target: target}
	code := exitOK
	if cmd == "tree" {
		sg, warn, err := match.Load(*sigs)
		d.NotAssessed = warn
		if err != nil {
			return exitError, fmt.Errorf("%w (run 'stalecopy pull CVE-...' first)", err)
		}
		res, st, err := match.NewIndex(sg, match.Options{Context: *ctxMin}).Tree(target, *maxFile)
		if err != nil {
			return exitError, err
		}
		d.Copies, d.Scanned, d.Signatures = res, st.Scanned, len(sg)
		d.NotAssessed = append(d.NotAssessed, st.Skipped...)
		if st.Scanned == 0 {
			d.NotAssessed = append(d.NotAssessed, "no source file of a supported language was found")
		}
		for _, r := range res {
			if *failOn == "never" || r.Superseded {
				continue
			}
			if r.Verdict == match.Missing || r.Verdict == match.Partial || (*failOn == "review" && r.Verdict == match.Review) {
				code = exitFound
			}
		}
	} else {
		var inv *inventory.Result
		var err error
		if cmd == "host" {
			inv, err = inventory.Host(target)
		} else {
			inv, err = inventory.Deps(target)
		}
		if err != nil {
			return exitError, err
		}
		d.Packages, d.NotAssessed = len(inv.Packages), inv.NotAssessed
		if len(inv.Packages) > 0 {
			if d.Findings, err = c.Query(ctx, inv.Packages); err != nil {
				return exitError, fmt.Errorf("osv.dev did not answer completely, no result: %w", err)
			}
		} else {
			d.NotAssessed = append(d.NotAssessed, "no package list was found")
		}
		if len(d.Findings) > 0 {
			if err := c.MarkKEV(ctx, d.Findings); err != nil {
				d.NotAssessed = append(d.NotAssessed, "CISA list of exploited CVEs: "+err.Error())
			}
			if *failOn != "never" {
				code = exitFound
			}
		}
	}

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
	}
	if f != nil {
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		return exitError, err
	}
	return code, nil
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
		for _, l := range strings.Split(string(b), "\n") {
			l, _, _ = strings.Cut(l, "#")
			ids = append(ids, strings.Fields(l)...)
		}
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
