// Package report prints results as text, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Phuc1/stalecopy/internal/issue"
	"github.com/Phuc1/stalecopy/internal/match"
	"github.com/Phuc1/stalecopy/internal/osv"
)

// Doc is the JSON output.
type Doc struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	Command     string         `json:"command"`
	Target      string         `json:"target"`
	Copies      []match.Result `json:"copies,omitempty"`
	Packages    int            `json:"packages_checked,omitempty"`
	Findings    []osv.Finding  `json:"findings,omitempty"`
	Issues      []issue.Issue  `json:"issues,omitempty"`
	Configs     int            `json:"config_files_checked,omitempty"`
	Models      int            `json:"model_files_opened,omitempty"`
	Files       int            `json:"files_or_lines_read,omitempty"`
	Passed      []string       `json:"passed,omitempty"`
	Scanned     int            `json:"files_scanned,omitempty"`
	Signatures  int            `json:"signatures,omitempty"`
	NotAssessed []string       `json:"not_assessed"`
}

// clean removes control characters: names come from untrusted trees and could
// carry terminal escape codes or fake workflow commands.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
	return strings.ReplaceAll(s, "::", ": :")
}

var (
	patchName = regexp.MustCompile(`^.+?__([A-Za-z0-9-]+)_([A-Za-z0-9._-]+)__([0-9a-f]{12})\.patch$`)
	safePath  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/+-]*$`)
)

// howToFix names the fix commit and, when the copy has the folder layout of the
// original, the command that applies it. File names come from an untrusted tree,
// so a command is only printed for plain names.
func howToFix(r match.Result) (link, cmd string) {
	m := patchName.FindStringSubmatch(r.Patch)
	if m == nil {
		return "", ""
	}
	link = "https://github.com/" + m[1] + "/" + m[2] + "/commit/" + m[3] + ".patch"
	dir, ok := strings.CutSuffix(r.File, r.Upstream)
	if !ok || !safePath.MatchString(r.File) || strings.Contains(r.File, "..") || (dir != "" && !strings.HasSuffix(dir, "/")) {
		return link, ""
	}
	if dir = strings.TrimSuffix(dir, "/"); dir != "" {
		dir = " --directory=" + dir
	}
	return link, "git apply" + dir + " --include=" + r.File + " fix.patch"
}

// Clean makes a name from an untrusted tree safe to print.
func Clean(s string) string { return clean(s) }

// Text prints a table for people.
func Text(w io.Writer, d *Doc, all bool) {
	fixed, old, shown := 0, 0, 0
	for _, r := range d.Copies {
		if r.Verdict == match.Fixed {
			fixed++
		}
		if r.Superseded {
			old++
		}
		if !all && (r.Verdict == match.Fixed || r.Superseded) {
			continue
		}
		shown++
		loc := r.File
		if r.Line > 0 {
			loc = fmt.Sprintf("%s:%d", r.File, r.Line)
		}
		fmt.Fprintf(w, "%-12s %-18s %s\n%14s%d of %d hunks without the fix, %d fixed, %d changed by others; patch %s\n",
			r.Verdict, clean(r.ID), clean(loc), "", r.MissingHunks, r.TotalHunks, r.FixedHunks, r.ReviewHunks, clean(r.Patch))
		if r.Verdict == match.Fixed {
			continue
		}
		if link, cmd := howToFix(r); link != "" {
			fmt.Fprintf(w, "%14sfix: update the library, or save %s as fix.patch\n", "", link)
			if cmd != "" && r.Verdict != match.Review {
				fmt.Fprintf(w, "%14s     and run: %s\n", "", cmd)
			}
		}
	}
	for _, f := range d.Findings {
		shown++
		k := ""
		if f.KEV {
			k = "  KNOWN EXPLOITED"
		}
		fix := "no fixed version in OSV"
		if len(f.FixedIn) > 0 {
			fix = "fixed in " + strings.Join(f.FixedIn, ", ")
		}
		fmt.Fprintf(w, "%-10s %s %s  %s%s\n%11s%s; %s; %s\n", clean(f.Ecosystem), clean(f.Name), clean(f.Version), clean(f.ID), k,
			"", clean(strings.Join(f.Aliases, ", ")), clean(fix), clean(f.Source))
	}
	infos := 0
	for _, i := range d.Issues {
		if i.Severity == issue.Info && !all {
			infos++
			continue
		}
		shown++
		loc := i.File
		if i.Line > 0 {
			loc = fmt.Sprintf("%s:%d", i.File, i.Line)
		}
		fmt.Fprintf(w, "%-7s %s  %s\n%8s%s\n%8sfix: %s\n", i.Severity, clean(i.Rule), clean(loc), "", clean(i.Message), "", clean(i.Fix))
	}
	for _, p := range d.Passed {
		fmt.Fprintln(w, "ok     ", clean(p))
	}
	if shown+len(d.Passed) > 0 {
		fmt.Fprintln(w)
	}
	in := func(cmds ...string) bool { return slices.Contains(cmds, d.Command) }
	if in("tree") || d.Signatures > 0 {
		places := 0
		for _, r := range d.Copies {
			if r.Verdict != match.Fixed && !r.Superseded {
				places++
			}
		}
		fmt.Fprintf(w, "%d source file(s) compared with %d patch(es): %d place(s) without the fix or unsure, %d already fixed, %d explained by a later fix.\n", d.Scanned, d.Signatures, places, fixed, old)
		if places == 0 {
			fmt.Fprintln(w, "No stale copy found for these patches. This says nothing about other vulnerabilities.")
		}
	}
	if in("deps", "host", "scan") {
		fmt.Fprintf(w, "%d package(s) checked, %d finding(s).\n", d.Packages, len(d.Findings))
	}
	if in("config", "scan") {
		fmt.Fprintf(w, "%d nginx or HAProxy file(s) checked.\n", d.Configs)
	}
	if in("ai", "scan") {
		fmt.Fprintf(w, "%d model file(s) opened. This is a filter for known tricks, not a proof that a model is safe.\n", d.Models)
	}
	if in("hunt", "compare") {
		fmt.Fprintf(w, "%d file(s) looked at.\n", d.Files)
	}
	if in("hunt") {
		fmt.Fprintln(w, "No finding does not mean clean: code only in memory, unknown tricks and real accounts in wrong hands leave nothing here. Compare with a clean copy (compare) and read the logs (logs).")
	}
	if in("logs") {
		fmt.Fprintf(w, "%d log line(s) read.\n", d.Files)
	}
	if infos > 0 {
		fmt.Fprintf(w, "%d note(s) hidden, show them with -all.\n", infos)
	}
	if len(d.NotAssessed) > 0 {
		fmt.Fprintln(w, "NOT CHECKED:")
		partly := 0
		for _, s := range d.NotAssessed {
			if !all && strings.HasSuffix(s, match.TooLittle) {
				partly++
				continue
			}
			fmt.Fprintln(w, "  -", clean(s))
		}
		if partly > 0 {
			fmt.Fprintf(w, "  - small parts of %d fixes: too little text around them to search for (names with -all)\n", partly)
		}
	}
}

// JSON prints everything.
func JSON(w io.Writer, d *Doc) error {
	if d.NotAssessed == nil {
		d.NotAssessed = []string{}
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(d)
}

const osvPage = "https://osv.dev/vulnerability/"

type obj = map[string]any

// SARIF prints results for GitHub code scanning.
func SARIF(w io.Writer, d *Doc) error {
	rules, results := []obj{}, []obj{}
	seen := map[string]bool{}
	rule := func(id, text, help string) {
		if !seen[id] {
			seen[id] = true
			rules = append(rules, obj{"id": id, "shortDescription": obj{"text": text}, "helpUri": help})
		}
	}
	add := func(id, level, file string, line int, text string) {
		results = append(results, obj{
			"ruleId": id, "level": level, "message": obj{"text": text},
			"locations": []obj{{"physicalLocation": obj{"artifactLocation": obj{"uri": file}, "region": obj{"startLine": max(1, line)}}}},
		})
	}
	for _, r := range d.Copies {
		if r.Verdict == match.Fixed || r.Superseded {
			continue
		}
		level := "error"
		if r.Verdict == match.Review {
			level = "note"
		}
		rule(r.ID, "Copied code without the fix for "+r.ID, osvPage+r.ID)
		add(r.ID, level, r.File, r.Line, fmt.Sprintf("%s: %d of %d hunks of %s (%s) are without the fix.", r.Verdict, r.MissingHunks, r.TotalHunks, r.Patch, r.Upstream))
	}
	for _, f := range d.Findings {
		rule(f.ID, f.ID+" "+f.Summary, osvPage+f.ID)
		level := "warning"
		if f.KEV {
			level = "error"
		}
		add(f.ID, level, f.Source, 1, fmt.Sprintf("%s %s is affected by %s. Fixed in: %s", f.Name, f.Version, f.ID, strings.Join(f.FixedIn, ", ")))
	}
	levels := map[issue.Severity]string{issue.High: "error", issue.Medium: "warning", issue.Low: "note"}
	for _, i := range d.Issues {
		if l := levels[i.Severity]; l != "" {
			rule(i.Rule, i.Rule, "https://github.com/Phuc1/stalecopy#what-the-rules-mean")
			add(i.Rule, l, i.File, i.Line, i.Message+". Fix: "+i.Fix)
		}
	}
	notes := []obj{}
	for _, s := range d.NotAssessed {
		notes = append(notes, obj{"level": "note", "message": obj{"text": "not checked: " + s}})
	}
	return json.NewEncoder(w).Encode(obj{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []obj{{
			"tool":        obj{"driver": obj{"name": "stalecopy", "version": d.Version, "informationUri": "https://github.com/Phuc1/stalecopy", "rules": rules}},
			"invocations": []obj{{"executionSuccessful": true, "toolExecutionNotifications": notes}},
			"results":     results,
		}},
	})
}
