// Package report prints results as text, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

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
	if shown > 0 {
		fmt.Fprintln(w)
	}
	switch d.Command {
	case "tree":
		fmt.Fprintf(w, "%d file(s) compared with %d patch(es): %d place(s) listed, %d already fixed, %d explained by a later fix.\n", d.Scanned, d.Signatures, shown, fixed, old)
		if shown == 0 {
			fmt.Fprintln(w, "No stale copy found for these patches. This says nothing about other vulnerabilities.")
		}
	default:
		fmt.Fprintf(w, "%d package(s) checked, %d finding(s).\n", d.Packages, len(d.Findings))
	}
	if len(d.NotAssessed) > 0 {
		fmt.Fprintln(w, "NOT CHECKED:")
		for _, s := range d.NotAssessed {
			fmt.Fprintln(w, "  -", clean(s))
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

type obj = map[string]any

// SARIF prints results for GitHub code scanning.
func SARIF(w io.Writer, d *Doc) error {
	rules, results := []obj{}, []obj{}
	seen := map[string]bool{}
	rule := func(id, text string) {
		if !seen[id] {
			seen[id] = true
			rules = append(rules, obj{"id": id, "shortDescription": obj{"text": text}, "helpUri": "https://osv.dev/vulnerability/" + id})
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
		rule(r.ID, "Copied code without the fix for "+r.ID)
		add(r.ID, level, r.File, r.Line, fmt.Sprintf("%s: %d of %d hunks of %s (%s) are without the fix.", r.Verdict, r.MissingHunks, r.TotalHunks, r.Patch, r.Upstream))
	}
	for _, f := range d.Findings {
		rule(f.ID, f.ID+" "+f.Summary)
		level := "warning"
		if f.KEV {
			level = "error"
		}
		add(f.ID, level, f.Source, 1, fmt.Sprintf("%s %s is affected by %s. Fixed in: %s", f.Name, f.Version, f.ID, strings.Join(f.FixedIn, ", ")))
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
