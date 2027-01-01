// Package issue holds findings that are not about a single CVE: settings,
// end of life versions, unsafe model files.
package issue

import (
	"fmt"
	"regexp"
	"sort"
)

// Severity orders findings. Info never changes the exit code.
type Severity string

const (
	High   Severity = "HIGH"
	Medium Severity = "MEDIUM"
	Low    Severity = "LOW"
	Info   Severity = "INFO"
)

// Rank is larger for worse findings.
func (s Severity) Rank() int {
	switch s {
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// Issue is one finding.
type Issue struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
	// SHA256 is set for a file that may be moved to quarantine.
	SHA256 string `json:"sha256,omitempty"`
}

// Sort puts the worst first.
func Sort(is []Issue) {
	sort.SliceStable(is, func(i, j int) bool {
		a, b := is[i], is[j]
		if a.Severity != b.Severity {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Rule < b.Rule
	})
}

var sample = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:tests?|testdata|unittests?|examples?|samples?|docs?|benchmarks?|reg-tests)(?:[/_.-]|$)`)

// Calm turns findings in tests, examples and documentation into notes, and
// joins equal findings of one file. Nobody reads a list with 400 equal lines.
func Calm(is []Issue) []Issue {
	at, more := map[string]int{}, map[int]int{}
	out := is[:0:0]
	for _, i := range is {
		if sample.MatchString(i.File) {
			i.Severity = Info
		}
		k := i.Rule + "\x00" + i.File
		if j, ok := at[k]; ok && i.Line > 0 {
			more[j]++
			if i.Severity.Rank() > out[j].Severity.Rank() {
				out[j] = i
			}
			continue
		}
		at[k] = len(out)
		out = append(out, i)
	}
	for j, n := range more {
		out[j].Message += fmt.Sprintf(" (and %d more in this file)", n)
	}
	return out
}
