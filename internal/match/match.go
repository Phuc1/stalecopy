// Package match looks for the old, unfixed side of a patch in source files.
package match

import (
	"path"
	"sort"
	"strconv"

	"github.com/Phuc1/stalecopy/internal/patch"
)

// Verdict of one hunk or one file.
type Verdict string

const (
	Missing Verdict = "MISSING_FIX" // old code is there, the fix is not
	Partial Verdict = "PARTIAL_FIX" // some hunks fixed, some not
	Review  Verdict = "REVIEW"      // same place, but changed by somebody
	Fixed   Verdict = "FIXED"
	none    Verdict = ""
)

// Result is what one signature says about one file.
type Result struct {
	ID       string  `json:"id"`
	Patch    string  `json:"patch"`
	File     string  `json:"file"`
	Line     int     `json:"line"`
	Verdict  Verdict `json:"verdict"`
	Upstream string  `json:"upstream_file"`
	// Hunks seen in this file, by verdict, out of all usable hunks the patch
	// has for the upstream file.
	MissingHunks int `json:"missing_hunks"`
	FixedHunks   int `json:"fixed_hunks"`
	ReviewHunks  int `json:"review_hunks"`
	TotalHunks   int `json:"total_hunks"`
	// Superseded marks a REVIEW that a later patch of the same ID explains:
	// that later fix is present in this file.
	Superseded bool `json:"superseded,omitempty"`
}

// Options tune the comparison.
type Options struct {
	// Context is the share of unchanged lines around the fix that must be
	// found again (0..1). Lower finds more modified copies and more noise.
	Context float64
}

// DefaultContext was chosen on the tagged releases listed in docs/VALIDATION.md.
const DefaultContext = 0.7

// reviewSlack widens the search for places that are only worth a look.
const reviewSlack = 0.85

type hunkRef struct {
	sig  int
	hunk int
	old  []patch.Entry
	new  []patch.Entry
	weak map[string]bool // changed lines that prove nothing: common, or also in the context
	need int             // distinct lines that must be present before the slow comparison
}

// Index holds all signatures, searchable by line.
type Index struct {
	sigs  []*patch.Signature
	hunks []hunkRef
	byLn  map[string][]int // family+line -> hunks
	total map[string]int   // sig|file -> usable hunks
	opt   Options
}

// NewIndex prepares signatures for searching.
func NewIndex(sigs []*patch.Signature, opt Options) *Index {
	if opt.Context <= 0 || opt.Context > 1 {
		opt.Context = DefaultContext
	}
	ix := &Index{sigs: sigs, byLn: map[string][]int{}, total: map[string]int{}, opt: opt}
	for si, s := range sigs {
		for hi := range s.Hunks {
			h := &s.Hunks[hi]
			r := hunkRef{sig: si, hunk: hi, old: h.Side(patch.Removed), new: h.Side(patch.Added)}
			seen := map[string]bool{}
			ctx := 0
			for _, e := range h.Entries {
				if seen[e.Text] || patch.Low(e.Text) {
					continue
				}
				seen[e.Text] = true
				if e.Kind == patch.Context {
					ctx++
				}
				k := h.Family + "\x00" + e.Text
				ix.byLn[k] = append(ix.byLn[k], len(ix.hunks))
			}
			r.weak = weakLines(h)
			r.need = max(2, int(float64(ctx)*opt.Context*reviewSlack))
			ix.hunks = append(ix.hunks, r)
			ix.total[key(si, h.File)]++
		}
	}
	return ix
}

func weakLines(h *patch.Hunk) map[string]bool {
	ctx := map[string]bool{}
	for _, e := range h.Entries {
		if e.Kind == patch.Context {
			ctx[e.Text] = true
		}
	}
	weak := map[string]bool{}
	strong := map[patch.Kind]bool{}
	for _, e := range h.Entries {
		if e.Kind == patch.Context {
			continue
		}
		if ctx[e.Text] || patch.Low(e.Text) {
			weak[e.Text] = true
		} else {
			strong[e.Kind] = true
		}
	}
	// A side made only of weak lines has nothing better to go by.
	for _, e := range h.Entries {
		if e.Kind != patch.Context && !strong[e.Kind] {
			delete(weak, e.Text)
		}
	}
	return weak
}

func key(sig int, file string) string { return strconv.Itoa(sig) + "|" + file }

// File compares one file with every signature.
func (ix *Index) File(name string, data []byte) []Result {
	fam := patch.Family(name)
	if fam == "" {
		return nil
	}
	lines := patch.ReadLines(data, fam)
	if len(lines) < patch.MinLines {
		return nil
	}
	pos := map[string][]int{}
	for i, l := range lines {
		pos[l.Text] = append(pos[l.Text], i)
	}
	hits := map[int]int{}
	for t := range pos {
		for _, h := range ix.byLn[fam+"\x00"+t] {
			hits[h]++
		}
	}
	agg := map[string]*Result{}
	for hi, n := range hits {
		r := &ix.hunks[hi]
		if n < r.need {
			continue
		}
		s := ix.sigs[r.sig]
		up := s.Hunks[r.hunk].File
		v, ln := ix.hunk(r, lines, pos, path.Base(up) == path.Base(name))
		if v == none {
			continue
		}
		k := key(r.sig, up)
		a := agg[k]
		if a == nil {
			a = &Result{ID: s.ID, Patch: s.Source, File: name, Upstream: up, TotalHunks: ix.total[k]}
			agg[k] = a
		}
		switch v {
		case Missing:
			a.MissingHunks++
			if a.MissingHunks == 1 || ln < a.Line {
				a.Line = ln
			}
		case Fixed:
			a.FixedHunks++
		case Review:
			a.ReviewHunks++
			if a.Line == 0 {
				a.Line = ln
			}
		}
	}
	out := make([]Result, 0, len(agg))
	for _, a := range agg {
		switch {
		case a.MissingHunks > 0 && a.FixedHunks > 0:
			a.Verdict = Partial
		case a.MissingHunks > 0:
			a.Verdict = Missing
		case a.FixedHunks > 0:
			a.Verdict = Fixed
		default:
			a.Verdict = Review
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		if out[i].Patch != out[j].Patch {
			return out[i].Patch < out[j].Patch
		}
		return out[i].Upstream < out[j].Upstream
	})
	return out
}

// hunk decides on one hunk. It tries the most likely places and keeps the
// strongest answer: a second, unfixed copy in the same file must not be hidden
// by a fixed one.
func (ix *Index) hunk(r *hunkRef, lines []patch.Line, pos map[string][]int, sameName bool) (Verdict, int) {
	votes := map[int]int{}
	vote := func(side []patch.Entry) {
		for i, e := range side {
			p := pos[e.Text]
			if patch.Low(e.Text) || len(p) > 200 {
				continue
			}
			for _, at := range p {
				votes[at-i]++
			}
		}
	}
	vote(r.old)
	vote(r.new)
	type cand struct{ off, n int }
	cs := make([]cand, 0, len(votes))
	for o, n := range votes {
		cs = append(cs, cand{o, n})
	}
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].n != cs[j].n {
			return cs[i].n > cs[j].n
		}
		return cs[i].off < cs[j].off
	})
	if len(cs) > 8 {
		cs = cs[:8]
	}
	size := max(len(r.old), len(r.new))
	slack := 4 + size/4 + max(0, len(r.new)-len(r.old))
	// When the function named in the patch exists in this file, a similar place
	// in another function is a different place.
	section := ix.sigs[r.sig].Hunks[r.hunk].Section
	known := false
	if section != "" {
		for i := range lines {
			if lines[i].Section == section {
				known = true
				break
			}
		}
	}
	best, line := none, 0
	for _, c := range cs {
		lo, hi := max(0, c.off-slack), min(len(lines), c.off+size+slack)
		if lo >= hi {
			continue
		}
		v, at, start := ix.window(r, lines[lo:hi], sameName)
		if known && lines[lo+start].Section != section {
			continue
		}
		if rank(v) > rank(best) {
			best, line = v, lines[lo+at].Num
		}
	}
	return best, line
}

func rank(v Verdict) int {
	switch v {
	case Missing:
		return 3
	case Fixed:
		return 2
	case Review:
		return 1
	}
	return 0
}

type align struct {
	ctxHit, ctxAll, chgHit, chgAll int
	first, start                   int   // line to show, first matching line
	at                             []int // window index for each side entry, -1 if absent
}

// window returns the verdict, the line to show and the first matching line.
func (ix *Index) window(r *hunkRef, w []patch.Line, sameName bool) (Verdict, int, int) {
	o := lcs(r.old, w, r.weak)
	n := lcs(r.new, w, r.weak)
	share := func(hit, all int) float64 {
		if all == 0 {
			return 1
		}
		return float64(hit) / float64(all)
	}
	T := ix.opt.Context
	matched := o.ctxHit + o.chgHit
	minLines := ix.sigs[r.sig].Hunks[r.hunk].Min()
	if !sameName {
		minLines += 2 // a renamed file needs more proof
	}
	oldThere := o.chgAll == 0 || share(o.chgHit, o.chgAll) >= 0.8
	newThere := n.chgAll > 0 && share(n.chgHit, n.chgAll) >= 0.8
	newSome := n.chgAll > 0 && share(n.chgHit, n.chgAll) > 0.34

	if newThere && share(n.ctxHit, n.ctxAll) >= T*0.7 && (o.chgAll == 0 || share(o.chgHit, o.chgAll) < 1) {
		return Fixed, n.first, n.start
	}
	// A fix that only deletes code: the surroundings close up.
	if n.chgAll == 0 && o.chgHit == 0 && share(n.ctxHit, n.ctxAll) >= T && n.ctxHit >= minLines {
		if ix.tight(r.new, n, r, patch.Removed) {
			return Fixed, n.first, n.start
		}
		return Review, n.first, n.start
	}
	ctx := share(o.ctxHit, o.ctxAll)
	if ctx < T*reviewSlack || matched < minLines {
		return none, 0, 0
	}
	if ctx >= T && oldThere && !newSome {
		// Nothing was deleted by the fix, so the proof is that the line before
		// and the line after the new code still touch each other.
		if o.chgAll == 0 && !ix.tight(r.old, o, r, patch.Added) {
			return Review, o.first, o.start
		}
		return Missing, o.first, o.start
	}
	return Review, o.first, o.start
}

// tight checks that at each point where the other side has extra lines, the
// neighbours on this side are present and next to each other in the file.
func (ix *Index) tight(side []patch.Entry, a align, r *hunkRef, other patch.Kind) bool {
	full := ix.sigs[r.sig].Hunks[r.hunk].Entries
	i, checked := 0, false
	for j, e := range full {
		if e.Kind != other {
			i++
			continue
		}
		if j+1 < len(full) && full[j+1].Kind == other {
			continue
		}
		if i == 0 || i >= len(side) {
			continue // the change is at the edge of the hunk
		}
		checked = true
		if a.at[i-1] < 0 || a.at[i] < 0 || a.at[i]-a.at[i-1] != 1 {
			return false
		}
	}
	return checked
}

// lcs aligns a hunk side with a window of the file. It is a longest common
// subsequence that prefers runs: without that, a frequent line such as
// "#endif" is matched too early and the neighbours look torn apart.
func lcs(side []patch.Entry, w []patch.Line, weak map[string]bool) align {
	m, n := len(side), len(w)
	const hit, run = 8, 1
	best := make([]int32, (m+1)*(n+1)) // best score from (i,j)
	here := make([]int32, (m+1)*(n+1)) // best score that pairs i with j, 0 if they differ
	at := func(i, j int) int { return i*(n+1) + j }
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			b := max(best[at(i+1, j)], best[at(i, j+1)])
			if side[i].Text == w[j].Text {
				next := best[at(i+1, j+1)]
				if h := here[at(i+1, j+1)]; h > 0 {
					next = max(next, h+run)
				}
				here[at(i, j)] = hit + next
				b = max(b, here[at(i, j)])
			}
			best[at(i, j)] = b
		}
	}
	a := align{first: -1, start: -1, at: make([]int, m)}
	for i := range a.at {
		a.at[i] = -1
	}
	for i, j, inRun := 0, 0, false; i < m && j < n; {
		h := here[at(i, j)]
		if h > 0 && (h == best[at(i, j)] || inRun) {
			a.at[i] = j
			if a.start < 0 {
				a.start = j
			}
			nh := here[at(i+1, j+1)]
			inRun = nh > 0 && h == hit+nh+run
			i++
			j++
			continue
		}
		inRun = false
		if best[at(i+1, j)] >= best[at(i, j+1)] {
			i++
		} else {
			j++
		}
	}
	if a.start < 0 {
		a.start = 0
	}
	for i, e := range side {
		hit := a.at[i] >= 0
		if e.Kind == patch.Context {
			a.ctxAll++
			if hit {
				a.ctxHit++
			}
		} else if !weak[e.Text] {
			a.chgAll++
			if hit {
				a.chgHit++
			}
		}
		// Point at the changed line when there is one.
		if hit && (a.first < 0 || (e.Kind != patch.Context && side[0].Kind == patch.Context && a.chgHit == 1)) {
			a.first = a.at[i]
		}
	}
	if a.first < 0 {
		a.first = 0
	}
	return a
}
