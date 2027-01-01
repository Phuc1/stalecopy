// Package signatures holds the built-in list of pinned fix commits.
package signatures

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
)

// List is signatures/watchlist.txt.
//
//go:embed watchlist.txt
var List string

// Entries returns the ids of a list without comments.
func Entries(list string) []string {
	var out []string
	for _, l := range strings.Split(list, "\n") {
		l, _, _ = strings.Cut(l, "#")
		out = append(out, strings.Fields(l)...)
	}
	return out
}

// Key names one state of a list, so that a new version never uses the patches
// of an old one.
func Key(list string) string {
	h := sha256.Sum256([]byte(strings.Join(Entries(list), "\n")))
	return hex.EncodeToString(h[:6])
}
