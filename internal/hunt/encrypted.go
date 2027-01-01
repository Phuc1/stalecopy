package hunt

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// How common documents begin. A file that lost its beginning and looks random
// was encrypted or damaged.
var magic = map[string][][]byte{
	".docx": {[]byte("PK")}, ".xlsx": {[]byte("PK")}, ".pptx": {[]byte("PK")}, ".zip": {[]byte("PK")}, ".jar": {[]byte("PK")},
	".doc": {{0xD0, 0xCF}, []byte("{\\rtf"), []byte("PK"), []byte("<")}, ".xls": {{0xD0, 0xCF}, []byte("PK"), []byte("<"), {0x09, 0x08}}, ".ppt": {{0xD0, 0xCF}, []byte("PK")}, ".msg": {{0xD0, 0xCF}},
	".pdf": {[]byte("%PDF")}, ".png": {[]byte("\x89PNG")}, ".jpg": {{0xFF, 0xD8}}, ".jpeg": {{0xFF, 0xD8}}, ".gif": {[]byte("GIF8")},
	".7z": {[]byte("7z")}, ".rar": {[]byte("Rar!")}, ".gz": {{0x1F, 0x8B}}, ".bak": {[]byte("TAPE"), []byte("MSSQLBAK")}, ".mdf": {{0x01, 0x0F}}, ".sqlite": {[]byte("SQLite")},
}

var (
	noteName = regexp.MustCompile(`(?i)(?:decrypt|restore|recover|ransom|unlock|how[_ -]?to|readme|your[_ -]?files).*\.(?:txt|html?|hta|rtf)$`)
	noteText = regexp.MustCompile(`(?i)\.onion\b|tor browser|bitcoin|\bbtc\b|\bmonero\b|your (?:files|network|data) (?:are|is|have been|has been|were) (?:\w+ )?(?:encrypted|stolen|locked|downloaded)|decryption (?:key|tool)|private key`)
)

type encrypted struct {
	known, lost int
	lostFiles   []string
	suffix      map[string][]string // unknown last extension after a known one
	notes       map[string][]string // folder list by name
}

func newEncrypted() encrypted {
	return encrypted{suffix: map[string][]string{}, notes: map[string][]string{}}
}

func (e *encrypted) see(rel, name, ext string, head []byte, size int64) {
	if ms, ok := magic[ext]; ok && size > 512 {
		e.known++
		good := false
		for _, m := range ms {
			if bytes.HasPrefix(bytes.TrimLeft(head, "\xef\xbb\xbf \r\n\t"), m) {
				good = true
			}
		}
		if !good && Entropy(head) > limit(len(head)) {
			e.lost++
			e.lostFiles = append(e.lostFiles, rel)
		}
	}
	if inner := path.Ext(strings.TrimSuffix(name, ext)); magic[inner] != nil && ext != "" && magic[ext] == nil && size > 512 && Entropy(head) > limit(len(head)) {
		if !regexp.MustCompile(`^\.(?:br|gz|zst|xz|bz2|lz4|enc|gpg|asc|sig|p7m|\d+|part|crdownload|tmp)$`).MatchString(ext) {
			e.suffix[ext] = append(e.suffix[ext], rel)
		}
	}
	if size < 200<<10 && noteName.MatchString(name) && len(noteText.FindAllIndex(head, 4)) >= 2 {
		e.notes[name] = append(e.notes[name], rel)
	}
}

// limit: a short random text has less than 8 bits.
func limit(n int) float64 {
	switch {
	case n >= 32<<10:
		return 7.95
	case n >= 4<<10:
		return 7.8
	}
	return 7.2
}

const encFix = "disconnect this machine from the network now and do not switch it off. Keep one encrypted file and the note. Restore from a backup that was not reachable from here, after the way in is closed"

func (e *encrypted) report(h *hunter) {
	sort.Strings(e.lostFiles)
	for _, m := range []map[string][]string{e.suffix, e.notes} {
		for _, l := range m {
			sort.Strings(l)
		}
	}
	if e.lost >= 5 && e.lost*5 >= e.known || e.lost >= 50 {
		h.add("hunt-files-encrypted", issue.High, path.Dir(e.lostFiles[0]), 0, fmt.Sprintf("%d of %d documents and pictures no longer begin like their type and look random, for example %s", e.lost, e.known, e.lostFiles[0]), encFix)
	}
	for _, k := range keys(e.suffix) {
		if l := e.suffix[k]; len(l) >= 5 {
			h.add("hunt-files-encrypted", issue.High, path.Dir(l[0]), 0, fmt.Sprintf("%d documents got the same unknown ending %s and look random, for example %s", len(l), k, l[0]), encFix)
		}
	}
	for _, k := range keys(e.notes) {
		l := e.notes[k]
		h.add("hunt-ransom-note", issue.High, l[0], 0, "reads like a demand for money for files, found in "+plural(len(l), "place"), encFix)
	}
}

func keys(m map[string][]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
