package hunt

import (
	"bytes"
	"crypto"
	_ "crypto/sha1" // #nosec G505 -- old signatures use it, only to compare
	_ "crypto/sha256"
	_ "crypto/sha512"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// Where the programs of Windows with these names live.
var systemHome = map[string]*regexp.Regexp{}

func init() {
	sys := regexp.MustCompile(`/windows(?:\.old/windows)?/(?:system32|syswow64|winsxs|servicing|softwaredistribution|sysnative)/`)
	for _, n := range strings.Fields("svchost lsass csrss services smss winlogon wininit wmiprvse taskhostw taskhost dllhost spoolsv conhost rundll32 regsvr32 lsaiso sihost dwm fontdrvhost userinit searchindexer runtimebroker w3wp") {
		systemHome[n+".exe"] = sys
	}
	systemHome["explorer.exe"] = regexp.MustCompile(`/windows/(?:explorer\.exe|syswow64/|winsxs/|servicing/|softwaredistribution/)`)
	systemHome["w3wp.exe"] = regexp.MustCompile(`/inetsrv/|/winsxs/|/iis express/`)
	systemHome["wmiprvse.exe"] = regexp.MustCompile(`/system32/wbem/|/syswow64/wbem/|/winsxs/|/servicing/`)
}

const programFix = "do not run it. Check the signature (PowerShell: Get-AuthenticodeSignature FILE) and compare the SHA-256 with the vendor's file"

func (h *hunter) pe(f *os.File, rel, full, ext string, size int64, hidden bool) {
	x, err := pe.NewFile(f)
	if err != nil {
		return // "MZ" alone is no program
	}
	name := path.Base(full)
	if re := systemHome[name]; re != nil && !re.MatchString(full) {
		h.addFile("hunt-false-system-name", issue.High, rel, 0, "has the name of a Windows program but does not lie where Windows keeps it", programFix)
		return
	}
	if !programExt[ext] {
		sev := issue.Low
		if plainExt[ext] {
			sev = issue.High
		}
		h.addFile("hunt-program-in-disguise", sev, rel, 0, "a Windows program in a file that ends with "+strings.TrimSpace(ext+" "), programFix)
		return
	}
	state, err := Authenticode(f, size)
	if state == Changed {
		h.addFile("hunt-signature-broken", issue.High, rel, 0, "the file was changed after it was signed: code can be hidden in a library that still shows the name of its maker", programFix+". Put the original file back")
		return
	}
	if err != nil {
		h.skip(rel + ": signature not readable: " + err.Error())
	}
	left := state == Leftover
	if left {
		state = Unsigned
	}
	where := ""
	switch {
	case uploadDir.MatchString("/" + rel):
		h.addFile("hunt-program-in-upload", issue.High, rel, 0, "a program in a folder for uploads or pictures", programFix)
		return
	case open(full, rel):
		where = "a program in a folder where every account may write"
	case hidden:
		where = "a program with the attributes hidden and system"
	}
	if where != "" && state != Fits {
		h.addFile("hunt-program-in-open-folder", issue.Medium, rel, 0, where+", without a signature", programFix)
		return
	}
	if state == Unsigned && !strings.Contains(full, "/windows/") && claimsMicrosoft(x) {
		if left {
			h.addFile("hunt-signature-destroyed", issue.Medium, rel, 0, "names Microsoft as its maker, but its signature was destroyed by a later change", programFix+". Put the original file back")
			return
		}
		h.mu.Lock()
		h.unsigned = append(h.unsigned, rel)
		h.mu.Unlock()
		return
	}
	if state != Unsigned {
		return
	}
	for _, s := range x.Sections {
		const exec = 0x20000000
		if s.Characteristics&exec == 0 || s.Size < 16<<10 || s.Size > 64<<20 {
			continue
		}
		if d, err := s.Data(); err == nil && Entropy(d) > 7.4 {
			h.addFile("hunt-packed-program", issue.Medium, rel, 0, "its code is packed or encrypted and it has no signature", programFix)
			return
		}
	}
	if left {
		h.addFile("hunt-signature-destroyed", issue.Low, rel, 0, "was changed after it was signed, Windows now treats it as not signed. Some installers do this, for example to git-bash.exe of Git for Windows", programFix)
	}
}

// claimsMicrosoft reads the version information, which lies in the resources.
func claimsMicrosoft(x *pe.File) bool {
	r := x.Section(".rsrc")
	if r == nil || r.Size > 32<<20 {
		return false
	}
	b, err := r.Data()
	if err != nil {
		return false
	}
	wide := func(s string) []byte {
		var o []byte
		for _, c := range []byte(s) {
			o = append(o, c, 0)
		}
		return o
	}
	i := bytes.Index(b, wide("CompanyName"))
	return i >= 0 && bytes.Contains(b[i:min(len(b), i+80)], wide("Microsoft"))
}

// Signature tells what the embedded signature says about the content.
type Signature int

// Values of Signature. Fits does not mean trusted: the certificate chain is not
// checked here.
const (
	Unsigned Signature = iota
	Fits
	Changed
	Unknown
	// Leftover: the signature table points outside the file. Windows calls
	// such a file not signed.
	Leftover
)

type spcContent struct {
	Data   asn1.RawValue
	Digest struct {
		Alg struct {
			ID     asn1.ObjectIdentifier
			Params asn1.RawValue `asn1:"optional"`
		}
		Sum []byte
	}
}

var hashes = map[string]crypto.Hash{"1.3.14.3.2.26": crypto.SHA1, "2.16.840.1.101.3.4.2.1": crypto.SHA256, "2.16.840.1.101.3.4.2.2": crypto.SHA384, "2.16.840.1.101.3.4.2.3": crypto.SHA512}

// Authenticode compares a program with the hash inside its own signature.
func Authenticode(f io.ReaderAt, size int64) (Signature, error) {
	h := make([]byte, 64)
	if _, err := f.ReadAt(h, 0); err != nil {
		return Unknown, err
	}
	peOff := int64(binary.LittleEndian.Uint32(h[60:]))
	opt := make([]byte, 24+240)
	if n, err := f.ReadAt(opt, peOff); err != nil && n < 24+232 {
		return Unknown, errors.New("short header")
	}
	dirs := int64(24 + 96)
	if binary.LittleEndian.Uint16(opt[24:]) == 0x20b {
		dirs = 24 + 112
	}
	sumAt, dirAt := peOff+24+64, peOff+dirs+4*8
	certOff := int64(binary.LittleEndian.Uint32(opt[dirs+32:]))
	certLen := int64(binary.LittleEndian.Uint32(opt[dirs+36:]))
	if certOff == 0 || certLen == 0 {
		return Unsigned, nil
	}
	if certLen < 9 || certLen > 64<<20 || certOff+certLen > size || certOff < dirAt+8 {
		return Leftover, nil // the file was cut or rebuilt after it was signed
	}
	blob := make([]byte, certLen)
	if _, err := f.ReadAt(blob, certOff); err != nil && !errors.Is(err, io.EOF) {
		return Unknown, err
	}
	if n := int64(binary.LittleEndian.Uint32(blob)); n >= 9 && n <= certLen {
		blob = blob[:n]
	}
	sum, alg, err := signedHash(blob[8:])
	if err != nil {
		return Unknown, err
	}
	w := alg.New()
	for _, r := range [][2]int64{{0, sumAt}, {sumAt + 4, dirAt}, {dirAt + 8, certOff}, {certOff + certLen, size}} {
		if r[1] > r[0] {
			if _, err := io.Copy(w, io.NewSectionReader(f, r[0], r[1]-r[0])); err != nil {
				return Unknown, err
			}
		}
	}
	// Files are padded to 8 bytes before the table; the signer hashes the padding.
	if bytes.Equal(w.Sum(nil), sum) {
		return Fits, nil
	}
	return Changed, nil
}

func signedHash(der []byte) ([]byte, crypto.Hash, error) {
	var outer struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil, 0, err
	}
	var sd struct {
		Version int
		Algs    asn1.RawValue
		Encap   struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
		}
		Rest []asn1.RawValue `asn1:"optional"`
	}
	// Certificates and signers follow; they are not needed.
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(outer.Content.Bytes, &seq); err != nil {
		if _, err2 := asn1.Unmarshal(outer.Content.FullBytes, &seq); err2 != nil {
			return nil, 0, err
		}
	}
	rest, err := asn1.Unmarshal(seq.Bytes, &sd.Version)
	if err != nil {
		return nil, 0, err
	}
	if rest, err = asn1.Unmarshal(rest, &sd.Algs); err != nil {
		return nil, 0, err
	}
	if _, err = asn1.Unmarshal(rest, &sd.Encap); err != nil {
		return nil, 0, err
	}
	if sd.Encap.Type.String() != "1.3.6.1.4.1.311.2.1.4" {
		return nil, 0, errors.New("another kind of signature")
	}
	var c spcContent
	if _, err := asn1.Unmarshal(sd.Encap.Content.Bytes, &c); err != nil {
		if _, err2 := asn1.Unmarshal(sd.Encap.Content.FullBytes, &c); err2 != nil {
			return nil, 0, err
		}
	}
	a, ok := hashes[c.Digest.Alg.ID.String()]
	if !ok || !a.Available() || len(c.Digest.Sum) != a.Size() {
		return nil, 0, errors.New("unknown hash")
	}
	return c.Digest.Sum, a, nil
}
