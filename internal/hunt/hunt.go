// Package hunt looks for signs that somebody has already broken in: web shells,
// programs in the wrong place or under a false name, changed system files,
// encrypted documents, and dangerous objects in a Kubernetes export.
//
// It does not try to decode hidden code. It judges where a file lies, what it
// claims to be, whether its signature still fits, and how random it looks.
package hunt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// Result of a walk.
type Result struct {
	Issues  []issue.Issue
	Files   int
	Skipped []string
}

const (
	maxText  = 8 << 20
	headSize = 64 << 10
)

type hunter struct {
	mu   sync.Mutex // guards everything below that changes
	r    *Result
	root string
	abs  string // cleaned absolute path, for rules about system folders
	enc  encrypted
	// Pages in upload folders, and per upload folder: pages, other files.
	maybe []late
	near  map[string][2]int
	// Files that name Microsoft as their maker and have no signature.
	unsigned []string
}

func (h *hunter) put(i issue.Issue) {
	h.mu.Lock()
	h.r.Issues = append(h.r.Issues, i)
	h.mu.Unlock()
}

func (h *hunter) skip(s string) {
	h.mu.Lock()
	h.r.Skipped = append(h.r.Skipped, s)
	h.mu.Unlock()
}

func (h *hunter) add(rule string, s issue.Severity, file string, line int, msg, fix string) {
	h.put(issue.Issue{Rule: rule, Severity: s, File: file, Line: line, Message: msg, Fix: fix})
}

// addFile reports a file that the user may move to quarantine.
func (h *hunter) addFile(rule string, s issue.Severity, file string, line int, msg, fix string) {
	sum, err := HashFile(filepath.Join(h.root, filepath.FromSlash(file)))
	if err != nil {
		sum = ""
	}
	h.put(issue.Issue{Rule: rule, Severity: s, File: file, Line: line, Message: msg, Fix: fix, SHA256: sum})
}

// HashFile returns the SHA-256 of a file.
func HashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	s := sha256.New()
	if _, err := io.Copy(s, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(s.Sum(nil)), nil
}

// Entropy in bits per byte: about 4.5 for text, close to 8 for encrypted data.
func Entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var n [256]int
	for _, c := range b {
		n[c]++
	}
	e := 0.0
	for _, k := range n {
		if k > 0 {
			p := float64(k) / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return e
}

// Tree walks a web root, an application folder or a mounted system disk.
func Tree(root string) (*Result, error) {
	h := &hunter{r: &Result{}, root: root, enc: newEncrypted(), near: map[string][2]int{}}
	if st, err := os.Stat(root); err != nil {
		return nil, err
	} else if !st.IsDir() {
		h.root = filepath.Dir(root)
	}
	abs, err := filepath.Abs(h.root)
	if err != nil {
		return nil, err
	}
	h.abs = strings.ToLower(filepath.ToSlash(abs))
	type job struct {
		p, rel string
		in     fs.FileInfo
	}
	jobs := make(chan job, 64)
	var wg sync.WaitGroup
	for range max(2, runtime.GOMAXPROCS(0)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				h.file(j.p, j.rel, j.in)
			}
		}()
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, e := filepath.Rel(h.root, p)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == root {
				return err
			}
			h.skip(rel + ": cannot read")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			// Virtual file systems of a live Linux system.
			if h.abs == "/" && (rel == "proc" || rel == "sys" || rel == "dev") {
				return fs.SkipDir
			}
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		in, err := d.Info()
		if err != nil {
			return nil
		}
		h.r.Files++
		jobs <- job{p, rel, in}
		return nil
	})
	close(jobs)
	wg.Wait()
	if err != nil {
		return nil, err
	}
	sort.Strings(h.r.Skipped)
	sort.Strings(h.unsigned)
	h.enc.report(h)
	h.uploads()
	if n := len(h.unsigned); n > 0 {
		h.add("hunt-microsoft-without-signature", issue.Low, h.unsigned[0], 0, plural(n, "program")+" named Microsoft as maker but without a signature, this is the first. Many real files are like this: they are signed in a catalog, or built by a Linux distribution", "compare with the original: stalecopy compare -to CLEAN, or PowerShell Get-AuthenticodeSignature")
	}
	h.linux()
	issue.Sort(h.r.Issues)
	return h.r, nil
}

var (
	scriptExt  = map[string]string{".aspx": "asp", ".ashx": "asp", ".asmx": "asp", ".ascx": "asp", ".asax": "asp", ".cshtml": "asp", ".svc": "asp", ".asp": "asp", ".cer": "", ".php": "php", ".phtml": "php", ".php3": "php", ".php5": "php", ".php7": "php", ".pht": "php", ".phar": "php", ".jsp": "jsp", ".jspx": "jsp", ".jspf": "jsp", ".jsw": "jsp", ".cfm": "cfm"}
	programExt = map[string]bool{".exe": true, ".dll": true, ".sys": true, ".ocx": true, ".cpl": true, ".scr": true, ".com": true, ".mui": true, ".efi": true, ".node": true, ".pyd": true, ".drv": true, ".ax": true, ".winmd": true, ".acm": true, ".tsp": true, ".ime": true, ".rll": true, ".xll": true, ".vxd": true, ".olb": true, ".tlb": true, ".ni": true, ".so": true, ".dylib": true, ".pdb": true, ".lib": true, ".bpl": true, ".wll": true, ".mexw64": true}
	plainExt   = map[string]bool{".txt": true, ".log": true, ".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".ico": true, ".svg": true, ".css": true, ".js": true, ".json": true, ".xml": true, ".csv": true, ".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".dat": true, ".tmp": true, ".bak": true, ".md": true, ".html": true, ".htm": true, ".cfg": true, ".conf": true, ".ini": true, ".config": true, ".ttf": true, ".woff": true, ".woff2": true}
	pictureExt = map[string]bool{".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".ico": true, ".pdf": true, ".log": true, ".dat": true, ".tmp": true, ".css": true, ".ttf": true, ".woff": true, ".woff2": true}
	uploadDir  = regexp.MustCompile(`(?i)(?:^|/)(?:uploads?|upload[_-]?[a-z]*files?|uploaded[a-z_-]*|attachments|avatars?|userfiles|user[_-]?uploads?|images|img|photos|pictures)/`)
	openDir    = regexp.MustCompile(`/(?:windows/temp|users/public|perflogs|windows/tasks|windows/tracing|windows/debug|windows/assembly|\$recycle\.bin|tmp|var/tmp|dev/shm|appdata/local/temp)/|/programdata/.*\.(?:exe|dll)$|/(?:users/mssql[^/]*|serviceprofiles/[^/]+)/(?:[^/]+|documents/.*|appdata/.*)$`)
	openNear   = regexp.MustCompile(`/(?:windows/temp|users/public|perflogs|tmp|dev/shm|appdata/local/temp)/[^/]*$`)
	scriptMark = regexp.MustCompile(`(?i)<\?php\s|<%@\s*(?:page|webhandler|webservice|control)\b|<%@\s*page\s+import|<jsp:`)
	comments   = regexp.MustCompile(`(?s)/\*.*?\*/|<!--.*?-->|<%--.*?--%>|(?m:^\s*(?://|#).*$)`)
)

func (h *hunter) file(p, rel string, in fs.FileInfo) {
	name := strings.ToLower(path.Base(rel))
	ext := path.Ext(name)
	full := strings.TrimSuffix(h.abs, "/") + "/" + strings.ToLower(rel)
	if strings.ContainsRune(rel, '\u202e') {
		h.addFile("hunt-name-reversed", issue.High, rel, 0, "the name contains the character that turns text around: it shows another file type than it has", "do not open it")
	}
	f, err := os.Open(p)
	if err != nil {
		h.skip(rel + ": cannot read")
		return
	}
	defer f.Close()
	head := make([]byte, headSize)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	h.mu.Lock()
	if m := uploadDir.FindStringIndex("/" + rel); m != nil {
		c := h.near[("/" + rel)[1:m[1]]]
		if scriptExt[ext] != "" {
			c[0]++
		} else {
			c[1]++
		}
		h.near[("/" + rel)[1:m[1]]] = c
	}
	h.enc.see(rel, name, ext, head, in.Size())
	h.mu.Unlock()
	if n < 4 {
		return
	}
	hidden := hiddenByAttribute(in)
	switch {
	case bytes.HasPrefix(head, []byte("MZ")):
		h.pe(f, rel, full, ext, in.Size(), hidden)
		return
	case bytes.HasPrefix(head, []byte("\x7fELF")):
		h.elf(rel, full, ext, name)
		return
	}
	lang := scriptExt[ext]
	disguised := lang == "" && pictureExt[ext] && scriptMark.Match(head[:min(n, 4096)])
	task := strings.Contains(full, "/system32/tasks/")
	unit := strings.Contains(full, "/systemd/") && (ext == ".service" || ext == ".timer") || strings.Contains(full, "/etc/cron") || strings.Contains(full, "/var/spool/cron")
	kube := ext == ".json" && bytes.Contains(head[:min(n, 4096)], []byte(`"apiVersion"`)) && bytes.Contains(head, []byte(`"kind"`))
	if lang == "" && !disguised && !task && !unit && !kube && name != "web.config" && name != ".htaccess" && name != ".user.ini" {
		return
	}
	if in.Size() > maxText && !kube {
		h.skip(rel + ": script larger than 8 MB")
		return
	}
	b, err := io.ReadAll(io.MultiReader(bytes.NewReader(head), io.LimitReader(f, 512<<20)))
	if err != nil {
		h.skip(rel + ": cannot read")
		return
	}
	switch {
	case kube:
		h.kube(rel, b)
	case task:
		h.task(rel, utf16le(b))
	case unit:
		h.unit(rel, string(b))
	case name == "web.config" || name == ".htaccess" || name == ".user.ini":
		h.webConfig(rel, string(b))
	case disguised:
		h.addFile("hunt-script-in-disguise", issue.Medium, rel, 0, "server code in a file that claims to be "+ext, "find out who wrote it and which page includes it")
	default:
		h.script(rel, lang, string(b), hidden)
	}
}

// open tells whether every account may write where the file lies. The path below
// the scanned folder counts fully; of the folder above it only the last step.
func open(full, rel string) bool {
	return openDir.MatchString("/"+strings.ToLower(rel)) || openNear.MatchString(full)
}

func lineOf(s string, at int) int { return 1 + strings.Count(s[:at], "\n") }

func short(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 60 {
		s = s[:60] + "..."
	}
	return s
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}
