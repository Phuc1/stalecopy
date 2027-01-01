package hunt

import (
	"bufio"
	"crypto/md5" // #nosec G501 -- the package database of Debian uses it
	"encoding/hex"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/Phuc1/stalecopy/internal/issue"
)

var (
	pipeShell = regexp.MustCompile(`(?i)(?:curl|wget)\b[^\n|;]*\|\s*(?:ba|z|da|k)?sh\b|/dev/tcp/|base64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:ba|da)?sh\b|\bnc(?:at)?\b[^\n]*\s-e\s`)
	openRun   = regexp.MustCompile(`(?:^|[\s"'=;&|])(/(?:tmp|var/tmp|dev/shm)/[^\s"';&|]+)`)
	taskOpen  = regexp.MustCompile(`(?i)\\(?:windows\\(?:temp|assembly|tasks|tracing|debug)|users\\public|perflogs|programdata\\[^\\"<]+\.(?:exe|dll|ps1|bat)|inetpub|uploads?)\\?`)
	taskHide  = regexp.MustCompile(`(?i)-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|frombase64string|downloadstring|-w(?:indowstyle)?\s+hidden`)
)

func (h *hunter) elf(rel, full, ext, name string) {
	switch {
	case uploadDir.MatchString("/" + rel):
		h.addFile("hunt-program-in-upload", issue.High, rel, 0, "a Linux program in a folder for uploads or pictures", "do not run it; find out how it came here")
	case plainExt[ext]:
		h.addFile("hunt-program-in-disguise", issue.High, rel, 0, "a Linux program in a file that ends with "+ext, "do not run it")
	case open(full, rel):
		h.addFile("hunt-program-in-open-folder", issue.Medium, rel, 0, "a program in a folder where every account may write", "ask who put it there; check whether it runs (ls -l /proc/*/exe)")
	case strings.HasPrefix(name, "."):
		h.addFile("hunt-hidden-file", issue.Medium, rel, 0, "a program with a hidden name", "ask who put it there")
	}
}

// task reads a job of the Windows Task Scheduler.
func (h *hunter) task(rel, s string) {
	cmd := ""
	for _, m := range regexp.MustCompile(`(?s)<(?:Command|Arguments)>(.*?)</`).FindAllStringSubmatch(s, -1) {
		cmd += m[1] + " "
	}
	system := strings.Contains(s, "S-1-5-18") || strings.Contains(strings.ToUpper(s), "<USERID>SYSTEM")
	why := ""
	switch {
	case taskOpen.MatchString(cmd):
		why = "starts a program from a folder that is not meant for programs"
	case taskHide.MatchString(cmd):
		why = "starts a hidden or encoded command"
	default:
		return
	}
	sev := issue.Medium
	if system {
		sev, why = issue.High, why+", with the rights of SYSTEM"
	}
	h.add("hunt-scheduled-job", sev, rel, 0, why+": "+short(cmd), "export the job and copy the program as evidence, then disable the job (schtasks /change /tn NAME /disable)")
}

func (h *hunter) unit(rel, s string) {
	for i, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			continue
		}
		if m := pipeShell.FindString(l); m != "" {
			h.add("hunt-scheduled-job", issue.High, rel, i+1, "downloads and runs code, or opens a shell to the network: "+short(m), "copy the file as evidence, then disable the job")
		} else if m := openRun.FindStringSubmatch(l); m != nil && (strings.HasPrefix(t, "Exec") || !strings.Contains(rel, "systemd")) && !strings.Contains(t, "rm ") && !strings.Contains(t, "find ") {
			h.add("hunt-scheduled-job", issue.Medium, rel, i+1, "starts something from a folder where every account may write: "+m[1], "look at the file, and move it if it is yours")
		}
	}
}

// linux checks a mounted or running Linux system.
func (h *hunter) linux() {
	if b, err := os.ReadFile(filepath.Join(h.root, "etc/ld.so.preload")); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		h.add("hunt-library-in-every-program", issue.High, "etc/ld.so.preload", 1, "every program on this system loads "+short(string(b))+". Hardly any product needs this; it is a usual way to hide files and processes", "look at the library from another system: on this one, ls and ps may lie")
	}
	sums, _ := filepath.Glob(filepath.Join(h.root, "var/lib/dpkg/info/*.md5sums"))
	if len(sums) == 0 {
		if _, err := os.Stat(filepath.Join(h.root, "etc/os-release")); err == nil {
			h.r.Skipped = append(h.r.Skipped, "whether system files were changed: only Debian and Ubuntu are supported. On RPM systems run: rpm -Va")
		}
		return
	}
	diverted := map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(h.root, "var/lib/dpkg/diversions")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			diverted[strings.TrimPrefix(l, "/")] = true
		}
	}
	owned := map[string]bool{}
	bad := 0
	for _, f := range sums {
		pkg := strings.TrimSuffix(filepath.Base(f), ".md5sums")
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			want, name, ok := strings.Cut(sc.Text(), "  ")
			if !ok {
				continue
			}
			owned[name] = true
			if !code.MatchString(name) || diverted[name] {
				continue
			}
			got, err := md5File(filepath.Join(h.root, name))
			if err == nil && got != want {
				bad++
				if bad <= 50 {
					h.addFile("hunt-system-file-changed", issue.High, name, 0, "differs from the file that the package "+pkg+" installed", "install the package again from a clean system, after saving a copy: apt-get install --reinstall "+strings.Split(pkg, ":")[0])
				}
			}
		}
		fh.Close()
	}
	if list, _ := filepath.Glob(filepath.Join(h.root, "var/lib/dpkg/info/*.list")); len(list) > 0 {
		for _, f := range list {
			if b, err := os.ReadFile(f); err == nil {
				for _, l := range strings.Split(string(b), "\n") {
					owned[strings.TrimPrefix(l, "/")] = true
				}
			}
		}
	}
	for _, dir := range []string{"lib", "usr/lib", "lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu", "lib/aarch64-linux-gnu", "usr/lib/aarch64-linux-gnu", "lib/x86_64-linux-gnu/security", "usr/lib/x86_64-linux-gnu/security", "usr/bin", "usr/sbin"} {
		if st, err := os.Lstat(filepath.Join(h.root, filepath.FromSlash(path.Dir(dir)))); err != nil || !st.IsDir() {
			continue
		}
		if strings.HasPrefix(dir, "lib") {
			if st, err := os.Lstat(filepath.Join(h.root, "lib")); err != nil || st.Mode()&os.ModeSymlink != 0 {
				continue // merged /usr: seen as usr/lib
			}
		}
		es, err := os.ReadDir(filepath.Join(h.root, filepath.FromSlash(dir)))
		if err != nil {
			continue
		}
		for _, e := range es {
			rel := dir + "/" + e.Name()
			if !e.Type().IsRegular() || owned[rel] || owned[strings.TrimPrefix(rel, "usr/")] {
				continue
			}
			f, err := os.Open(filepath.Join(h.root, filepath.FromSlash(rel)))
			if err != nil {
				continue
			}
			b := make([]byte, 4)
			_, _ = io.ReadFull(f, b)
			f.Close()
			if string(b) == "\x7fELF" {
				sev := issue.Low
				if strings.Contains(rel, "/security/") {
					sev = issue.High // a login module that no package knows
				}
				h.addFile("hunt-unknown-system-file", sev, rel, 0, "a program or library in a system folder that belongs to no package", "find out who installed it")
			}
		}
	}
}

var code = regexp.MustCompile(`^(?:usr/)?(?:s?bin|lib(?:32|64|exec)?)/`)

func md5File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	s := md5.New() // #nosec G401
	if _, err := io.Copy(s, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(s.Sum(nil)), nil
}

func utf16le(b []byte) string {
	if len(b) < 2 || b[0] != 0xFF || b[1] != 0xFE {
		return string(b)
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 2; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(u))
}
