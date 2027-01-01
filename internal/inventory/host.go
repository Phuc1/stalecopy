package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Host lists the operating system packages of a machine. root is "/" or the
// place where the file system of another machine or image is mounted.
func Host(root string) (*Result, error) {
	r := &Result{}
	own := root == "" || root == "/"
	if own {
		switch runtime.GOOS {
		case "windows":
			windows(r)
			r.hostDotnet("")
			r.dedupe()
			return r, nil
		case "darwin":
			mac(r)
			r.hostDotnet("/")
			r.dedupe()
			return r, nil
		case "linux":
		default:
			r.skip("%s: this system is not supported", runtime.GOOS)
			return r, nil
		}
		root = "/"
	}
	rel, err := osRelease(root)
	if err != nil {
		return nil, err
	}
	id, ver := rel["ID"], rel["VERSION_ID"]
	r.hostDotnet(root)
	r.skip("running kernel, containers, and software installed without the package manager")
	switch id {
	case "debian":
		if ver == "" {
			r.skip("Debian testing or unstable has no version number")
			return r, nil
		}
		return r, dpkg(r, root, "Debian:"+ver)
	case "ubuntu":
		eco := "Ubuntu:" + ver
		if strings.Contains(rel["VERSION"], "LTS") {
			eco += ":LTS"
		}
		return r, dpkg(r, root, eco)
	case "alpine":
		p := strings.SplitN(ver, ".", 3)
		if len(p) < 2 {
			r.skip("Alpine version %q not understood", ver)
			return r, nil
		}
		return r, apk(r, root, "Alpine:v"+p[0]+"."+p[1])
	case "rocky", "almalinux":
		eco := map[string]string{"rocky": "Rocky Linux:", "almalinux": "AlmaLinux:"}[id]
		major, _, _ := strings.Cut(ver, ".")
		rpm(r, root, own, eco+major)
		return r, nil
	}
	r.skip("%s %s: no OSV data is mapped for this distribution, packages were NOT checked", id, ver)
	return r, nil
}

func osRelease(root string) (map[string]string, error) {
	var b []byte
	var err error
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		if b, err = os.ReadFile(filepath.Join(root, p)); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[k] = strings.Trim(v, `"'`)
		}
	}
	return m, nil
}

// dpkg reads the status file. OSV lists Debian and Ubuntu by source package.
func dpkg(r *Result, root, eco string) error {
	files, _ := filepath.Glob(filepath.Join(root, "var/lib/dpkg/status.d/*")) // distroless images
	files = append(files, filepath.Join(root, "var/lib/dpkg/status"))
	read := 0
	for _, f := range files {
		if strings.HasSuffix(f, ".md5sums") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		read++
		for _, para := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n\n") {
			var name, ver, src, status string
			for _, l := range strings.Split(para, "\n") {
				k, v, ok := strings.Cut(l, ": ")
				if !ok || l[0] == ' ' {
					continue
				}
				switch k {
				case "Package":
					name = v
				case "Version":
					ver = v
				case "Source":
					src = v
				case "Status":
					status = v
				}
			}
			if status != "" && !strings.HasSuffix(status, " installed") {
				continue
			}
			if src != "" {
				s, rest, ok := strings.Cut(src, " (")
				name = s
				if ok {
					ver = strings.TrimSuffix(rest, ")")
				}
			}
			r.add(eco, name, ver, "dpkg")
		}
	}
	if read == 0 {
		r.skip("no dpkg database found, packages were NOT checked")
	}
	r.dedupe()
	return nil
}

// apk reads the installed database. OSV lists Alpine by origin package.
func apk(r *Result, root, eco string) error {
	b, err := os.ReadFile(filepath.Join(root, "lib/apk/db/installed"))
	if err != nil {
		if b, err = os.ReadFile(filepath.Join(root, "usr/lib/apk/db/installed")); err != nil {
			r.skip("no apk database found, packages were NOT checked")
			return nil
		}
	}
	for _, para := range strings.Split(string(b), "\n\n") {
		var name, ver, origin string
		for _, l := range strings.Split(para, "\n") {
			if len(l) < 3 || l[1] != ':' {
				continue
			}
			switch l[0] {
			case 'P':
				name = l[2:]
			case 'V':
				ver = l[2:]
			case 'o':
				origin = l[2:]
			}
		}
		if origin != "" {
			name = origin
		}
		r.add(eco, name, ver, "apk")
	}
	r.dedupe()
	return nil
}

func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output()
	return strings.ReplaceAll(string(b), "\r", ""), err
}

func rpm(r *Result, root string, own bool, eco string) {
	if !own {
		r.skip("rpm database of a mounted root needs the rpm tool, run stalecopy on the machine itself; packages were NOT checked")
		return
	}
	out, err := run("rpm", "-qa", "--qf", `%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n`)
	if err != nil {
		r.skip("rpm -qa failed (%v), packages were NOT checked", err)
		return
	}
	for _, l := range strings.Split(out, "\n") {
		if n, v, ok := strings.Cut(l, " "); ok && n != "gpg-pubkey" {
			r.add(eco, n, v, "rpm")
		}
	}
	r.dedupe()
}

// There is no OSV data for Windows or macOS itself. The version is printed so
// that a person can compare it with the vendor's release notes.
func windows(r *Result) {
	out, err := run("reg", "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
	v := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && strings.HasPrefix(f[1], "REG_") {
			v[f[0]] = strings.Join(f[2:], " ")
		}
	}
	build := v["CurrentBuild"]
	if ubr := strings.TrimPrefix(v["UBR"], "0x"); ubr != "" {
		n := 0
		for _, c := range strings.ToLower(ubr) {
			n = n*16 + strings.IndexRune("0123456789abcdef", c)
		}
		build += "." + strconv.Itoa(n)
	}
	if err != nil || v["CurrentBuild"] == "" {
		build = "unknown"
	}
	r.skip("Windows %s build %s: compare with https://msrc.microsoft.com/update-guide, NOT checked here", v["DisplayVersion"], build)
	r.skip("installed Windows programs are NOT checked; use 'stalecopy deps' on project and site-packages folders")
}

func mac(r *Result) {
	out, err := run("sw_vers", "-productVersion")
	if err != nil {
		out = "unknown"
	}
	r.skip("macOS %s: compare with https://support.apple.com/en-us/100100, NOT checked here", strings.TrimSpace(out))
	r.skip("installed macOS programs and Homebrew are NOT checked; use 'stalecopy deps' on project and site-packages folders")
}
