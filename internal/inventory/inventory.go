// Package inventory reads package lists from lock files and from a machine.
// It only reads files; it never runs a package manager on a source tree.
package inventory

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
	"github.com/Phuc1/stalecopy/internal/osv"
)

// Result of a scan. NotAssessed must be shown to the user: it is what keeps
// "no finding" honest.
type Result struct {
	Packages    []osv.Package `json:"packages"`
	Issues      []issue.Issue `json:"issues,omitempty"`
	NotAssessed []string      `json:"not_assessed"`
}

func (r *Result) add(eco, name, version, src string) {
	if name == "" || version == "" {
		return
	}
	r.Packages = append(r.Packages, osv.Package{Ecosystem: eco, Name: name, Version: version, Source: src})
}

func (r *Result) skip(f string, a ...any) {
	r.NotAssessed = append(r.NotAssessed, fmt.Sprintf(f, a...))
}

type parser func(r *Result, data []byte, src string) error

var locks = map[string]parser{
	"package-lock.json":   npmLock,
	"npm-shrinkwrap.json": npmLock,
	"go.mod":              goMod,
	"requirements.txt":    requirements,
	"Cargo.lock":          tomlLock("crates.io"),
	"poetry.lock":         tomlLock("PyPI"),
	"uv.lock":             tomlLock("PyPI"),
	"composer.lock":       composer,
	"packages.lock.json":  nuget,
	"Gemfile.lock":        gemfile,
	"yarn.lock":           yarnLock,
	"pnpm-lock.yaml":      pnpmLock,
	"Pipfile.lock":        pipfileLock,
	"gradle.lockfile":     gradleLock,
	"pom.xml":             pom,
	// .NET
	"project.assets.json":      assetsJSON,
	"packages.config":          project,
	"Directory.Packages.props": project,
	"Directory.Build.props":    project,
}

// byEnding finds files whose name starts with the program name.
func byEnding(name string) parser {
	l := strings.ToLower(name)
	for _, e := range []struct {
		end string
		p   parser
	}{{".deps.json", depsJSON}, {".csproj", project}, {".fsproj", project}, {".vbproj", project}} {
		if strings.HasSuffix(l, e.end) {
			return e.p
		}
	}
	return nil
}

// Known manifests without a parser here. They are named, not ignored.
var unsupported = map[string]bool{
	"build.gradle": true, "build.gradle.kts": true,
	"pubspec.lock": true, "mix.lock": true, "conan.lock": true, "Package.resolved": true, "bun.lock": true, "bun.lockb": true,
}

// Deps finds lock files below root.
func Deps(root string) (*Result, error) {
	r := &Result{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, e := filepath.Rel(root, p)
		if e != nil || rel == "." {
			rel = filepath.Base(p)
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == root {
				return err
			}
			r.skip("%s: cannot read", rel)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && (d.Name() == ".git" || d.Name() == "node_modules") {
				return fs.SkipDir
			}
			if r.installedRuntime(p, rel) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if l := strings.ToLower(d.Name()); strings.HasSuffix(l, ".jar") || strings.HasSuffix(l, ".war") || strings.HasSuffix(l, ".ear") {
			if in, err := d.Info(); err != nil || in.Size() > maxJar {
				r.skip("%s: too large", rel)
				return nil
			}
			z, err := zip.OpenReader(p)
			if err != nil {
				r.skip("%s: not a readable jar", rel)
				return nil
			}
			defer z.Close()
			left := int64(maxJar)
			jar(r, &z.Reader, rel, 0, &left)
			return nil
		}
		f := locks[d.Name()]
		if f == nil {
			f = byEnding(d.Name())
		}
		if d.Name() == "METADATA" && strings.HasSuffix(filepath.Dir(p), ".dist-info") {
			f = distInfo
		}
		if f == nil {
			if unsupported[d.Name()] {
				r.skip("%s: this format is not supported", rel)
			}
			return nil
		}
		data, err := os.ReadFile(p)
		if err == nil {
			err = f(r, data, rel)
		}
		if err != nil {
			r.skip("%s: %v", rel, err)
		}
		return nil
	})
	r.dedupe()
	return r, err
}

func (r *Result) dedupe() {
	sort.Slice(r.Packages, func(i, j int) bool { return pkgKey(r.Packages[i]) < pkgKey(r.Packages[j]) })
	out := r.Packages[:0]
	for i, p := range r.Packages {
		if i == 0 || p != r.Packages[i-1] {
			out = append(out, p)
		}
	}
	r.Packages = out
	issue.Sort(r.Issues)
	is := r.Issues[:0]
	for i, x := range r.Issues {
		if i == 0 || x != r.Issues[i-1] {
			is = append(is, x)
		}
	}
	r.Issues = is
}

func pkgKey(p osv.Package) string {
	return p.Source + "\x00" + p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version
}

func npmLock(r *Result, data []byte, src string) error {
	type dep struct {
		Name         string                     `json:"name"`
		Version      string                     `json:"version"`
		Link         bool                       `json:"link"`
		Resolved     string                     `json:"resolved"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	var l struct {
		Packages     map[string]dep             `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return err
	}
	if l.Packages != nil {
		for k, d := range l.Packages {
			i := strings.LastIndex(k, "node_modules/")
			if i < 0 || d.Link {
				continue
			}
			name := k[i+len("node_modules/"):]
			if d.Name != "" {
				name = d.Name // alias
			}
			r.add("npm", name, d.Version, src)
		}
		return nil
	}
	var walk func(m map[string]json.RawMessage) error
	walk = func(m map[string]json.RawMessage) error {
		for name, raw := range m {
			var d dep
			if err := json.Unmarshal(raw, &d); err != nil {
				return err
			}
			if v, ok := strings.CutPrefix(d.Version, "npm:"); ok {
				if i := strings.LastIndex(v, "@"); i > 0 {
					name, d.Version = v[:i], v[i+1:]
				}
			}
			r.add("npm", name, d.Version, src)
			if err := walk(d.Dependencies); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(l.Dependencies)
}

func goMod(r *Result, data []byte, src string) error {
	type mod struct{ p, v string }
	req := map[string]string{}
	replace := map[string]mod{}
	block := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		t, _, _ := strings.Cut(sc.Text(), "//")
		f := strings.Fields(t)
		if len(f) == 0 {
			continue
		}
		if f[0] == ")" {
			block = ""
			continue
		}
		verb := block
		if block == "" {
			verb, f = f[0], f[1:]
			if len(f) == 1 && f[0] == "(" {
				block = verb
				continue
			}
		}
		switch verb {
		case "require":
			if len(f) >= 2 {
				req[strings.Trim(f[0], `"`)] = f[1]
			}
		case "replace":
			for i, x := range f {
				if x != "=>" || i == 0 || i+1 >= len(f) {
					continue
				}
				m := mod{p: strings.Trim(f[i+1], `"`)}
				if i+2 < len(f) {
					m.v = f[i+2]
				}
				from := f[0]
				if i == 2 {
					from += "@" + f[1]
				}
				replace[from] = m
			}
		case "go":
			if len(f) == 1 {
				r.skip("%s: Go standard library (the toolchain that builds it decides, not go.mod)", src)
			}
		}
	}
	for p, v := range req {
		m, ok := replace[p+"@"+v]
		if !ok {
			m, ok = replace[p]
		}
		if ok {
			if m.v == "" {
				r.skip("%s: %s is replaced by a local folder", src, p)
				continue
			}
			p, v = m.p, m.v
		}
		r.add("Go", p, strings.TrimPrefix(strings.TrimSuffix(v, "+incompatible"), "v"), src)
	}
	return sc.Err()
}

var (
	pinRe  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*={2,3}\s*([^\s;,*]+)\s*(?:;.*|--hash.*|\\)?$`)
	pep503 = regexp.MustCompile(`[-_.]+`)
)

func pyName(s string) string { return strings.ToLower(pep503.ReplaceAllString(s, "-")) }

func requirements(r *Result, data []byte, src string) error {
	loose := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if i := strings.Index(t, " #"); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		if t == "" || t[0] == '#' || strings.HasPrefix(t, "--hash") {
			continue
		}
		if m := pinRe.FindStringSubmatch(t); m != nil {
			r.add("PyPI", pyName(m[1]), m[2], src)
			continue
		}
		loose++
	}
	if loose > 0 {
		r.skip("%s: %d line(s) without an exact version", src, loose)
	}
	return sc.Err()
}

func tomlLock(eco string) parser {
	return func(r *Result, data []byte, src string) error {
		var name, ver string
		local, in := false, false
		flush := func() {
			if in && !local {
				n := name
				if eco == "PyPI" {
					n = pyName(n)
				}
				r.add(eco, n, ver, src)
			}
			name, ver, local = "", "", false
		}
		val := func(t string) string {
			_, v, _ := strings.Cut(t, "=")
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(nil, 8<<20)
		head := false // directly below [[package]], not in a sub-table
		for sc.Scan() {
			t := strings.TrimSpace(sc.Text())
			switch {
			case t == "[[package]]":
				flush()
				in, head = true, true
			case strings.HasPrefix(t, "["):
				if !strings.HasPrefix(t, "[package.") && !strings.HasPrefix(t, "[[package.") {
					flush()
					in = false
				}
				head = false
			case head && strings.HasPrefix(t, "name ="):
				name = val(t)
			case head && strings.HasPrefix(t, "version ="):
				ver = val(t)
			case head && strings.HasPrefix(t, "source =") && (strings.Contains(t, "editable") || strings.Contains(t, "virtual")):
				local = true
			}
		}
		flush()
		return sc.Err()
	}
}

func composer(r *Result, data []byte, src string) error {
	type p struct{ Name, Version string }
	var l struct {
		Packages []p `json:"packages"`
		Dev      []p `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return err
	}
	for _, x := range append(l.Packages, l.Dev...) {
		r.add("Packagist", x.Name, strings.TrimPrefix(x.Version, "v"), src)
	}
	return nil
}

func nuget(r *Result, data []byte, src string) error {
	var l struct {
		Dependencies map[string]map[string]struct{ Type, Resolved string } `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &l); err != nil {
		return err
	}
	for _, fw := range l.Dependencies {
		for name, d := range fw {
			if d.Type != "Project" {
				r.add("NuGet", name, d.Resolved, src)
			}
		}
	}
	return nil
}

var gemRe = regexp.MustCompile(`^    ([A-Za-z0-9_.-]+) \(([0-9][^)]*)\)$`)

func gemfile(r *Result, data []byte, src string) error {
	in := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		t := strings.TrimRight(sc.Text(), " \r")
		if t != "" && t[0] != ' ' {
			in = t == "GEM"
			continue
		}
		if m := gemRe.FindStringSubmatch(t); in && m != nil {
			v := m[2]
			// 1.15.4-x86_64-linux: the platform is not part of the version.
			if i := strings.IndexByte(v, '-'); i > 0 {
				v = v[:i]
			}
			r.add("RubyGems", m[1], v, src)
		}
	}
	return sc.Err()
}

func distInfo(r *Result, data []byte, src string) error {
	var name, ver string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			break
		}
		if v, ok := strings.CutPrefix(l, "Name: "); ok {
			name = v
		}
		if v, ok := strings.CutPrefix(l, "Version: "); ok {
			ver = v
		}
	}
	r.add("PyPI", pyName(name), ver, src)
	return nil
}
