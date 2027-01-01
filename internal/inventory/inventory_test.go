package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func list(r *Result) []string {
	var out []string
	for _, p := range r.Packages {
		out = append(out, p.Ecosystem+" "+p.Name+" "+p.Version)
	}
	slices.Sort(out)
	return out
}

func check(t *testing.T, r *Result, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := list(r); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLockFiles(t *testing.T) {
	for _, c := range []struct {
		file, data string
		want       []string
		skip       string
	}{
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"me","version":"1.0.0"},"node_modules/a":{"version":"1.2.3"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/al":{"name":"real","version":"3.0.0"},"packages/x":{"version":"1.0.0"},"node_modules/x":{"link":true}}}`,
			[]string{"npm a 1.2.3", "npm @s/b 2.0.0", "npm real 3.0.0"}, ""},
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"npm:c@2.0.0"}}}}}`, []string{"npm a 1.0.0", "npm c 2.0.0"}, ""},
		{"go.mod", "module x\n\ngo 1.25\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgithub.com/c/d v2.0.0+incompatible // indirect\n\tgithub.com/e/f v1.0.0\n)\nrequire github.com/g/h v0.1.0\nreplace github.com/a/b => github.com/z/b v1.9.0\nreplace github.com/e/f => ../f\n",
			[]string{"Go github.com/z/b 1.9.0", "Go github.com/c/d 2.0.0", "Go github.com/g/h 0.1.0"}, "local folder"},
		{"requirements.txt", "# c\nDjango==4.2.1\nmy_pkg[extra]==1.0 ; python_version > '3'\nrequests>=2\n-r other.txt\n", []string{"PyPI django 4.2.1", "PyPI my-pkg 1.0"}, "2 line(s)"},
		{"Cargo.lock", "version = 3\n\n[[package]]\nname = \"smallvec\"\nversion = \"1.6.0\"\ndependencies = [\n \"x\",\n]\n\n[[package]]\nname = \"y\"\nversion = \"2.0.0\"\n", []string{"crates.io smallvec 1.6.0", "crates.io y 2.0.0"}, ""},
		{"uv.lock", "[[package]]\nname = \"me\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"Flask\"\nversion = \"3.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[package.metadata]\nname = \"no\"\n", []string{"PyPI flask 3.0.0"}, ""},
		{"composer.lock", `{"packages":[{"name":"a/b","version":"v1.0.0"}],"packages-dev":[{"name":"c/d","version":"2.0"}]}`, []string{"Packagist a/b 1.0.0", "Packagist c/d 2.0"}, ""},
		{"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"},"mine":{"type":"Project"}}}}`, []string{"NuGet Newtonsoft.Json 12.0.1"}, ""},
		{"Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.15.4-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.7.1)\n\nPLATFORMS\n  ruby\n", []string{"RubyGems nokogiri 1.15.4", "RubyGems racc 1.7.1"}, ""},
		{"flask-3.0.0.dist-info/METADATA", "Metadata-Version: 2.1\r\nName: Flask\r\nVersion: 3.0.0\r\n\r\nVersion: 9\r\n", []string{"PyPI flask 3.0.0"}, ""},
		{"yarn.lock", "x", nil, "not supported"},
		{"package-lock.json", "{broken", nil, "package-lock.json"},
	} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, "sub", filepath.FromSlash(c.file)), c.data)
		r, err := Deps(dir)
		if err != nil {
			t.Fatal(err)
		}
		check(t, r, c.want...)
		if notes := strings.Join(r.NotAssessed, "\n"); !strings.Contains(notes, c.skip) {
			t.Errorf("%s: note %q is missing in %q", c.file, c.skip, notes)
		}
	}
}

func TestHostFromFolder(t *testing.T) {
	deb := "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.11-1)\nVersion: 3.0.11-1+b1\nDescription: x\n Package: fake\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: zlib1g\nStatus: install ok installed\nSource: zlib\nVersion: 1:1.2.13\n"
	for _, c := range []struct {
		release, file, data string
		want                []string
		note                string
	}{
		{"ID=debian\nVERSION_ID=\"12\"\n", "var/lib/dpkg/status", deb, []string{"Debian:12 openssl 3.0.11-1", "Debian:12 zlib 1:1.2.13"}, "running kernel"},
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble)\"\n", "var/lib/dpkg/status", deb, []string{"Ubuntu:24.04:LTS openssl 3.0.11-1", "Ubuntu:24.04:LTS zlib 1:1.2.13"}, ""},
		{"ID=alpine\nVERSION_ID=3.20.3\n", "lib/apk/db/installed", "C:Q1x=\nP:libcrypto3\nV:3.3.1-r0\no:openssl\n\nP:libssl3\nV:3.3.1-r0\no:openssl\n", []string{"Alpine:v3.20 openssl 3.3.1-r0"}, ""},
		{"ID=rocky\nVERSION_ID=\"9.4\"\n", "x", "", nil, "NOT checked"},
		{"ID=arch\n", "x", "", nil, "NOT checked"},
		{"ID=debian\nVERSION_ID=\"12\"\n", "x", "", nil, "NOT checked"},
	} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, "etc/os-release"), c.release)
		write(t, filepath.Join(dir, filepath.FromSlash(c.file)), c.data)
		r, err := Host(dir)
		if err != nil {
			t.Fatal(err)
		}
		check(t, r, c.want...)
		if !strings.Contains(strings.Join(r.NotAssessed, "\n"), c.note) {
			t.Errorf("note %q is missing in %q", c.note, r.NotAssessed)
		}
	}
}

// Runs on the real machine in CI: Linux, Windows and macOS.
func TestHostHere(t *testing.T) {
	r, err := Host("/")
	if err != nil {
		t.Skip(err)
	}
	if len(r.NotAssessed) == 0 {
		t.Error("the limits of the host check must always be named")
	}
	t.Logf("%d packages; %s", len(r.Packages), strings.Join(r.NotAssessed, " | "))
}
