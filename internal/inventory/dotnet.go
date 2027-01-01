package inventory

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// End of support of .NET, from
// https://dotnet.microsoft.com/platform/support/policy/dotnet-core (read 2027-01-01).
var dotnetEOL = map[string]string{
	"5": "2022-05-10", "6": "2024-11-12", "7": "2024-05-14",
	"8": "2026-11-10", "9": "2026-11-10", "10": "2028-11-14", "11": "2028-11-14",
}

// Now can be replaced in tests.
var Now = time.Now

// dotnetSupport reports a .NET version that gets no more security fixes.
func (r *Result) dotnetSupport(version, src string) {
	major, _, _ := strings.Cut(version, ".")
	date, ok := dotnetEOL[major]
	switch major {
	case "1", "2", "3":
		date, ok = "2022-12-13", true // .NET Core 3.1 was the last of them
	}
	if !ok {
		r.skip("%s: no support date known for .NET %s", src, version)
		return
	}
	end, err := time.Parse("2006-01-02", date)
	if err != nil {
		return
	}
	now := Now()
	if now.After(end.AddDate(0, 0, 1)) {
		r.Issues = append(r.Issues, issue.Issue{Rule: "dotnet-end-of-support", Severity: issue.High, File: src,
			Message: fmt.Sprintf(".NET %s has had no security fixes since %s", major, date),
			Fix:     "move to .NET 10 (long term support until 2028-11-14)"})
	} else if now.AddDate(0, 6, 0).After(end) {
		r.Issues = append(r.Issues, issue.Issue{Rule: "dotnet-end-of-support", Severity: issue.Low, File: src,
			Message: fmt.Sprintf(".NET %s gets no security fixes after %s", major, date), Fix: "plan the move to the next long term version"})
	}
}

var tfmRe = regexp.MustCompile(`^net(?:coreapp)?([0-9]+)\.([0-9]+)(?:-.*)?$`)

func (r *Result) targetFramework(tfm, src string) {
	tfm = strings.ToLower(strings.TrimSpace(tfm))
	if m := tfmRe.FindStringSubmatch(tfm); m != nil {
		r.dotnetSupport(m[1]+"."+m[2], src)
	} else if strings.HasPrefix(tfm, "net4") || strings.HasPrefix(tfm, "v4") {
		r.skip("%s: .NET Framework %s is patched by Windows Update, not checked", src, tfm)
	}
}

// depsJSON reads the file that dotnet publish writes next to the program. It
// names every package that really ships, also the indirect ones.
func depsJSON(r *Result, data []byte, src string) error {
	var d struct {
		Target struct {
			Name string `json:"name"`
		} `json:"runtimeTarget"`
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if err := json.Unmarshal(trimBOM(data), &d); err != nil {
		return err
	}
	if d.Libraries == nil {
		return fmt.Errorf("no libraries section")
	}
	for k, l := range d.Libraries {
		name, ver, ok := strings.Cut(k, "/")
		if !ok {
			continue
		}
		switch l.Type {
		case "package":
			r.add("NuGet", name, ver, src)
		case "runtimepack": // self-contained program: it carries its own runtime
			r.add("NuGet", strings.TrimPrefix(name, "runtimepack."), ver, src)
		}
	}
	if _, v, ok := strings.Cut(d.Target.Name, "Version=v"); ok && strings.HasPrefix(d.Target.Name, ".NETCoreApp") {
		v, _, _ = strings.Cut(v, "/")
		r.dotnetSupport(v, src)
	}
	return nil
}

func assetsJSON(r *Result, data []byte, src string) error {
	var d struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if err := json.Unmarshal(trimBOM(data), &d); err != nil {
		return err
	}
	for k, l := range d.Libraries {
		if name, ver, ok := strings.Cut(k, "/"); ok && l.Type == "package" {
			r.add("NuGet", name, ver, src)
		}
	}
	return nil
}

func trimBOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}

var exactVersion = regexp.MustCompile(`^\[?([0-9]+(?:\.[0-9]+){1,3}(?:-[0-9A-Za-z.-]+)?)\]?$`)

// project reads csproj, fsproj, vbproj, Directory.Packages.props,
// Directory.Build.props and packages.config. Only direct references are
// visible there.
func project(r *Result, data []byte, src string) error {
	dec := xml.NewDecoder(strings.NewReader(string(trimBOM(data))))
	dec.Strict = false
	props := map[string]string{}
	type ref struct{ name, ver string }
	var refs []ref
	var text string
	var open *ref
	for {
		t, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return err
		}
		switch e := t.(type) {
		case xml.StartElement:
			text = ""
			at := map[string]string{}
			for _, a := range e.Attr {
				at[strings.ToLower(a.Name.Local)] = a.Value
			}
			switch e.Name.Local {
			case "PackageReference", "PackageVersion", "GlobalPackageReference":
				n := at["include"]
				if n == "" {
					n = at["update"]
				}
				v := at["version"]
				if at["versionoverride"] != "" {
					v = at["versionoverride"]
				}
				refs = append(refs, ref{n, v})
				open = &refs[len(refs)-1]
			case "package": // packages.config
				if at["id"] != "" {
					refs = append(refs, ref{at["id"], at["version"]})
				}
			}
		case xml.CharData:
			text += string(e)
		case xml.EndElement:
			v := strings.TrimSpace(text)
			text = ""
			switch e.Name.Local {
			case "Version":
				if open != nil {
					open.ver = v
				}
			case "PackageReference", "PackageVersion", "GlobalPackageReference":
				open = nil
			case "TargetFramework", "TargetFrameworks", "TargetFrameworkVersion":
				for _, f := range strings.Split(v, ";") {
					r.targetFramework(f, src)
				}
			default:
				if v != "" && !strings.ContainsAny(v, "<>\n") {
					props[e.Name.Local] = v
				}
			}
		}
	}
	loose := 0
	for _, x := range refs {
		if x.name == "" {
			continue
		}
		v := x.ver
		if strings.HasPrefix(v, "$(") && strings.HasSuffix(v, ")") {
			v = props[v[2:len(v)-1]]
		}
		if m := exactVersion.FindStringSubmatch(v); m != nil {
			r.add("NuGet", x.name, m[1], src)
		} else if v != "" || path.Base(src) != "Directory.Packages.props" {
			loose++
		}
	}
	if len(refs) > 0 && path.Base(src) != "packages.config" {
		r.skip("%s: indirect NuGet packages are not visible here; scan the publish folder (*.deps.json) or use a packages.lock.json", src)
	}
	if loose > 0 {
		r.skip("%s: %d NuGet reference(s) without an exact version in this file", src, loose)
	}
	return nil
}

var sharedRe = regexp.MustCompile(`(?:^|/)shared/(Microsoft\.(?:NETCore|AspNetCore|WindowsDesktop)\.App)/([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.-]*)$`)

// installedRuntime records an installed shared .NET runtime folder. Microsoft
// publishes advisories for it under the name of the runtime pack.
func (r *Result) installedRuntime(dir, rel string) bool {
	m := sharedRe.FindStringSubmatch(filepath.ToSlash(dir))
	if m == nil {
		return false
	}
	r.add("NuGet", m[1]+".Runtime."+rid(dir), m[2], rel)
	r.dotnetSupport(m[2], rel)
	return true
}

func rid(dir string) string {
	arch := "x64"
	for _, c := range []struct{ file, os string }{{"coreclr.dll", "win"}, {"libcoreclr.dylib", "osx"}, {"libcoreclr.so", "linux"}} {
		if _, err := os.Stat(filepath.Join(dir, "..", "..", "Microsoft.NETCore.App", filepath.Base(dir), c.file)); err == nil {
			return c.os + "-" + arch
		}
	}
	switch runtime.GOOS {
	case "windows":
		return "win-" + arch
	case "darwin":
		return "osx-" + arch
	}
	return "linux-" + arch
}

// dotnetHomes are the usual places of the shared runtimes.
func dotnetHomes(root string) []string {
	if runtime.GOOS == "windows" && (root == "/" || root == "") {
		return []string{filepath.Join(os.Getenv("ProgramFiles"), "dotnet"), filepath.Join(os.Getenv("ProgramFiles(x86)"), "dotnet")}
	}
	return []string{filepath.Join(root, "usr/share/dotnet"), filepath.Join(root, "usr/lib/dotnet"), filepath.Join(root, "usr/lib64/dotnet"), filepath.Join(root, "usr/local/share/dotnet"), filepath.Join(root, "opt/dotnet")}
}

func (r *Result) hostDotnet(root string) {
	for _, home := range dotnetHomes(root) {
		m, _ := filepath.Glob(filepath.Join(home, "shared", "*", "*"))
		for _, d := range m {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				r.installedRuntime(d, filepath.ToSlash(d))
			}
		}
	}
}
