package inventory

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

func scanFiles(t *testing.T, files map[string]string) (pk []string, r *Result) {
	t.Helper()
	d := t.TempDir()
	for n, s := range files {
		p := filepath.Join(d, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Deps(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Packages {
		pk = append(pk, p.Ecosystem+" "+p.Name+" "+p.Version)
	}
	sort.Strings(pk)
	return slices.Compact(pk), r
}

func TestNewParsers(t *testing.T) {
	old := Now
	Now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }
	defer func() { Now = old }()
	for _, c := range []struct{ name, file, text, want, issues string }{
		{"deps.json", "out/App.deps.json", "\xef\xbb\xbf" + `{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0/linux-x64"},"libraries":{"App/1.0.0":{"type":"project"},"Newtonsoft.Json/12.0.1":{"type":"package"},"runtimepack.Microsoft.AspNetCore.App.Runtime.linux-x64/8.0.20":{"type":"runtimepack"}}}`,
			"NuGet Microsoft.AspNetCore.App.Runtime.linux-x64 8.0.20,NuGet Newtonsoft.Json 12.0.1", "HIGH"},
		{"csproj", "a/App.csproj", `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net10.0;netstandard2.0</TargetFrameworks><JsonV>12.0.2</JsonV></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="$(JsonV)"/><PackageReference Include="B"><Version>1.2.3</Version></PackageReference><PackageReference Include="C" Version="4.*"/></ItemGroup></Project>`,
			"NuGet B 1.2.3,NuGet Newtonsoft.Json 12.0.2", ""},
		{"central", "Directory.Packages.props", `<Project><ItemGroup><PackageVersion Include="A" Version="[2.0.0]"/></ItemGroup></Project>`, "NuGet A 2.0.0", ""},
		{"packages.config", "packages.config", `<?xml version="1.0"?><packages><package id="log4net" version="2.0.8"/></packages>`, "NuGet log4net 2.0.8", ""},
		{"assets", "obj/project.assets.json", `{"libraries":{"A/1.0.0":{"type":"package"},"P/1.0.0":{"type":"project"}}}`, "NuGet A 1.0.0", ""},
		{"runtime folder", "usr/share/dotnet/shared/Microsoft.AspNetCore.App/8.0.20/x.dll", "", "NuGet Microsoft.AspNetCore.App.Runtime.linux-x64 8.0.20", "HIGH"},
		{"yarn 1", "yarn.lock", "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.1.2\"\n  dependencies:\n    semver \"^5\"\n\nlodash@^4.17.0:\n  version \"4.17.4\"\n", "npm @babel/core 7.1.2,npm lodash 4.17.4", ""},
		{"yarn 2", "yarn.lock", "__metadata:\n  version: 8\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.4\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n", "npm lodash 4.17.4", ""},
		{"pnpm 9", "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n\n  '@babel/core@7.1.2':\n    resolution: {}\n\n  lodash@4.17.4:\n    resolution: {}\nsnapshots:\n  x@1.0.0: {}\n", "npm @babel/core 7.1.2,npm lodash 4.17.4", ""},
		{"pnpm 6", "pnpm-lock.yaml", "packages:\n\n  /@babel/core@7.1.2(a@1.0.0):\n    resolution: {}\n  /lodash/4.17.4:\n    resolution: {}\n", "npm @babel/core 7.1.2,npm lodash 4.17.4", ""},
		{"pipfile", "Pipfile.lock", `{"_meta":{},"default":{"Django":{"version":"==3.2.1"}},"develop":{}}`, "PyPI django 3.2.1", ""},
		{"gradle", "gradle.lockfile", "# c\norg.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\nempty=\n", "Maven org.apache.logging.log4j:log4j-core 2.14.1", ""},
		{"pom", "pom.xml", `<?xml version="1.0" encoding="ISO-8859-1"?><project xmlns="http://maven.apache.org/POM/4.0.0"><version>1</version><properties><l.v>2.14.1</l.v></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${l.v}</version></dependency><dependency><groupId>g</groupId><artifactId>b</artifactId></dependency></dependencies></project>`, "Maven g:a 2.14.1", ""},
	} {
		pk, r := scanFiles(t, map[string]string{c.file: c.text})
		sev := ""
		for _, i := range r.Issues {
			sev += string(i.Severity)
		}
		got := strings.Join(pk, ",")
		for _, o := range []string{"win-", "osx-"} { // the folder name alone does not tell the system
			got = strings.ReplaceAll(got, ".Runtime."+o, ".Runtime.linux-")
		}
		if got != c.want || sev != c.issues {
			t.Errorf("%s: got %q %q, want %q %q (%v)", c.name, got, sev, c.want, c.issues, r.NotAssessed)
		}
	}
}

func TestJarInJar(t *testing.T) {
	mk := func(files map[string]string) string {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for n, s := range files {
			w, err := z.Create(n)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(s)); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	in := mk(map[string]string{"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"})
	pk, _ := scanFiles(t, map[string]string{"app.jar": mk(map[string]string{"BOOT-INF/lib/log4j-core.jar": in})})
	if strings.Join(pk, ",") != "Maven org.apache.logging.log4j:log4j-core 2.14.1" {
		t.Error(pk)
	}
	// A deep chain must stop and say so.
	deep := in
	for range 6 {
		deep = mk(map[string]string{"a.jar": deep})
	}
	_, r := scanFiles(t, map[string]string{"app.jar": deep})
	if !strings.Contains(strings.Join(r.NotAssessed, "\n"), "nested too deep") {
		t.Error(r.NotAssessed)
	}
}
