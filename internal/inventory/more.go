package inventory

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var (
	yarnHead = regexp.MustCompile(`^"?((?:@[^@/"]+/)?[^@/",]+)@`)
	yarnVer  = regexp.MustCompile(`^  version:? "?([^"\s]+)"?$`)
	pnpmKey  = regexp.MustCompile(`^  '?/?((?:@[^@/']+/)?[^@/'(]+)[@/]([0-9][^:'(]*)(?:\([^:]*\))?'?:`)
)

func yarnLock(r *Result, data []byte, src string) error {
	name := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		t := strings.TrimRight(sc.Text(), "\r")
		if t == "" || t[0] == '#' {
			continue
		}
		if t[0] != ' ' {
			name = ""
			if m := yarnHead.FindStringSubmatch(t); m != nil && !strings.Contains(t, "@workspace:") {
				name = m[1]
				// alias "x@npm:real@1.0"
				if _, a, ok := strings.Cut(t, "@npm:"); ok {
					if am := yarnHead.FindStringSubmatch(a); am != nil {
						name = am[1]
					}
				}
			}
			continue
		}
		if m := yarnVer.FindStringSubmatch(t); m != nil && name != "" {
			r.add("npm", name, m[1], src)
			name = ""
		}
	}
	return sc.Err()
}

func pnpmLock(r *Result, data []byte, src string) error {
	in := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		t := strings.TrimRight(sc.Text(), "\r")
		if t != "" && t[0] != ' ' {
			in = t == "packages:"
			continue
		}
		if !in {
			continue
		}
		if m := pnpmKey.FindStringSubmatch(t); m != nil {
			v, _, _ := strings.Cut(m[2], "_")
			r.add("npm", m[1], v, src)
		}
	}
	return sc.Err()
}

func pipfileLock(r *Result, data []byte, src string) error {
	var l map[string]json.RawMessage
	if err := json.Unmarshal(data, &l); err != nil {
		return err
	}
	for _, k := range []string{"default", "develop"} {
		var m map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(l[k], &m) != nil {
			continue
		}
		for n, p := range m {
			r.add("PyPI", pyName(n), strings.TrimPrefix(p.Version, "=="), src)
		}
	}
	return nil
}

func gradleLock(r *Result, data []byte, src string) error {
	for _, t := range strings.Split(string(data), "\n") {
		t, _, _ = strings.Cut(strings.TrimSpace(t), "=")
		if f := strings.Split(t, ":"); len(f) == 3 && f[0] != "" && t[0] != '#' {
			r.add("Maven", f[0]+":"+f[1], f[2], src)
		}
	}
	return nil
}

func pom(r *Result, data []byte, src string) error {
	type dep struct {
		G string `xml:"groupId"`
		A string `xml:"artifactId"`
		V string `xml:"version"`
	}
	var p struct {
		Version string `xml:"version"`
		Parent  dep    `xml:"parent"`
		Props   struct {
			All []struct {
				XMLName xml.Name
				V       string `xml:",chardata"`
			} `xml:",any"`
		} `xml:"properties"`
		Deps    []dep `xml:"dependencies>dependency"`
		Managed []dep `xml:"dependencyManagement>dependencies>dependency"`
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if err := d.Decode(&p); err != nil {
		return err
	}
	props := map[string]string{"project.version": p.Version, "project.parent.version": p.Parent.V}
	for _, x := range p.Props.All {
		props[x.XMLName.Local] = strings.TrimSpace(x.V)
	}
	loose := 0
	for _, x := range append(p.Deps, p.Managed...) {
		v := strings.TrimSpace(x.V)
		if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
			v = props[v[2:len(v)-1]]
		}
		if v == "" || strings.ContainsAny(v, "$[(,") || strings.Contains(x.G, "$") {
			loose++
			continue
		}
		r.add("Maven", strings.TrimSpace(x.G)+":"+strings.TrimSpace(x.A), v, src)
	}
	r.skip("%s: indirect Maven packages are not visible here; scan the built .jar or .war", src)
	if loose > 0 {
		r.skip("%s: %d Maven reference(s) without a version in this file", src, loose)
	}
	return nil
}

const (
	maxJar     = 1 << 30
	maxInner   = 256 << 20
	maxJarDeep = 3
)

// jar reads META-INF/maven/**/pom.properties, also of jars inside a jar.
func jar(r *Result, z *zip.Reader, src string, deep int, left *int64) {
	found := false
	for _, f := range z.File {
		low := strings.ToLower(f.Name)
		switch {
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			b, err := readZip(f, 1<<20, left)
			if err != nil {
				continue
			}
			m := map[string]string{}
			for _, l := range strings.Split(string(b), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
					m[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			if m["groupId"] != "" && m["artifactId"] != "" {
				r.add("Maven", m["groupId"]+":"+m["artifactId"], m["version"], src)
				found = true
			}
		case strings.HasSuffix(low, ".jar") || strings.HasSuffix(low, ".war"):
			found = true
			if deep >= maxJarDeep {
				r.skip("%s!%s: nested too deep", src, f.Name)
				continue
			}
			b, err := readZip(f, maxInner, left)
			if err != nil {
				r.skip("%s!%s: %v", src, f.Name, err)
				continue
			}
			in, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				r.skip("%s!%s: not a readable jar", src, f.Name)
				continue
			}
			jar(r, in, src+"!"+f.Name, deep+1, left)
		}
	}
	if !found {
		r.skip("%s: no Maven name inside, version unknown", src)
	}
}

// readZip refuses archives that grow without end.
func readZip(f *zip.File, limit int64, left *int64) ([]byte, error) {
	if int64(f.UncompressedSize64) > min(limit, *left) {
		return nil, fmt.Errorf("too large")
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	lim := min(limit, *left)
	b, err := io.ReadAll(io.LimitReader(rc, lim+1))
	if int64(len(b)) > lim {
		return nil, fmt.Errorf("too large")
	}
	*left -= int64(len(b))
	return b, err
}
