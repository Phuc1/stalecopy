// Package osv talks to https://osv.dev and downloads fix commits from GitHub.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Client holds the endpoints, so tests can replace them.
type Client struct {
	API    string
	GitHub string
	KEV    string
	HTTP   *http.Client
}

// New returns a client for the public services. Proxies from the environment
// are honoured.
func New() *Client {
	return &Client{
		API:    "https://api.osv.dev",
		GitHub: "https://github.com",
		KEV:    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
		HTTP:   &http.Client{Timeout: 60 * time.Second},
	}
}

// Vuln is the part of an OSV record that is used here.
type Vuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DB struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Repo   string              `json:"repo"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Package is one installed or locked package.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"` // file it was read from
}

// Finding joins a package with one vulnerability.
type Finding struct {
	Package
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity,omitempty"`
	FixedIn  []string `json:"fixed_in,omitempty"`
	KEV      bool     `json:"known_exploited"`
}

const maxBody = 64 << 20

func (c *Client) do(ctx context.Context, method, u string, body []byte) ([]byte, error) {
	var last error
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(try) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "stalecopy (+https://github.com/Phuc1/stalecopy)")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := c.HTTP.Do(req)
		if err != nil {
			last = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		res.Body.Close()
		switch {
		case err != nil:
			last = err
		case len(b) > maxBody:
			return nil, fmt.Errorf("%s: answer is too large", u)
		case res.StatusCode == http.StatusOK:
			return b, nil
		case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
			last = fmt.Errorf("%s: %s", u, res.Status)
		default:
			return nil, fmt.Errorf("%s: %s", u, res.Status)
		}
	}
	return nil, last
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$`)

// Get reads one record.
func (c *Client) Get(ctx context.Context, id string) (*Vuln, error) {
	if !idRe.MatchString(id) {
		return nil, fmt.Errorf("bad vulnerability id %q", id)
	}
	b, err := c.do(ctx, http.MethodGet, c.API+"/v1/vulns/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	v := new(Vuln)
	return v, json.Unmarshal(b, v)
}

// Query asks for all known vulnerabilities of the packages. An error means the
// answer is incomplete: callers must not print "nothing found".
func (c *Client) Query(ctx context.Context, pkgs []Package) ([]Finding, error) {
	type q struct {
		Version string            `json:"version"`
		Package map[string]string `json:"package"`
		Token   string            `json:"page_token,omitempty"`
	}
	type item struct {
		pkg   int
		token string
	}
	var todo []item
	for i := range pkgs {
		todo = append(todo, item{pkg: i})
	}
	ids := make([]map[string]bool, len(pkgs))
	for len(todo) > 0 {
		n := min(len(todo), 500)
		part := todo[:n]
		todo = todo[n:]
		var req struct {
			Queries []q `json:"queries"`
		}
		for _, it := range part {
			p := pkgs[it.pkg]
			req.Queries = append(req.Queries, q{p.Version, map[string]string{"name": p.Name, "ecosystem": p.Ecosystem}, it.token})
		}
		body, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		b, err := c.do(ctx, http.MethodPost, c.API+"/v1/querybatch", body)
		if err != nil {
			return nil, err
		}
		var res struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				Next string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, err
		}
		if len(res.Results) != len(part) {
			return nil, errors.New("osv.dev: number of answers does not match")
		}
		for i, r := range res.Results {
			k := part[i].pkg
			for _, v := range r.Vulns {
				if ids[k] == nil {
					ids[k] = map[string]bool{}
				}
				ids[k][v.ID] = true
			}
			if r.Next != "" && r.Next != part[i].token {
				todo = append(todo, item{k, r.Next})
			}
		}
	}
	need := map[string]*Vuln{}
	for _, m := range ids {
		for id := range m {
			need[id] = nil
		}
	}
	if err := c.fill(ctx, need); err != nil {
		return nil, err
	}
	var out []Finding
	for i, m := range ids {
		for id := range m {
			v := need[id]
			if v.Withdrawn != "" {
				continue
			}
			out = append(out, Finding{Package: pkgs[i], ID: v.ID, Aliases: append(v.Aliases, v.Upstream...), Summary: v.Summary, Severity: v.severity(), FixedIn: v.fixed(pkgs[i])})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Source+"\x00"+a.Name+"\x00"+a.ID < b.Source+"\x00"+b.Name+"\x00"+b.ID
	})
	return out, nil
}

func (c *Client) fill(ctx context.Context, need map[string]*Vuln) error {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		first error
		ch    = make(chan string)
	)
	for range 24 {
		wg.Go(func() {
			for id := range ch {
				v, err := c.Get(ctx, id)
				mu.Lock()
				if err != nil && first == nil {
					first = err
				}
				if err == nil {
					need[id] = v
				}
				mu.Unlock()
			}
		})
	}
	list := make([]string, 0, len(need))
	for id := range need {
		list = append(list, id)
	}
	for _, id := range list {
		ch <- id
	}
	close(ch)
	wg.Wait()
	return first
}

func (v *Vuln) severity() string {
	if v.DB.Severity != "" {
		return strings.ToUpper(v.DB.Severity)
	}
	for _, s := range v.Severity {
		if s.Score != "" {
			return s.Score
		}
	}
	return ""
}

func (v *Vuln) fixed(p Package) []string {
	seen := map[string]bool{}
	for _, a := range v.Affected {
		if a.Package.Name != p.Name || a.Package.Ecosystem != p.Ecosystem {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" {
					seen[f] = true
				}
			}
		}
	}
	return sorted(seen)
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MarkKEV flags findings that are in the CISA list of exploited CVEs.
func (c *Client) MarkKEV(ctx context.Context, fs []Finding) error {
	b, err := c.do(ctx, http.MethodGet, c.KEV, nil)
	if err != nil {
		return err
	}
	var k struct {
		V []struct {
			ID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return err
	}
	if len(k.V) == 0 {
		return errors.New("KEV list is empty")
	}
	set := map[string]bool{}
	for _, v := range k.V {
		set[v.ID] = true
	}
	for i := range fs {
		for _, id := range append([]string{fs[i].ID}, fs[i].Aliases...) {
			if set[id] {
				fs[i].KEV = true
			}
		}
	}
	return nil
}

var (
	commitRe = regexp.MustCompile(`^https?://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})/commit/([0-9a-f]{7,64})(?:\.patch|\.diff)?/?$`)
	repoRe   = regexp.MustCompile(`^https?://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$`)
	shaRe    = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
)

// Commit is a fix commit on GitHub.
type Commit struct{ Owner, Repo, SHA string }

// Commits lists the fix commits that a record names. Links to a commit come
// first. The "fixed" points of a Git range are only used when there is no such
// link: they are often release commits, also of other projects.
func (v *Vuln) Commits() []Commit {
	seen := map[string]bool{}
	var out []Commit
	add := func(o, r, s string) {
		k := strings.ToLower(o + "/" + r + "/" + s[:7])
		if !seen[k] && r != "." && r != ".." {
			seen[k] = true
			out = append(out, Commit{o, r, s})
		}
	}
	for _, r := range v.References {
		if r.Type == "INTRODUCED" {
			continue
		}
		if m := commitRe.FindStringSubmatch(strings.SplitN(r.URL, "#", 2)[0]); m != nil {
			add(m[1], m[2], m[3])
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, a := range v.Affected {
		for _, r := range a.Ranges {
			m := repoRe.FindStringSubmatch(r.Repo)
			if r.Type != "GIT" || m == nil {
				continue
			}
			for _, e := range r.Events {
				if s := e["fixed"]; shaRe.MatchString(s) {
					add(m[1], m[2], s)
				}
			}
		}
	}
	return out
}

var pinRe = regexp.MustCompile(`^([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})@([0-9a-f]{40})$`)

func fileName(id string, k Commit) string {
	return fmt.Sprintf("%s__%s_%s__%.12s.patch", strings.ReplaceAll(id, ":", "-"), k.Owner, k.Repo, k.SHA)
}

// PinnedName is the file that Pull writes for ID=owner/repo@commit.
func PinnedName(arg string) (string, bool) {
	id, pin, _ := strings.Cut(arg, "=")
	m := pinRe.FindStringSubmatch(pin)
	if m == nil {
		return "", false
	}
	return fileName(id, Commit{m[1], m[2], m[3]}), true
}

// Pull stores the fix commits of one vulnerability as patch files. The form
// ID=owner/repo@commit names the commit directly and does not ask OSV.
func (c *Client) Pull(ctx context.Context, arg, dir string, limit int) (files, warn []string, err error) {
	id, pin, pinned := strings.Cut(arg, "=")
	var cs []Commit
	if pinned {
		m := pinRe.FindStringSubmatch(pin)
		if m == nil || !idRe.MatchString(id) || m[2] == "." || m[2] == ".." {
			return nil, nil, fmt.Errorf("%q: want ID=owner/repo@<40 digit commit>", arg)
		}
		cs = []Commit{{m[1], m[2], m[3]}}
	} else {
		v, err := c.Get(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		cs = v.Commits()
	}
	if len(cs) == 0 {
		return nil, nil, fmt.Errorf("%s: the OSV record names no GitHub fix commit; use %s=owner/repo@commit", id, id)
	}
	for _, k := range cs {
		name := fileName(id, k)
		b, err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/%s/%s/commit/%s.patch", c.GitHub, k.Owner, k.Repo, k.SHA), nil)
		if err != nil {
			warn = append(warn, err.Error())
			continue
		}
		if n := bytes.Count(b, []byte("\n+++ ")); n == 0 || n > limit {
			warn = append(warn, fmt.Sprintf("%s: %d files changed, not used (a release or merge commit?)", name, n))
			continue
		}
		// A file that exists must be complete, also after an interrupted run.
		tmp := filepath.Join(dir, name+".part")
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return files, warn, err
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			return files, warn, err
		}
		files = append(files, name)
	}
	if len(files) == 0 {
		err = fmt.Errorf("%s: no usable fix commit", id)
	}
	return files, warn, err
}
