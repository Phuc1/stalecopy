// Package logs looks for behaviour in access and sign-in logs that a firewall
// lets through because each single request is valid: a stolen password, a token
// taken for every user, records read one after the other, a page that only one
// address ever calls.
package logs

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// Result of reading logs.
type Result struct {
	Issues  []issue.Issue
	Lines   int
	Kind    string
	Skipped []string
}

type hit struct {
	at             time.Time
	ip, verb, page string
	agent          string
	status         int
	out            int64
}

type login struct {
	at                        time.Time
	ip, user, land, code, app string
	agent, client             string
	ok, second                bool // signed in; a second factor was asked for
}

// Read judges one file. cdn is the list of addresses that visitors come from
// when everything goes through the CDN; it may be empty.
func Read(name string, rd io.Reader, cdn []netip.Prefix) (*Result, error) {
	r := &Result{}
	b := bufio.NewReaderSize(rd, 1<<20)
	if x, _ := b.Peek(3); string(x) == "\xef\xbb\xbf" {
		_, _ = b.Discard(3)
	}
	first, _ := b.Peek(64 << 10)
	head, _, _ := strings.Cut(string(first), "\n")
	var hs []hit
	var ls []login
	var err error
	switch {
	case strings.Contains(head, "Sign-in error code") && strings.Contains(head, "IP address"):
		r.Kind = "Microsoft Entra sign-ins"
		ls, err = entra(b, r)
	case strings.HasPrefix(head, "#") || strings.Contains(string(first), "\n#Fields:"):
		r.Kind = "IIS"
		hs, err = iis(b, r)
	case strings.HasPrefix(strings.TrimSpace(head), "{"):
		r.Kind = "JSON lines"
		hs, err = jsonLines(b, r)
	case strings.Contains(head, "client_ip") && strings.Contains(head, ","):
		r.Kind = "connections"
		hs, err = connections(b, r)
	default:
		r.Kind = "nginx or Apache"
		hs, err = combined(b, r)
	}
	if err != nil {
		return nil, err
	}
	if len(hs)+len(ls) == 0 {
		return nil, errors.New("no line in a known format (IIS, nginx, Apache, Cloudflare JSON lines, Entra sign-in CSV)")
	}
	add := func(rule string, s issue.Severity, msg, fix string) {
		r.Issues = append(r.Issues, issue.Issue{Rule: rule, Severity: s, File: path.Base(strings.ReplaceAll(name, `\`, "/")), Message: msg, Fix: fix})
	}
	if len(ls) > 0 {
		signins(ls, add)
	}
	if len(hs) > 0 {
		if r.Kind != "connections" {
			requests(hs, add)
		}
		if len(cdn) > 0 {
			around(hs, cdn, add)
		}
	}
	issue.Sort(r.Issues)
	return r, nil
}

// Open reads a file by name.
func Open(name string, cdn []netip.Prefix) (*Result, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(name, f, cdn)
}

func scan(b io.Reader, r *Result, f func(string)) error {
	s := bufio.NewScanner(b)
	s.Buffer(make([]byte, 1<<20), 8<<20)
	for s.Scan() {
		r.Lines++
		f(s.Text())
	}
	return s.Err()
}

func iis(b io.Reader, r *Result) ([]hit, error) {
	at := map[string]int{}
	var hs []hit
	err := scan(b, r, func(l string) {
		if strings.HasPrefix(l, "#") {
			if f, ok := strings.CutPrefix(l, "#Fields:"); ok {
				at = map[string]int{}
				for i, n := range strings.Fields(f) {
					at[strings.ToLower(n)] = i
				}
			}
			return
		}
		f := strings.Fields(l)
		get := func(n string) string {
			if i, ok := at[n]; ok && i < len(f) && f[i] != "-" {
				return f[i]
			}
			return ""
		}
		t, err := time.Parse("2006-01-02 15:04:05", get("date")+" "+get("time"))
		if err != nil {
			return
		}
		ip := get("x-forwarded-for")
		if ip == "" {
			ip = get("c-ip")
		}
		n, _ := strconv.Atoi(get("sc-status"))
		o, _ := strconv.ParseInt(get("sc-bytes"), 10, 64)
		p := get("cs-uri-stem")
		if q := get("cs-uri-query"); q != "" {
			p += "?" + q
		}
		hs = append(hs, hit{t, strings.Trim(strings.Split(ip, ",")[0], "+ "), get("cs-method"), p, strings.ReplaceAll(get("cs(user-agent)"), "+", " "), n, o})
	})
	return hs, err
}

var line = regexp.MustCompile(`^(\S+) \S+ .*?\[([^\]]+)\] "([A-Z]+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?`)

func combined(b io.Reader, r *Result) ([]hit, error) {
	var hs []hit
	err := scan(b, r, func(l string) {
		m := line.FindStringSubmatch(l)
		if m == nil {
			return
		}
		t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
		if err != nil {
			return
		}
		n, _ := strconv.Atoi(m[5])
		o, _ := strconv.ParseInt(m[6], 10, 64)
		hs = append(hs, hit{t.UTC(), m[1], m[3], m[4], m[7], n, o})
	})
	return hs, err
}

func jsonLines(b io.Reader, r *Result) ([]hit, error) {
	var hs []hit
	err := scan(b, r, func(l string) {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) != nil {
			return
		}
		s := func(ks ...string) string {
			for _, k := range ks {
				switch v := m[k].(type) {
				case string:
					if v != "" {
						return v
					}
				case float64:
					return strconv.FormatFloat(v, 'f', -1, 64)
				}
			}
			return ""
		}
		t, err := when(s("EdgeStartTimestamp", "time", "timestamp", "time_iso8601", "@timestamp", "datetime"))
		ip := s("ClientIP", "remote_addr", "client_ip", "clientIP")
		if err != nil || ip == "" {
			return
		}
		n, _ := strconv.Atoi(s("EdgeResponseStatus", "status", "edgeResponseStatus"))
		o, _ := strconv.ParseInt(s("EdgeResponseBytes", "body_bytes_sent", "bytes_sent", "edgeResponseBytes"), 10, 64)
		hs = append(hs, hit{t, ip, s("ClientRequestMethod", "request_method", "method"), s("ClientRequestURI", "request_uri", "uri", "ClientRequestPath", "path"), s("ClientRequestUserAgent", "http_user_agent", "user_agent"), n, o})
	})
	return hs, err
}

func when(s string) (time.Time, error) {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC(), nil
		}
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil && n > 1e9 {
		for n > 1e11 { // milli, micro or nano seconds
			n /= 1000
		}
		return time.Unix(int64(n), 0).UTC(), nil
	}
	return time.Time{}, errors.New("no time")
}

func table(b io.Reader, r *Result, f func(get func(string) string)) error {
	c := csv.NewReader(b)
	c.FieldsPerRecord = -1
	c.LazyQuotes = true
	c.ReuseRecord = true
	h, err := c.Read()
	if err != nil {
		return err
	}
	at := map[string]int{}
	for i, n := range h {
		if n = strings.TrimSpace(n); at[n] == 0 {
			if _, ok := at[n]; !ok {
				at[n] = i
			}
		}
	}
	for {
		rec, err := c.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		r.Lines++
		f(func(n string) string {
			if i, ok := at[n]; ok && i < len(rec) {
				return strings.Clone(rec[i])
			}
			return ""
		})
	}
}

func connections(b io.Reader, r *Result) ([]hit, error) {
	var hs []hit
	err := table(b, r, func(g func(string) string) {
		t, err := when(g("start_timestamp"))
		if err != nil {
			return
		}
		o, _ := strconv.ParseInt(g("tx_bytes"), 10, 64)
		hs = append(hs, hit{at: t, ip: g("client_ip"), out: o})
	})
	return hs, err
}

func entra(b io.Reader, r *Result) ([]login, error) {
	var ls []login
	err := table(b, r, func(g func(string) string) {
		t, err := when(g("Date (UTC)"))
		if err != nil {
			return
		}
		loc := strings.Split(g("Location"), ",")
		ls = append(ls, login{at: t, ip: g("IP address"), user: strings.ToLower(g("Username")), land: strings.TrimSpace(loc[len(loc)-1]), code: g("Sign-in error code"), app: g("Application"), agent: g("User agent"), client: g("Client app"), ok: g("Status") == "Success", second: strings.HasPrefix(g("Authentication requirement"), "Multi")})
	})
	return ls, err
}

// around finds visitors that reached the server without the CDN.
func around(hs []hit, cdn []netip.Prefix, add adder) {
	n, big := 0, int64(0)
	who := map[string]int{}
	var last time.Time
	for _, h := range hs {
		a, err := netip.ParseAddr(h.ip)
		if err != nil || a.IsPrivate() || a.IsLoopback() {
			continue
		}
		in := false
		for _, p := range cdn {
			if p.Contains(a.Unmap()) {
				in = true
				break
			}
		}
		if !in {
			n++
			who[h.ip]++
			big = max(big, h.out)
			if h.at.After(last) {
				last = h.at
			}
		}
	}
	if n > 0 {
		add("logs-around-the-cdn", issue.High, fmt.Sprintf("%d of %d connections came directly, not through the CDN, from %d addresses, the last at %s UTC, the largest answer %s. Most: %s", n, len(hs), len(who), last.Format("2006-01-02 15:04"), size(big), top(who, 4)),
			"close the origin server to everybody but the CDN, otherwise its firewall can be walked around")
	}
}

type adder func(rule string, s issue.Severity, msg, fix string)

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

func top(m map[string]int, n int) string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if m[ks[i]] != m[ks[j]] {
			return m[ks[i]] > m[ks[j]]
		}
		return ks[i] < ks[j]
	})
	var out []string
	for i, k := range ks {
		if i == n {
			out = append(out, "...")
			break
		}
		out = append(out, fmt.Sprintf("%s (%d)", k, m[k]))
	}
	return strings.Join(out, ", ")
}

func cleanPath(p string) string {
	p, _, _ = strings.Cut(p, "?")
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	return p
}
