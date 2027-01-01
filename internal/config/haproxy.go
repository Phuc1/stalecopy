package config

import (
	"regexp"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

type section struct {
	kind, name string
	line       int
	lines      []stmt
}

type stmt struct {
	f    []string
	text string
	line int
}

var hapSections = map[string]bool{"global": true, "defaults": true, "frontend": true, "backend": true, "listen": true, "peers": true, "resolvers": true, "userlist": true, "cache": true, "program": true, "ring": true, "http-errors": true, "fcgi-app": true, "mailers": true, "crt-store": true, "traces": true, "log-forward": true}

// IsHAProxy guesses by the section names that every configuration has.
func IsHAProxy(s string) bool {
	m := regexp.MustCompile(`(?m)^(defaults|frontend|backend|listen|global)\b[^{;=\n]*$`).FindAllString(s, -1)
	return len(m) >= 2 && !strings.Contains(s, "{\n")
}

func hapParse(s string) []section {
	var out []section
	for i, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			continue
		}
		if k := strings.Index(t, " #"); k >= 0 {
			t = strings.TrimSpace(t[:k])
		}
		f := strings.Fields(t)
		if hapSections[f[0]] {
			x := section{kind: f[0], line: i + 1}
			if len(f) > 1 {
				x.name = f[1]
			}
			out = append(out, x)
			continue
		}
		if len(out) > 0 {
			c := &out[len(out)-1]
			c.lines = append(c.lines, stmt{f, t, i + 1})
		}
	}
	return out
}

var (
	hapHeaderIP = regexp.MustCompile(`(?i)\b(?:req\.)?(?:hdr_ip|hdr|fhdr)\((?:x-forwarded-for|x-real-ip|cf-connecting-ip|true-client-ip)\b`)
	hapOldTLS   = regexp.MustCompile(`(?i)ssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)\b`)
)

// HAProxy checks one file.
func HAProxy(file, text string) []issue.Issue {
	var out []issue.Issue
	add := func(rule string, s issue.Severity, line int, msg, fix string) {
		out = append(out, issue.Issue{Rule: rule, Severity: s, File: file, Line: line, Message: msg, Fix: fix})
	}
	secs := hapParse(text)
	timeouts := map[string]bool{}
	observe, mode := false, ""
	for _, s := range secs {
		if s.kind != "defaults" {
			continue
		}
		for _, l := range s.lines {
			if l.f[0] == "timeout" && len(l.f) > 1 {
				timeouts[l.f[1]] = true
			}
			if l.f[0] == "default-server" && strings.Contains(l.text, "observe") {
				observe = true
			}
			if l.f[0] == "mode" && len(l.f) > 1 {
				mode = l.f[1]
			}
		}
	}
	for _, s := range secs {
		least, hash, stats, statsAuth, servers := 0, 0, 0, false, 0
		obs, key, own, smode := observe, false, map[string]bool{}, mode
		for _, l := range s.lines {
			if hapHeaderIP.MatchString(l.text) && !strings.Contains(l.text, "log-format") {
				// Fine when the same rule also checks who is connected.
				counts := strings.Contains(l.text, "track-sc") || strings.HasPrefix(l.text, "stick")
				acl := l.f[0] == "acl"
				trusted := regexp.MustCompile(`\bif\b.*\b(from|is|src|trusted|cf|cdn|cloudflare|proxy)`).MatchString(strings.ToLower(l.text))
				if (counts || acl) && !trusted {
					add("haproxy-trusts-header-ip", issue.Medium, l.line,
						"a limit or an access rule uses a client address from a header; a client that reaches HAProxy directly can write it",
						"only when the connection comes from your CDN: http-request set-src hdr(CF-Connecting-IP) if { src -f /etc/haproxy/cdn-ips.lst }, then use src")
				}
			}
			if m := hapOldTLS.FindStringSubmatch(l.text); m != nil {
				add("haproxy-old-tls", issue.Medium, l.line, "ssl-min-ver allows "+m[1], "ssl-min-ver TLSv1.2")
			}
			switch l.f[0] {
			case "mode":
				if len(l.f) > 1 {
					smode = l.f[1]
				}
			case "timeout":
				if len(l.f) > 1 {
					own[l.f[1]] = true
				}
			case "balance":
				if len(l.f) > 1 && l.f[1] == "leastconn" {
					least = l.line
				}
			case "hash-type":
				if len(l.f) > 1 && l.f[1] == "consistent" {
					hash = l.line
				}
			case "stats":
				if len(l.f) > 1 && (l.f[1] == "enable" || l.f[1] == "uri") && stats == 0 {
					stats = l.line
				}
				if len(l.f) > 1 && (l.f[1] == "auth" || l.f[1] == "http-request") {
					statsAuth = true
				}
			case "http-request":
				if strings.Contains(l.text, "auth") || strings.Contains(l.text, "deny") {
					statsAuth = true
				}
			case "server", "default-server", "server-template":
				if l.f[0] != "default-server" {
					servers++
				}
				if strings.Contains(l.text, "observe ") {
					obs = true
				}
				if strings.Contains(l.text, "hash-key ") {
					key = true
				}
				if strings.Contains(l.text, " ssl ") && strings.Contains(l.text, "verify none") {
					add("haproxy-backend-no-verify", issue.Medium, l.line, "the certificate of the backend is not checked (verify none)", "verify required ca-file /path/ca.pem")
				}
			}
		}
		if s.kind == "global" || s.kind == "defaults" {
			continue
		}
		if stats > 0 && !statsAuth {
			add("haproxy-stats-open", issue.Medium, stats, "the statistics page of "+s.name+" has no password", "stats auth user:password, or bind it to 127.0.0.1")
		}
		if least > 0 && servers > 1 && !obs && smode != "tcp" {
			add("haproxy-leastconn-sinkhole", issue.Low, least, "backend "+s.name+" uses leastconn without observe: a server that fails fast looks idle and draws most requests (87% errors in our lab)",
				"default-server check observe layer7 error-limit 10 on-error mark-down")
		}
		if hash > 0 && servers > 1 && !key {
			add("haproxy-hash-by-position", issue.Info, hash, "consistent hash numbers the servers by their position: two HAProxy nodes with another order send 80% of the keys elsewhere", "hash-key addr-port on the servers (HAProxy 3.0 or newer)")
		}
		if (s.kind == "frontend" || s.kind == "listen") && smode == "http" && !timeouts["http-request"] && !own["http-request"] {
			add("haproxy-no-request-timeout", issue.Low, s.line, s.kind+" "+s.name+" has no timeout http-request: slow clients can hold connections open", "timeout http-request 10s")
		}
	}
	return out
}
