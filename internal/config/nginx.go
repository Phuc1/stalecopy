// Package config reads nginx and HAProxy settings and reports the ones that
// switch off a protection. Each file is read as text; nothing is executed.
package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// Directive is one nginx statement with its block.
type Directive struct {
	Name  string
	Args  []string
	Line  int
	Block []Directive
}

type token struct {
	s      string
	line   int
	quoted bool
}

func nginxTokens(s string) []token {
	var out []token
	line := 1
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == ';' || c == '{' || c == '}':
			out = append(out, token{string(c), line, false})
			i++
		case c == '"' || c == '\'':
			start, q := line, c
			var b strings.Builder
			for i++; i < len(s) && s[i] != q; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i])
					i++
				}
				if s[i] == '\n' {
					line++
				}
				b.WriteByte(s[i])
			}
			i++
			out = append(out, token{b.String(), start, true})
		default:
			j := i
			for j < len(s) {
				if s[j] == '\\' && j+1 < len(s) {
					j += 2
					continue
				}
				if s[j] == '$' && j+1 < len(s) && s[j+1] == '{' {
					if k := strings.IndexByte(s[j:], '}'); k > 0 {
						j += k + 1
						continue
					}
				}
				if strings.IndexByte(" \t\r\n;{}", s[j]) >= 0 {
					break
				}
				j++
			}
			j = min(j, len(s))
			out = append(out, token{s[i:j], line, false})
			line += strings.Count(s[i:j], "\n")
			i = j
		}
	}
	return out
}

// dropLua empties *_by_lua_block { ... }: that is Lua, with its own rules for
// quotes and braces. Line breaks stay, so line numbers stay right.
func dropLua(s string) string {
	const mark = "_by_lua_block"
	if !strings.Contains(s, mark) {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, mark)
		if i < 0 {
			break
		}
		o := strings.IndexByte(s[i:], '{')
		if o < 0 {
			break
		}
		o += i + 1
		b.WriteString(s[:o])
		k, depth := o, 1
		for k < len(s) && depth > 0 {
			switch c := s[k]; c {
			case '{':
				depth++
			case '}':
				depth--
			case '"', '\'':
				for k++; k < len(s) && s[k] != c && s[k] != '\n'; k++ {
					if s[k] == '\\' {
						k++
					}
				}
			case '-':
				if strings.HasPrefix(s[k:], "--") {
					for k < len(s) && s[k] != '\n' {
						k++
					}
				}
			}
			k++
		}
		k = min(k, len(s))
		b.WriteString(strings.Repeat("\n", strings.Count(s[o:k], "\n")))
		if depth == 0 {
			k-- // keep the closing brace
		}
		s = s[k:]
	}
	b.WriteString(s)
	return b.String()
}

// ParseNginx builds the tree. ok is false when the text is not nginx syntax.
func ParseNginx(s string) (ds []Directive, ok bool) {
	t := nginxTokens(dropLua(s))
	i := 0
	ok = true
	var block func(depth int) []Directive
	block = func(depth int) []Directive {
		var out []Directive
		var cur *Directive
		for i < len(t) {
			x := t[i]
			i++
			switch {
			case !x.quoted && x.s == ";":
				if cur != nil {
					out = append(out, *cur)
				}
				cur = nil
			case !x.quoted && x.s == "{":
				if cur == nil || depth > 50 {
					ok = false
					return out
				}
				cur.Block = block(depth + 1)
				out = append(out, *cur)
				cur = nil
			case !x.quoted && x.s == "}":
				if depth == 0 || cur != nil {
					ok = false
				}
				return out
			case cur == nil:
				cur = &Directive{Name: x.s, Line: x.line}
			default:
				cur.Args = append(cur.Args, x.s)
			}
		}
		if depth > 0 || cur != nil {
			ok = false
		}
		return out
	}
	ds = block(0)
	return ds, ok
}

// A header variable holds what the client wrote.
var clientVar = regexp.MustCompile(`\$\{?(?:http_(?:x_forwarded_for|x_real_ip|cf_connecting_ip|true_client_ip|x_client_ip|forwarded)|proxy_add_x_forwarded_for)\b`)

// Nginx checks all files of one configuration together, because upstream and
// location are often in different files.
type Nginx struct {
	issues   []issue.Issue
	least    []pos // upstreams with least_conn
	failover bool  // proxy_next_upstream with a 5xx code is present
}

type pos struct {
	file string
	line int
	name string
}

func (n *Nginx) add(rule string, s issue.Severity, file string, line int, msg, fix string) {
	n.issues = append(n.issues, issue.Issue{Rule: rule, Severity: s, File: file, Line: line, Message: msg, Fix: fix})
}

// File checks one file.
func (n *Nginx) File(file string, ds []Directive) { n.walk(file, ds, nil) }

func (n *Nginx) walk(file string, ds []Directive, parent *Directive) {
	realHeader, realFrom := 0, false
	for i := range ds {
		d := &ds[i]
		arg := strings.Join(d.Args, " ")
		switch d.Name {
		case "set_real_ip_from":
			realFrom = true
			if p, err := netip.ParsePrefix(arg); err == nil && p.Bits() == 0 {
				n.add("nginx-real-ip-any", issue.High, file, d.Line,
					"set_real_ip_from "+arg+" lets every client choose its own IP address: allow lists, rate limits and logs can be forged",
					"list only the addresses of your proxy or CDN (Cloudflare: https://www.cloudflare.com/ips/)")
			}
		case "real_ip_header":
			if !strings.EqualFold(arg, "proxy_protocol") {
				realHeader = d.Line
			}
		case "limit_req_zone", "limit_conn_zone":
			if len(d.Args) > 0 && clientVar.MatchString(d.Args[0]) {
				n.add("nginx-limit-by-header", issue.High, file, d.Line,
					d.Name+" counts by "+d.Args[0]+", which the client writes: a new value for each request avoids the limit",
					"use $binary_remote_addr together with set_real_ip_from for your proxy addresses only")
			}
		case "geo", "map":
			// geo $header_var $x is an allow list on a forged value.
			if d.Name == "geo" && len(d.Args) == 2 && clientVar.MatchString(d.Args[0]) {
				n.add("nginx-geo-by-header", issue.High, file, d.Line, "geo decides by "+d.Args[0]+", which the client writes",
					"use geo with the real address (ngx_http_realip_module) or the proxy list of geo")
			}
		case "ssl_protocols":
			for _, a := range d.Args {
				if a == "SSLv2" || a == "SSLv3" || a == "TLSv1" || a == "TLSv1.1" {
					n.add("nginx-old-tls", issue.Medium, file, d.Line, "ssl_protocols allows "+a, "ssl_protocols TLSv1.2 TLSv1.3;")
					break
				}
			}
		case "return", "rewrite":
			target := arg
			if d.Name == "rewrite" && len(d.Args) > 1 {
				target = d.Args[1]
			}
			redirect := d.Name == "return" && len(d.Args) > 1 && strings.HasPrefix(d.Args[0], "3") || d.Name == "rewrite" && (strings.HasSuffix(arg, " redirect") || strings.HasSuffix(arg, " permanent"))
			if redirect && regexp.MustCompile(`\$\{?(?:uri|document_uri)\b`).MatchString(target) {
				n.add("nginx-crlf-redirect", issue.High, file, d.Line,
					"the redirect contains $uri, which nginx has already decoded: %0d%0a in the address adds header lines to the answer", "use $request_uri")
			}
		case "location":
			n.alias(file, d)
		case "upstream":
			n.upstream(file, d)
		case "proxy_next_upstream":
			if strings.Contains(arg, "http_50") {
				n.failover = true
			}
		}
		if d.Block != nil {
			n.walk(file, d.Block, d)
		}
	}
	if realHeader > 0 && !realFrom && (parent == nil || parent.Name == "http" || parent.Name == "server") {
		n.add("nginx-real-ip-unset", issue.Info, file, realHeader, "real_ip_header without set_real_ip_from in the same block: no effect unless another file sets it", "add set_real_ip_from for each proxy address")
	}
}

func (n *Nginx) alias(file string, d *Directive) {
	if len(d.Args) != 1 && !(len(d.Args) == 2 && d.Args[0] == "^~") {
		return // exact or regular expression
	}
	loc := d.Args[len(d.Args)-1]
	if strings.HasSuffix(loc, "/") {
		return
	}
	for _, b := range d.Block {
		if b.Name == "alias" && len(b.Args) == 1 && strings.HasSuffix(b.Args[0], "/") {
			n.add("nginx-alias-traversal", issue.High, file, d.Line,
				fmt.Sprintf("location %s has no slash at the end but its alias has: %s../ reads files next to the folder", loc, loc),
				"write location "+loc+"/")
		}
	}
}

func (n *Nginx) upstream(file string, d *Directive) {
	zone, maxc, least, consistent, servers, named := false, 0, 0, 0, 0, false
	for _, b := range d.Block {
		switch b.Name {
		case "zone":
			zone = true
		case "least_conn":
			least = b.Line
		case "random":
			if strings.Contains(strings.Join(b.Args, " "), "least_conn") {
				least = b.Line
			}
		case "hash":
			if len(b.Args) > 1 && b.Args[len(b.Args)-1] == "consistent" {
				consistent = b.Line
			}
		case "server":
			servers++
			for _, a := range b.Args {
				if strings.HasPrefix(a, "max_conns=") && a != "max_conns=0" {
					maxc = b.Line
				}
			}
			if len(b.Args) > 0 && !strings.HasPrefix(b.Args[0], "unix:") {
				h := b.Args[0]
				if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.HasSuffix(h, "]") {
					h = h[:i]
				}
				_, err := netip.ParseAddr(strings.Trim(h, "[]"))
				named = err != nil
			}
		}
	}
	name := strings.Join(d.Args, " ")
	if maxc > 0 && !zone {
		n.add("nginx-max-conns-per-worker", issue.Medium, file, maxc,
			"upstream "+name+" has max_conns but no zone: each worker counts alone, so the real limit is max_conns times the workers", "add: zone "+name+" 64k;")
	}
	if consistent > 0 && servers == 1 && named {
		n.add("nginx-consistent-one-name", issue.Low, file, consistent,
			"upstream "+name+" hashes over one host name: when it has several addresses (a headless Kubernetes Service), nginx takes turns and nothing is sticky", "list each address as its own server")
	}
	if least > 0 && servers > 1 {
		n.least = append(n.least, pos{file, least, name})
	}
}

// Done adds findings that need all files and returns everything.
func (n *Nginx) Done() []issue.Issue {
	if !n.failover {
		for _, p := range n.least {
			n.add("nginx-least-conn-sinkhole", issue.Low, p.file, p.line,
				"upstream "+p.name+" uses least_conn and no proxy_next_upstream with a 5xx code was found: a server that fails fast looks idle and draws most requests (95% errors in our lab)",
				"proxy_next_upstream error timeout http_500 http_502 http_503; with max_fails, and a low proxy_next_upstream_tries")
		}
	}
	return n.issues
}
