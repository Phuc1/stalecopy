// Package edge checks a web site of yours that is behind a CDN: can the
// protection be walked around by talking to the origin server directly?
//
// It sends a handful of ordinary requests and no attack strings. It refuses to
// work until a DNS record proves that the domain is yours.
package edge

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// Cloudflare publishes its addresses here.
var rangeURLs = []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"}

// Checker holds what tests replace.
type Checker struct {
	TXT       func(ctx context.Context, name string) ([]string, error)
	IP        func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	HTTP      *http.Client
	Roots     *x509.CertPool // nil: the system list
	HTTPSPort string
	HTTPPort  string
}

// New uses the real network.
func New() *Checker {
	d := &net.Dialer{Timeout: 8 * time.Second}
	return &Checker{
		TXT: net.DefaultResolver.LookupTXT,
		IP: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		},
		Dial: d.DialContext, HTTP: &http.Client{Timeout: 15 * time.Second}, HTTPSPort: "443", HTTPPort: "80",
	}
}

// Result of one check.
type Result struct {
	Issues  []issue.Issue
	Passed  []string
	Skipped []string
}

const record = "_stalecopy."

// NewToken returns a value for the proof record.
func NewToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Proof explains what to put in DNS.
func Proof(domain, token string) string {
	return fmt.Sprintf("Add this DNS record, wait a minute, and run the command again with -token %s\n\n  %s%s  TXT  \"stalecopy-owner=%s\"\n", token, record, domain, token)
}

var domainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$`)

// Run checks one host. origin may be empty: then only the public side is seen.
func (c *Checker) Run(ctx context.Context, domain, origin, token string) (*Result, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if !domainRe.MatchString(domain) || len(domain) > 253 {
		return nil, fmt.Errorf("%q is not a host name", domain)
	}
	if len(token) < 16 {
		return nil, errors.New("no proof token")
	}
	if err := c.owned(ctx, domain, token); err != nil {
		return nil, err
	}
	r := &Result{}
	add := func(rule string, s issue.Severity, msg, fix string) {
		r.Issues = append(r.Issues, issue.Issue{Rule: rule, Severity: s, File: domain, Message: msg, Fix: fix})
	}
	addrs, err := c.IP(ctx, domain)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no address: %v", domain, err)
	}
	cdn, err := c.ranges(ctx)
	if err != nil {
		r.Skipped = append(r.Skipped, "whether the public addresses belong to Cloudflare: "+err.Error())
	} else {
		var out []string
		for _, a := range addrs {
			if !within(cdn, a) {
				out = append(out, a.Unmap().String())
			}
		}
		if len(out) == 0 {
			r.Passed = append(r.Passed, "all public addresses belong to Cloudflare")
		} else {
			add("edge-not-proxied", issue.Medium, "DNS gives addresses outside Cloudflare ("+strings.Join(out, ", ")+"): visitors reach them without WAF and DDoS protection",
				"switch the record to proxied, or ignore this when another CDN is in front")
		}
	}
	c.public(ctx, domain, addrs[0].Unmap().String(), r, add)

	if origin == "" {
		r.Skipped = append(r.Skipped, "the way around the CDN: give the address of your origin server with -origin")
		issue.Sort(r.Issues)
		return r, nil
	}
	o, err := netip.ParseAddr(origin)
	if err != nil {
		return nil, fmt.Errorf("-origin needs an IP address: %w", err)
	}
	if within(cdn, o) {
		return nil, fmt.Errorf("%s belongs to Cloudflare, it is not an origin server", o)
	}
	c.direct(ctx, domain, o.String(), r, add)
	r.Skipped = append(r.Skipped, "other ports, IPv6 and other host names of the origin; the test runs from this network only, so an allow list that contains this network hides an open origin")
	issue.Sort(r.Issues)
	return r, nil
}

// owned looks for the record at the host or at a parent zone.
func (c *Checker) owned(ctx context.Context, domain, token string) error {
	want := []byte("stalecopy-owner=" + token)
	for d := domain; strings.Count(d, ".") >= 1; {
		txt, err := c.TXT(ctx, record+d)
		if err == nil {
			for _, t := range txt {
				if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(t)), want) == 1 {
					return nil
				}
			}
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return errors.New("no proof that this domain is yours, nothing was sent to it.\n" + Proof(domain, token))
}

// Cloudflare returns the addresses that Cloudflare publishes.
func (c *Checker) Cloudflare(ctx context.Context) ([]netip.Prefix, error) { return c.ranges(ctx) }

func (c *Checker) ranges(ctx context.Context) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, u := range rangeURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		res, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %s", u, res.Status)
		}
		for _, l := range strings.Fields(string(b)) {
			p, err := netip.ParsePrefix(l)
			if err != nil {
				return nil, fmt.Errorf("%s: unexpected answer", u)
			}
			out = append(out, p)
		}
	}
	if len(out) < 5 {
		return nil, errors.New("the Cloudflare address list is incomplete")
	}
	return out, nil
}

func within(ps []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// get sends one GET / to a fixed address and does not follow redirects.
func (c *Checker) get(ctx context.Context, scheme, domain, ip string, cfg *tls.Config) (*http.Response, error) {
	port := c.HTTPSPort
	if scheme == "http" {
		port = c.HTTPPort
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return c.Dial(ctx, network, net.JoinHostPort(ip, port))
		},
		TLSClientConfig: cfg, DisableKeepAlives: true, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+domain+"/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "stalecopy-edge (owner check)")
	res, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	res.Body.Close()
	return res, nil
}

type adder func(rule string, s issue.Severity, msg, fix string)

func (c *Checker) public(ctx context.Context, domain, ip string, r *Result, add adder) {
	res, err := c.get(ctx, "https", domain, ip, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12, RootCAs: c.Roots})
	if err != nil {
		r.Skipped = append(r.Skipped, "public https side: "+err.Error())
	} else if h := res.Header.Get("Strict-Transport-Security"); h == "" {
		add("edge-no-hsts", issue.Low, "no Strict-Transport-Security header: a browser may start with plain http", "turn on HSTS at the CDN, first with a short max-age")
	} else {
		r.Passed = append(r.Passed, "HSTS is on")
	}
	if res, err = c.get(ctx, "http", domain, ip, nil); err != nil {
		r.Passed = append(r.Passed, "plain http is not answered")
	} else if res.StatusCode >= 300 && res.StatusCode < 400 && strings.HasPrefix(strings.ToLower(res.Header.Get("Location")), "https://") {
		r.Passed = append(r.Passed, "plain http is sent to https")
	} else {
		add("edge-plain-http", issue.Medium, fmt.Sprintf("plain http is answered with %d and not sent to https", res.StatusCode), "turn on Always Use HTTPS")
	}
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(ip, c.HTTPSPort))
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	// Old versions on purpose: the question is whether the server accepts them.
	old := tls.Client(conn, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, InsecureSkipVerify: true}) // #nosec G402
	if old.HandshakeContext(ctx) == nil {
		add("edge-old-tls", issue.Medium, "TLS 1.0 or 1.1 is accepted", "set Minimum TLS Version to 1.2")
	} else {
		r.Passed = append(r.Passed, "TLS 1.0 and 1.1 are refused")
	}
}

func (c *Checker) direct(ctx context.Context, domain, ip string, r *Result, add adder) {
	const fix = "let only the CDN in: firewall for https://www.cloudflare.com/ips/, Authenticated Origin Pulls (mTLS), or Cloudflare Tunnel with no open port"
	for _, scheme := range []string{"https", "http"} {
		// The certificate of an origin is often private, and only its presence matters.
		res, err := c.get(ctx, scheme, domain, ip, &tls.Config{ServerName: domain, InsecureSkipVerify: true}) // #nosec G402
		if err != nil {
			if strings.Contains(err.Error(), "certificate required") || strings.Contains(err.Error(), "bad certificate") || strings.Contains(err.Error(), "handshake failure") {
				r.Passed = append(r.Passed, "origin "+scheme+": refuses clients without the CDN certificate")
			} else {
				r.Passed = append(r.Passed, "origin "+scheme+": not reachable from here")
			}
			continue
		}
		switch code := res.StatusCode; {
		case code == 400 && scheme == "https", code == 403, code == 421, code == 444, code == 496, code == 495:
			add("edge-origin-visible", issue.Low, fmt.Sprintf("origin answers %s directly with %d: requests are refused, but the server can still be found and flooded", scheme, code), fix)
		case scheme == "http" && code >= 300 && code < 400:
			add("edge-origin-visible", issue.Low, fmt.Sprintf("origin answers plain http directly (%d, a redirect)", code), fix)
		default:
			add("edge-origin-open", issue.High, fmt.Sprintf("origin answers %s directly with %d: WAF, rate limits and bot rules of the CDN can be walked around", scheme, code), fix)
		}
	}
}
