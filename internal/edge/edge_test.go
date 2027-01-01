package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Phuc1/stalecopy/internal/issue"
)

const token = "0123456789abcdef0123456789abcdef"

type lab struct {
	c    *Checker
	sent atomic.Int32
}

func newLab(t *testing.T, edge, origin func(w http.ResponseWriter, r *http.Request), originTLS *tls.Config) *lab {
	t.Helper()
	l := &lab{}
	edgeS := httptest.NewUnstartedServer(http.HandlerFunc(edge))
	edgeS.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	edgeS.Config.ErrorLog = log.New(io.Discard, "", 0)
	edgeS.StartTLS()
	t.Cleanup(edgeS.Close)
	edgeH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+"/", http.StatusMovedPermanently)
	}))
	t.Cleanup(edgeH.Close)
	addr := map[string]string{"104.16.0.1:443": edgeS.Listener.Addr().String(), "104.16.0.1:80": edgeH.Listener.Addr().String()}
	if origin != nil {
		o := httptest.NewUnstartedServer(http.HandlerFunc(origin))
		o.Config.ErrorLog = log.New(io.Discard, "", 0)
		o.TLS = originTLS
		o.StartTLS()
		t.Cleanup(o.Close)
		addr["192.0.2.10:443"] = o.Listener.Addr().String()
	}
	roots := x509.NewCertPool()
	roots.AddCert(edgeS.Certificate())
	l.c = &Checker{
		Roots: roots,
		TXT: func(_ context.Context, n string) ([]string, error) {
			if n == "_stalecopy.example.com" {
				return []string{"other", "stalecopy-owner=" + token}, nil
			}
			return nil, errors.New("no such host")
		},
		IP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("104.16.0.1")}, nil
		},
		Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
			l.sent.Add(1)
			if x := addr[a]; x != "" {
				return (&net.Dialer{}).DialContext(ctx, n, x)
			}
			return nil, errors.New("connection refused")
		},
		HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			body := "173.245.48.0/20\n103.21.244.0/22\n104.16.0.0/13\n"
			if strings.HasSuffix(r.URL.Path, "v6") {
				body = "2400:cb00::/32\n2606:4700::/32\n"
			}
			return &http.Response{StatusCode: 200, Status: "200 OK", Body: io.NopCloser(strings.NewReader(body))}, nil
		})}, HTTPSPort: "443", HTTPPort: "80",
	}
	return l
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func good(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Strict-Transport-Security", "max-age=1")
}

func rules(is []issue.Issue) []string {
	var out []string
	for _, i := range is {
		out = append(out, i.Rule)
	}
	return out
}

func TestOwnershipFirst(t *testing.T) {
	l := newLab(t, good, good, nil)
	for _, c := range []struct{ domain, tok string }{{"example.org", token}, {"example.com", strings.Repeat("f", 32)}, {"example.com", ""}, {"com", token}, {"exa mple.com", token}, {"example.com/x", token}} {
		if _, err := l.c.Run(context.Background(), c.domain, "192.0.2.10", c.tok); err == nil {
			t.Errorf("%v: no proof, but no error", c)
		}
	}
	if n := l.sent.Load(); n != 0 {
		t.Errorf("%d connections were made without proof", n)
	}
}

func TestOrigin(t *testing.T) {
	deny := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	for _, c := range []struct {
		name   string
		origin func(http.ResponseWriter, *http.Request)
		tls    *tls.Config
		want   []string
	}{
		{"open", good, nil, []string{"edge-origin-open"}},
		{"refuses", deny, nil, []string{"edge-origin-visible"}},
		{"closed port", nil, nil, nil},
		{"client certificate", good, &tls.Config{ClientAuth: tls.RequireAnyClientCert}, nil},
	} {
		l := newLab(t, good, c.origin, c.tls)
		r, err := l.c.Run(context.Background(), "www.example.com", "192.0.2.10", token)
		if err != nil {
			t.Fatal(err)
		}
		if got := rules(r.Issues); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v (%v)", c.name, got, c.want, r.Passed)
		}
		if n := l.sent.Load(); n > 6 {
			t.Errorf("%d connections", n)
		}
	}
}

func TestPublicSide(t *testing.T) {
	l := newLab(t, func(http.ResponseWriter, *http.Request) {}, nil, nil)
	l.c.IP = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("104.16.0.1"), netip.MustParseAddr("198.51.100.7")}, nil
	}
	r, err := l.c.Run(context.Background(), "example.com", "", token)
	if err != nil {
		t.Fatal(err)
	}
	if got := rules(r.Issues); !slices.Equal(got, []string{"edge-not-proxied", "edge-no-hsts"}) {
		t.Errorf("%v", got)
	}
	if _, err := l.c.Run(context.Background(), "example.com", "104.16.0.9", token); err == nil {
		t.Error("a Cloudflare address was taken as origin")
	}
}
