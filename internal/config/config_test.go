package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Phuc1/stalecopy/internal/issue"
)

func rules(is []issue.Issue) []string {
	var out []string
	for _, i := range is {
		if i.Line == 0 || i.Fix == "" {
			out = append(out, "INCOMPLETE "+i.Rule)
		}
		out = append(out, i.Rule)
	}
	slices.Sort(out)
	return out
}

func nginx(t *testing.T, s string) []string {
	t.Helper()
	ds, ok := ParseNginx(s)
	if !ok {
		t.Fatalf("not read: %s", s)
	}
	var n Nginx
	n.File("nginx.conf", ds)
	return rules(n.Done())
}

func TestNginx(t *testing.T) {
	for _, c := range []struct {
		name, conf string
		want       []string
	}{
		{"real ip from everywhere", "http { set_real_ip_from 0.0.0.0/0; real_ip_header X-Forwarded-For; }", []string{"nginx-real-ip-any"}},
		{"real ip from the CDN", "http { set_real_ip_from 173.245.48.0/20; real_ip_header CF-Connecting-IP; }", nil},
		{"limit by header", "http { limit_req_zone $http_cf_connecting_ip zone=a:10m rate=5r/s; }", []string{"nginx-limit-by-header"}},
		{"limit by address", "http { limit_req_zone $binary_remote_addr zone=a:10m rate=5r/s; }", nil},
		{"alias", "server { location /img { alias /data/img/; } }", []string{"nginx-alias-traversal"}},
		{"alias with slash", "server { location /img/ { alias /data/img/; } location ~ ^/x { alias /y/; } location = /f { alias /z/; } }", nil},
		{"redirect", "server { return 301 https://$host$uri; }", []string{"nginx-crlf-redirect"}},
		{"good redirect", "server { return 301 https://$host$request_uri; rewrite ^/a$ $uri break; }", nil},
		{"old tls", "server { ssl_protocols TLSv1 TLSv1.2; }", []string{"nginx-old-tls"}},
		{"new tls", "server { ssl_protocols TLSv1.2 TLSv1.3; }", nil},
		{"max_conns", "upstream a { server 10.0.0.1 max_conns=10; }", []string{"nginx-max-conns-per-worker"}},
		{"max_conns with zone", "upstream a { zone a 64k; server 10.0.0.1 max_conns=10; }", nil},
		{"least_conn", "upstream a { least_conn; server 10.0.0.1; server 10.0.0.2; }", []string{"nginx-least-conn-sinkhole"}},
		{"least_conn with failover", "upstream a { least_conn; server 10.0.0.1; server 10.0.0.2; } server { proxy_next_upstream error http_500; }", nil},
		{"hash over one name", "upstream a { hash $uri consistent; server web.default.svc.cluster.local:80; }", []string{"nginx-consistent-one-name"}},
		{"hash over addresses", "upstream a { hash $uri consistent; server 10.0.0.1:80; server 10.0.0.2:80; }", nil},
		{"comments, quotes, variables", "# return 301 $uri;\nserver { add_header X \"a;b{\"; set $x ${http_host}; if ($a ~ \"^(x|y)\") { return 403; } }", nil},
		{"lua", "server { content_by_lua_block { local t = { a = 1 } ngx.say(\"}\") } return 302 $uri; }", []string{"nginx-crlf-redirect"}},
	} {
		if got := nginx(t, c.conf); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	for _, bad := range []string{"server {", "}", "a b", "{ }"} {
		if _, ok := ParseNginx(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHAProxy(t *testing.T) {
	base := "global\n  log stdout local0\ndefaults\n  mode http\n  timeout client 30s\n  timeout http-request 10s\n"
	for _, c := range []struct {
		name, conf string
		want       []string
	}{
		{"clean", base + "frontend f\n  bind :80\n  http-request track-sc0 src\nbackend b\n  balance leastconn\n  default-server check observe layer7 on-error mark-down\n  server a 10.0.0.1:80\n  server b 10.0.0.2:80\n", nil},
		{"limit by header", base + "frontend f\n  http-request track-sc0 req.hdr_ip(x-forwarded-for)\n", []string{"haproxy-trusts-header-ip"}},
		{"header only from CDN", base + "frontend f\n  http-request track-sc0 req.hdr_ip(cf-connecting-ip) if from_cf\n", nil},
		{"tls", base + "frontend f\n  bind :443 ssl crt x ssl-min-ver TLSv1.0\n", []string{"haproxy-old-tls"}},
		{"leastconn", base + "backend b\n  balance leastconn\n  server a 1:1\n  server b 1:2\n", []string{"haproxy-leastconn-sinkhole"}},
		{"verify none", base + "backend b\n  server a 10.0.0.1:443 ssl verify none\n", []string{"haproxy-backend-no-verify"}},
		{"stats", base + "listen s\n  bind :9000\n  stats enable\n", []string{"haproxy-stats-open"}},
		{"stats with password", base + "listen s\n  stats enable\n  stats auth a:b\n", nil},
		{"slow clients", "global\ndefaults\n  mode http\nfrontend f\n  bind :80\n", []string{"haproxy-no-request-timeout"}},
		{"hash", base + "backend b\n  balance uri\n  hash-type consistent\n  server a 1:1\n  server b 1:2\n", []string{"haproxy-hash-by-position"}},
	} {
		if !IsHAProxy(c.conf) {
			t.Errorf("%s: not recognised", c.name)
		}
		if got := rules(HAProxy("haproxy.cfg", c.conf)); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if IsHAProxy("server {\n listen 80;\n}\n") {
		t.Error("nginx taken for HAProxy")
	}
}

func TestTree(t *testing.T) {
	dir := t.TempDir()
	for n, s := range map[string]string{
		"etc/nginx/nginx.conf":       "events {}\nhttp { include conf.d/*.conf; }\n",
		"etc/nginx/conf.d/up.conf":   "upstream a { least_conn; server 10.0.0.1; server 10.0.0.2; }\n",
		"etc/nginx/conf.d/site.conf": "server { location / { proxy_pass http://a; proxy_next_upstream error http_502; } }\n",
		"etc/haproxy/haproxy.cfg":    "global\ndefaults\n  mode http\n  timeout http-request 5s\nlisten s\n  stats enable\n",
		"app/settings.conf":          "key = value\n",
		"tpl/nginx.conf":             "server { {{ if .X }} listen 80; }\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	is, files, skipped, err := Tree(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := rules(is); !slices.Equal(got, []string{"haproxy-stats-open"}) {
		t.Errorf("%v", got)
	}
	if files < 4 || len(skipped) != 1 {
		t.Errorf("files %d, skipped %v", files, skipped)
	}
}

func FuzzNginx(f *testing.F) {
	f.Add("http { server { location /a { alias /b/; } } }")
	f.Fuzz(func(_ *testing.T, s string) {
		ds, _ := ParseNginx(s)
		var n Nginx
		n.File("x", ds)
		n.Done()
	})
}
