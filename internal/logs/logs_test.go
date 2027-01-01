package logs

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2027, 1, 2, 3, 0, 0, 0, time.UTC)

func judge(t *testing.T, text string, cdn ...string) string {
	t.Helper()
	var ps []netip.Prefix
	for _, c := range cdn {
		ps = append(ps, netip.MustParsePrefix(c))
	}
	r, err := Read("x.log", strings.NewReader(text), ps)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range r.Issues {
		out = append(out, string(i.Severity)+" "+i.Rule)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

const head = "#Software: IIS\n#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status sc-bytes\n"

func iisLine(s int, verb, page, query, ip, agent string, code int) string {
	return fmt.Sprintf("%s %s %s %s %s %s %d 1000\n", t0.Add(time.Duration(s)*time.Second).Format("2006-01-02 15:04:05"), verb, page, query, ip, agent, code)
}

// A day of ordinary work, so that the rules have to tell it from an attack.
func office() string {
	var b strings.Builder
	for u := range 40 {
		ip := fmt.Sprintf("203.0.113.%d", u+1)
		b.WriteString(iisLine(u*60, "POST", "/login", "-", ip, "Mozilla/5.0", 302))
		for i := range 30 {
			b.WriteString(iisLine(u*60+i*20, "GET", fmt.Sprintf("/app/page%d.aspx", i%25), fmt.Sprintf("id=%d", u*100+i), ip, "Mozilla/5.0", 200))
		}
	}
	return b.String()
}

func TestRequests(t *testing.T) {
	many := func(n, step int, f func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i * step))
		}
		return b.String()
	}
	const bad = "198.51.100.9"
	for _, c := range []struct{ name, extra, want string }{
		{"ordinary day", "", ""},
		{"page in uploads", iisLine(9, "GET", "/app/Upload/Files/24460x.aspx", "c=1", bad, "Mozilla/5.0", 200), "HIGH logs-page-in-upload-ran"},
		{"only tried", iisLine(9, "GET", "/app/Upload/Files/24460x.aspx", "-", bad, "Mozilla/5.0", 404), ""},
		{"back door elsewhere", many(60, 9, func(i int) string {
			return iisLine(i, "GET", "/app/Form/cmd.aspx", "c=x", bad, "Mozilla/5.0", 200)
		}), "HIGH logs-page-with-one-visitor"},
		{"token for everybody", many(300, 1, func(i int) string { return iisLine(i, "POST", "/connect/token", "-", bad, "Mozilla/5.0", 200) }), "HIGH logs-token-for-everybody"},
		{"guessing", many(80, 2, func(i int) string { return iisLine(i, "POST", "/login", "-", bad, "Mozilla/5.0", 401) }), "MEDIUM logs-password-guessing"},
		{"reset for everybody", many(60, 5, func(i int) string {
			return iisLine(i, "POST", "/api/ForgotPassword", "-", bad, "Mozilla/5.0", 200)
		}), "HIGH logs-reset-for-everybody"},
		{"records", many(500, 2, func(i int) string {
			return iisLine(i, "GET", fmt.Sprintf("/api/user/%d", 1000+i), "-", bad, "Mozilla/5.0", 200)
		}), "HIGH logs-records-one-by-one"},
		{"script", many(70, 30, func(i int) string { return iisLine(i, "GET", "/api/list", "-", bad, "python-requests/2.32", 200) }), "MEDIUM logs-script-at-work"},
	} {
		if got := judge(t, head+office()+c.extra); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestOtherFormats(t *testing.T) {
	nginx := `198.51.100.9 - - [02/Jan/2027:10:00:00 +0700] "GET /uploads/a.php?x=1 HTTP/1.1" 200 12 "-" "curl/8"` + "\n"
	cf := `{"ClientIP":"198.51.100.9","ClientRequestMethod":"GET","ClientRequestURI":"/uploads/a.php","EdgeResponseStatus":200,"EdgeStartTimestamp":"2027-01-02T03:00:00Z"}` + "\n"
	for _, s := range []string{nginx, cf} {
		if got := judge(t, s); got != "HIGH logs-page-in-upload-ran" {
			t.Errorf("%q", got)
		}
	}
	if got := judge(t, strings.ReplaceAll(nginx, "uploads", "x"), "203.0.113.0/24"); got != "HIGH logs-around-the-cdn" {
		t.Errorf("%q", got)
	}
	con := "client_ip,start_timestamp,tx_bytes\n203.0.113.7,2027-01-02T03:00:00+00:00,10\n"
	if got := judge(t, con, "203.0.113.0/24"); got != "" {
		t.Errorf("%q", got)
	}
	if _, err := Read("x", strings.NewReader("hello\nworld\n"), nil); err == nil {
		t.Error("an unknown format must be an error, not a clean result")
	}
}

func TestSignIns(t *testing.T) {
	const h = "Date (UTC),User agent,Username,IP address,Location,Status,Sign-in error code,Application,Client app,Authentication requirement\n"
	row := func(agent, user, ip, land, status, code, client, req string) string {
		return fmt.Sprintf("2027-01-02T03:00:00Z,%s,%s,%s,\"City, %s\",%s,%s,App,%s,%s\n", agent, user, ip, land, status, code, client, req)
	}
	ok := func(u string) string {
		return row("Mozilla", u, "203.0.113.5", "VN", "Success", "", "Browser", "Multifactor authentication")
	}
	usual := ""
	for i := range 60 {
		usual += ok(fmt.Sprintf("u%d@x.example", i))
		if i%9 == 0 { // typing errors in the office
			usual += row("Mozilla", fmt.Sprintf("u%d@x.example", i), "203.0.113.5", "VN", "Failure", "50126", "Browser", "Single-factor authentication")
		}
	}
	spray := ""
	for i := range 60 {
		spray += row("python-requests/2.32.3", fmt.Sprintf("u%d@x.example", i), fmt.Sprintf("198.51.100.%d", i%6), "DE", "Failure", "50126", "Browser", "Single-factor authentication")
	}
	for _, c := range []struct{ name, extra, want string }{
		{"ordinary", "", ""},
		{"spray from many addresses", spray, "HIGH logs-password-spray"},
		{"and one got in", spray + row("Mozilla", "u7@x.example", "198.51.100.3", "DE", "Success", "", "Browser", "Single-factor authentication"), "HIGH logs-attacker-signed-in,HIGH logs-password-spray"},
		{"password known, two places", row("Mozilla", "u1@x.example", "192.0.2.1", "PE", "Interrupted", "50074", "Browser", "Multi") + row("Mozilla", "u1@x.example", "192.0.2.2", "KE", "Failure", "53004", "Browser", "Multi"), "HIGH logs-password-known"},
		{"a journey?", row("Mozilla", "u1@x.example", "192.0.2.1", "PT", "Interrupted", "50074", "Browser", "Multi"), "MEDIUM logs-password-known"},
		{"old mail", row("BAV2ROPC", "u1@x.example", "203.0.113.5", "VN", "Success", "", "SMTP", "Single-factor authentication"), "MEDIUM logs-no-second-factor"},
	} {
		if got := judge(t, h+usual+c.extra); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
