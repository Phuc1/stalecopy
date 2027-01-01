package logs

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

var script = regexp.MustCompile(`(?i)^(?:python|curl|go-http|axios|wget|libwww|java/|okhttp|node|ruby|httpx|aiohttp|powershell)|headless|sqlmap|nuclei|webshell`)

// Answers that Entra gives only after the password was right: a second factor
// is asked for, must be registered, or a policy stops the sign-in.
var afterPassword = map[string]bool{"50074": true, "50072": true, "50076": true, "50079": true, "53003": true, "53004": true, "500121": true}

const passwordFix = "set a new password from a clean computer, revoke all sessions (Entra: Revoke sessions), check the registered second factors, mail rules and app consents of the account, and change the same password wherever else it is used"

func signins(ls []login, add adder) {
	type group struct {
		n, bad int
		users  map[string]bool
		ips    map[string]int
		land   map[string]bool
		ok     map[string]bool
	}
	mk := func() *group {
		return &group{users: map[string]bool{}, ips: map[string]int{}, land: map[string]bool{}, ok: map[string]bool{}}
	}
	byIP, byAgent := map[string]*group{}, map[string]*group{}
	home := map[string]map[string]bool{} // account -> countries with success
	good := map[string]bool{}            // addresses with any success
	first, last := map[string]string{}, map[string]string{}
	for _, l := range ls {
		if l.ok {
			good[l.ip] = true
			if home[l.user] == nil {
				home[l.user] = map[string]bool{}
			}
			home[l.user][l.land] = true
		}
		put := func(m map[string]*group, k string) {
			g := m[k]
			if g == nil {
				g = mk()
				m[k] = g
			}
			g.n++
			g.users[l.user] = true
			g.ips[l.ip]++
			g.land[l.land] = true
			if l.ok {
				g.ok[l.user] = true
			} else {
				g.bad++
			}
			t := l.at.Format("2006-01-02 15:04")
			if first[k] == "" || t < first[k] {
				first[k] = t
			}
			last[k] = max(last[k], t)
		}
		put(byIP, l.ip)
		if script.MatchString(l.agent) {
			put(byAgent, l.agent)
		}
	}
	enemy := map[string]bool{}
	// One program, many addresses.
	for _, a := range order(byAgent) {
		g := byAgent[a]
		if len(g.users) < 10 || g.bad*10 < g.n*9 {
			continue
		}
		for ip := range g.ips {
			if x := byIP[ip]; x.bad*10 >= x.n*9 { // not the office where somebody runs the same program
				enemy[ip] = true
			}
		}
		if len(g.ips) >= 3 {
			add("logs-password-spray", issue.High, fmt.Sprintf("the program %q tried %d accounts from %d addresses in %d countries, %d times, %s to %s UTC, %d accounts got in. Blocking single addresses does not stop this", a, len(g.users), len(g.ips), len(g.land), g.n, first[a], last[a], len(g.ok)),
				"block by what stays the same: require a second factor for every app, switch off sign-in without it (SMTP AUTH, ROPC), refuse countries and anonymous networks where nobody works, and turn on smart lockout")
		}
	}
	for _, ip := range order(byIP) {
		g := byIP[ip]
		if len(g.users) < 10 || g.bad*10 < g.n*9 {
			continue
		}
		if !enemy[ip] {
			add("logs-password-spray", issue.Medium, fmt.Sprintf("%s tried %d accounts, %d of %d times without success", ip, len(g.users), g.bad, g.n), "block the address, and look which accounts it knew: that list came from somewhere")
		}
		enemy[ip] = true
	}
	known, in := map[string]map[string]int{}, map[string]map[string]int{}
	when := map[string]string{}
	tool := map[string]bool{}
	for _, l := range ls {
		switch {
		case l.ok && enemy[l.ip] && byIP[l.ip].bad > 0:
			bump(in, l.user, l.ip)
		case afterPassword[l.code] && !good[l.ip] && l.land != "" && len(home[l.user]) > 0 && !home[l.user][l.land]:
			bump(known, l.user, l.land)
			tool[l.user] = tool[l.user] || enemy[l.ip] || script.MatchString(l.agent)
		default:
			continue
		}
		when[l.user] = max(when[l.user], l.at.Format("2006-01-02 15:04"))
	}
	for _, u := range order(in) {
		add("logs-attacker-signed-in", issue.High, u+" signed in from an address that also tried many other accounts: "+top(in[u], 3), "treat the account as taken. "+passwordFix)
	}
	for _, u := range order(known) {
		sev := issue.Medium // one place may be a journey
		if len(known[u]) > 1 || tool[u] {
			sev = issue.High
		}
		add("logs-password-known", sev, fmt.Sprintf("the password of %s was accepted from %s, where this account never signed in, and only the second step stopped it. Unless this person was travelling, somebody else has the password. Last %s UTC", u, top(known[u], 6), when[u]), passwordFix)
	}
	weak := map[string]int{}
	for _, l := range ls {
		if l.ok && !l.second && (l.client == "SMTP" || l.client == "IMAP" || l.client == "POP" || strings.Contains(l.client, "ActiveSync")) {
			weak[l.user+" by "+l.client]++
		}
	}
	if len(weak) > 0 {
		add("logs-no-second-factor", issue.Medium, "password alone is enough for: "+top(weak, 6), "move these to OAuth or a relay that only accepts your own addresses, then switch the old protocol off")
	}
}

func bump(m map[string]map[string]int, a, b string) {
	if m[a] == nil {
		m[a] = map[string]int{}
	}
	m[a][b]++
}

func order[T any](m map[string]T) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
