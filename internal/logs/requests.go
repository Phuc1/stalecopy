package logs

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Phuc1/stalecopy/internal/issue"
)

var (
	page     = regexp.MustCompile(`(?i)\.(?:aspx|ashx|asmx|asp|php\d?|phtml|jspx?|cfm)$`)
	upload   = regexp.MustCompile(`(?i)/(?:uploads?|upload[_-]?[a-z]*files?|attachments|avatars?|userfiles|images|img|media|files)/`)
	entry    = regexp.MustCompile(`(?i)/(?:oauth2?/)?token\b|/connect/token|/log-?in\b|/sign-?in\b|/auth(?:enticate)?\b|/session\b`)
	reset    = regexp.MustCompile(`(?i)(?:forgot|reset|recover|lost)[^/?]{0,20}(?:pass|pwd)|(?:pass|pwd)[^/?]{0,20}(?:forgot|reset|recover|lost)`)
	number   = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f-]{27}|\b[0-9a-f]{24,}\b|\d+`)
	staticEx = regexp.MustCompile(`(?i)\.(?:js|css|png|jpe?g|gif|svg|woff2?|ttf|ico|map|webp|mp4|txt)$`)
)

// most is the largest number of events of one address in a sliding window.
func most(ts []time.Time, w time.Duration) int {
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	best, from := 0, 0
	for i := range ts {
		for ts[i].Sub(ts[from]) > w {
			from++
		}
		best = max(best, i-from+1)
	}
	return best
}

type pageUse struct {
	ok  int
	ips map[string]int
}

func requests(hs []hit, add adder) {
	pages := map[string]*pageUse{}
	type person struct {
		n, good, script int
		out             int64
		agent           string
		login, loginBad []time.Time
		reset           []time.Time
		ids             map[string]map[string]time.Time // pattern -> value -> time
	}
	who := map[string]*person{}
	for _, h := range hs {
		p := cleanPath(h.page)
		u := who[h.ip]
		if u == nil {
			u = &person{ids: map[string]map[string]time.Time{}}
			who[h.ip] = u
		}
		u.n++
		u.out += h.out
		good := h.status >= 200 && h.status < 400
		if script.MatchString(h.agent) {
			u.agent = h.agent
			if good {
				u.script++
			}
		}
		if good && h.status < 300 {
			u.good++
		}
		if page.MatchString(p) && h.status >= 200 && h.status < 300 {
			x := pages[strings.ToLower(p)]
			if x == nil {
				x = &pageUse{ips: map[string]int{}}
				pages[strings.ToLower(p)] = x
			}
			x.ok++
			x.ips[h.ip]++
		}
		switch {
		case reset.MatchString(p):
			u.reset = append(u.reset, h.at)
		case entry.MatchString(p) && h.verb == "POST":
			if good {
				u.login = append(u.login, h.at)
			} else {
				u.loginBad = append(u.loginBad, h.at)
			}
		}
		if good && h.status < 300 && !staticEx.MatchString(p) {
			full := h.page
			k := number.ReplaceAllString(full, "#")
			if k != full && strings.Count(k, "#") <= 6 {
				if u.ids[k] == nil {
					u.ids[k] = map[string]time.Time{}
				}
				if _, ok := u.ids[k][full]; !ok {
					u.ids[k][full] = h.at
				}
			}
		}
	}
	// Everybody's pages, for the rule about a page with one visitor.
	lone := map[string][]string{}
	for _, p := range order(pages) {
		x := pages[p]
		if upload.MatchString(p) {
			add("logs-page-in-upload-ran", issue.High, fmt.Sprintf("%s in a folder for uploads answered %d times with success, to %s", p, x.ok, top(x.ips, 3)), "treat the server as taken: save the page and the log, cut the network, and look for what the page started")
			continue
		}
		if len(x.ips) == 1 && x.ok >= 20 {
			for ip := range x.ips {
				if who[ip].script*2 > who[ip].n || len(pages) > 20 && uses(pages, ip) <= 3 {
					lone[ip] = append(lone[ip], fmt.Sprintf("%s (%d)", p, x.ok))
				}
			}
		}
	}
	for _, ip := range order(lone) {
		add("logs-page-with-one-visitor", issue.High, fmt.Sprintf("only %s ever calls %s", ip, strings.Join(lone[ip][:min(3, len(lone[ip]))], ", ")), "look at the page on the server: a back door has one visitor, a real page has many")
	}
	for _, ip := range order(who) {
		u := who[ip]
		if n := most(u.login, 10*time.Minute); n >= 50 {
			add("logs-token-for-everybody", issue.High, fmt.Sprintf("%s got %d successful logins or tokens within 10 minutes (%d in all)", ip, n, len(u.login)), "a person needs one. Revoke all tokens, change the signing key and the client secrets, and switch off the grant that needs no password of the user. New passwords alone do not help")
		}
		if n := most(u.loginBad, 10*time.Minute); n >= 50 {
			add("logs-password-guessing", issue.Medium, fmt.Sprintf("%s failed %d logins within 10 minutes", ip, n), "limit by account and by address, and ask for a second factor")
		}
		if n := most(u.reset, time.Hour); n >= 20 {
			add("logs-reset-for-everybody", issue.High, fmt.Sprintf("%s asked %d times within an hour to reset a password", ip, n), "cancel all open reset links, limit the function to a few per address and hour, and look which links were opened")
		}
		for _, k := range order(u.ids) {
			ts := make([]time.Time, 0, len(u.ids[k]))
			for _, t := range u.ids[k] {
				ts = append(ts, t)
			}
			if n := most(ts, time.Hour); n >= 200 {
				add("logs-records-one-by-one", issue.High, fmt.Sprintf("%s read %d different records within an hour: %s", ip, n, k), "every single request was allowed, so no firewall stops this. Check in the program whose records an account may read, and limit the number per account and hour")
			}
		}
		if u.script >= 50 && u.agent != "" {
			add("logs-script-at-work", issue.Medium, fmt.Sprintf("the program %q at %s got %d successful answers, %s in all", u.agent, ip, u.script, size(u.out)), "check that you know this program")
		}
	}
}

// uses counts the pages that an address calls. Somebody who works with a
// program opens many of them.
func uses(pages map[string]*pageUse, ip string) int {
	n := 0
	for _, x := range pages {
		if x.ips[ip] > 0 {
			n++
		}
	}
	return n
}
