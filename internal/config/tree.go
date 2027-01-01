package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

var nginxWords = regexp.MustCompile(`(?m)^\s*(?:server|upstream\s+\S+|http|location\s[^{;]+|events|geo\s[^{;]+|map\s[^{;]+)\s*\{|^\s*(?:set_real_ip_from|limit_req_zone|proxy_pass|ssl_protocols|real_ip_header)\s+[^;]+;`)

// Tree finds nginx and HAProxy files below root.
func Tree(root string) (is []issue.Issue, files int, skipped []string, err error) {
	groups := map[string]*Nginx{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, e := filepath.Rel(root, p)
		if e != nil || rel == "." {
			rel = filepath.Base(p)
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == root {
				return err
			}
			skipped = append(skipped, rel+": cannot read")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && (d.Name() == ".git" || d.Name() == "node_modules") {
				return fs.SkipDir
			}
			return nil
		}
		n := strings.ToLower(d.Name())
		ext := filepath.Ext(n)
		if !d.Type().IsRegular() && p != root {
			return nil
		}
		if !(ext == ".conf" || ext == ".cfg" || ext == ".vhost" || ext == ".nginx" || ext == ".template" || ext == ".tmpl" || ext == ".j2" || ext == ".jinja" || ext == ".tpl" || strings.Contains(n, "nginx") && ext == "" || strings.Contains(rel, "sites-available/") || strings.Contains(rel, "sites-enabled/")) {
			return nil
		}
		if in, err := d.Info(); err != nil || in.Size() > 4<<20 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			skipped = append(skipped, rel+": cannot read")
			return nil
		}
		s := string(b)
		if ext != ".vhost" && ext != ".nginx" {
			if IsHAProxy(s) {
				files++
				is = append(is, HAProxy(rel, s)...)
				return nil
			}
		}
		if !nginxWords.MatchString(s) {
			return nil
		}
		ds, ok := ParseNginx(s)
		if !ok {
			skipped = append(skipped, rel+": looks like nginx but could not be read completely (a template?)")
			if len(ds) == 0 {
				return nil
			}
		}
		files++
		top, _, _ := strings.Cut(rel, "/")
		if top == rel {
			top = ""
		}
		if groups[top] == nil {
			groups[top] = &Nginx{}
		}
		groups[top].File(rel, ds)
		return nil
	})
	for _, g := range groups {
		is = append(is, g.Done()...)
	}
	is = issue.Calm(is)
	issue.Sort(is)
	return is, files, skipped, err
}
