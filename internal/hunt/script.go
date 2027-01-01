package hunt

import (
	"regexp"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

type shape struct {
	input  *regexp.Regexp // takes something from the visitor
	run    *regexp.Regexp // runs programs or code
	direct *regexp.Regexp // both in one expression
	hidden *regexp.Regexp // unpacks code and runs it
}

var shapes = map[string]shape{
	"asp": {
		input:  regexp.MustCompile(`(?i)\bRequest\s*(?:\[|\(|\.\s*(?:Form|QueryString|Item|Params|Headers|Cookies|Files|BinaryRead|InputStream|Body|Query)\b)`),
		run:    regexp.MustCompile(`(?i)\bProcessStartInfo\b|\bProcess\s*\.\s*Start\s*\(|\bxp_cmdshell\b|\bWScript\.Shell\b|\bAssembly\s*\.\s*Load\b|\bCSharpCodeProvider\b|\bCompileAssemblyFrom|\bVirtualAlloc\b|\bCreateRemoteThread\b|\beval\s*\(|\bJScriptEvaluate\b`),
		hidden: regexp.MustCompile(`(?i)\bAssembly\s*\.\s*Load\b|\bCompileAssemblyFrom|\bCSharpCodeProvider\b|\bJScriptEvaluate\b|\bVirtualAlloc\b|\beval\s*\(`),
	},
	"php": {
		direct: regexp.MustCompile(`(?i)\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(\s*[^;]{0,120}?(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://input|getallheaders\s*\()|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(`),
		hidden: regexp.MustCompile(`(?i)\b(?:eval|assert|create_function)\s*\(\s*@?\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode|openssl_decrypt)\s*\(`),
	},
	"jsp": {
		input:  regexp.MustCompile(`\brequest\s*\.\s*(?:getParameter|getInputStream|getReader|getHeader|getPart)\b`),
		run:    regexp.MustCompile(`\bgetRuntime\s*\(\s*\)|\bProcessBuilder\b|\bdefineClass\b|\bScriptEngineManager\b|\bURLClassLoader\b`),
		hidden: regexp.MustCompile(`\bdefineClass\b|\bURLClassLoader\b`),
	},
}

var (
	backtick = regexp.MustCompile("`[^`\\n]*\\$_(?:GET|POST|REQUEST|COOKIE)\\b[^`\\n]*`")
	// Files that belong to a program: a class, or a guard against direct calls.
	partOfApp = regexp.MustCompile(`(?m)^\s*(?:namespace\s+[\w\\]+\s*[;{]|(?:abstract\s+|final\s+|readonly\s+)*(?:class|interface|trait|enum)\s+\w+)|\bdefined\s*\(\s*['"]\w+['"]\s*\)`)
	sqlPage   = regexp.MustCompile(`(?i)new\s+(?:SqlCommand|OleDbCommand|OracleCommand)\s*\(\s*(?:Request\b|[a-z_]\w{0,20}\s*,)`)
	sqlInput  = regexp.MustCompile(`(?i)\b(?:sql|query|cmd|q)\w{0,8}\s*=\s*Request\s*[\[(.]`)
)

// longText finds the longest run of 1500 or more characters as they are used
// for packed data.
func longText(s string) []int {
	best, from := []int(nil), 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) {
			c := s[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("+/=_\\-", c) >= 0 {
				continue
			}
		}
		if i-from >= 1500 && (best == nil || i-from > best[1]-best[0]) {
			best = []int{from, i}
		}
		from = i + 1
	}
	return best
}

const shellFix = "copy it and its times as evidence, then move it out of the web root. Look in the access log who called it, and treat every password that this server could read as known"

// script judges one server page.
func (h *hunter) script(rel, lang, s string, hidden bool) {
	low := strings.ToLower(s)
	has := func(ws ...string) bool {
		for _, w := range ws {
			if strings.Contains(low, w) {
				return true
			}
		}
		return false
	}
	sh, ok := shapes[lang]
	found := false
	var hide []int
	flag := func(at int, msg string) {
		found = true
		h.addFile("hunt-web-shell", issue.High, rel, lineOf(s, at), msg, shellFix)
	}
	if ok {
		if sh.direct != nil && has("$_get", "$_post", "$_request", "$_cookie", "$_files", "php://input", "getallheaders") {
			if m := sh.direct.FindStringIndex(s); m != nil {
				flag(m[0], "runs what a visitor sends: "+short(s[m[0]:m[1]]))
			}
		}
		if lang == "php" && !found && has("`") {
			for _, m := range backtick.FindAllStringIndex(s, -1) {
				line := s[strings.LastIndexByte(s[:m[0]], '\n')+1 : m[0]]
				if !strings.Contains(line, "//") && !strings.Contains(line, "*") && !strings.Contains(line, "#") {
					flag(m[0], "runs what a visitor sends: "+short(s[m[0]:m[1]]))
					break
				}
			}
		}
		if sh.input != nil {
			i, r := sh.input.FindStringIndex(s), sh.run.FindStringIndex(s)
			if i != nil && r != nil {
				flag(r[0], "takes input from the visitor and can start programs or load code ("+short(s[r[0]:r[1]])+")")
			}
		}
		if lang == "asp" && !found {
			if m := sqlInput.FindStringIndex(s); m != nil && sqlPage.MatchString(s) {
				flag(m[0], "runs any SQL statement that a visitor sends")
			}
		}
		if lang != "php" || has("base64_decode", "gz", "str_rot13", "strrev", "hex2bin", "uudecode", "openssl_decrypt") {
			hide = sh.hidden.FindStringIndex(s)
		}
		if m := hide; m != nil && !found {
			if lang == "php" || longText(s) != nil {
				flag(m[0], "unpacks hidden code and runs it ("+short(s[m[0]:m[1]])+"). The content was not decoded, the loader alone is the sign")
			}
		}
	}
	if found {
		return
	}
	if m := uploadDir.FindStringIndex("/" + rel); m != nil && len(strings.Fields(comments.ReplaceAllString(s, ""))) >= 8 { // less: an index.php that only stops the directory listing

		if lang == "php" && partOfApp.MatchString(s) {
			h.mu.Lock()
			h.maybe = append(h.maybe, late{rel, ("/" + rel)[1:m[1]]})
			h.mu.Unlock()
			return
		}
		h.addFile("hunt-script-in-upload", issue.High, rel, 0, "server code in a folder for uploads or pictures: whoever can upload can run code here", "forbid running scripts in this folder, then find out how the file came here")
		return
	}
	if m := longText(s); m != nil && Entropy([]byte(s[m[0]:m[1]])) > 5.2 && lang != "cfm" {
		sev := issue.Low
		if m[1]-m[0] > len(s)*6/10 { // the page is mostly one hidden block
			sev = issue.Medium
		}
		h.addFile("hunt-hidden-text", sev, rel, lineOf(s, m[0]), "a long block of text that only a program can read inside a server page", "compare the file with the original release")
		return
	}
	if hidden {
		h.addFile("hunt-hidden-file", issue.Medium, rel, 0, "a server page with the attributes hidden and system", "ask who set them; installers do not do this to web pages")
	}
}

var (
	handlerAny = regexp.MustCompile(`(?i)<add\b[^>]*\bpath\s*=\s*"[^"]*\.(?:jpe?g|png|gif|txt|css|ico|log|config)"[^>]*(?:scriptProcessor|type|modules)\s*=\s*"[^"]*(?:aspnet_isapi|asp\.dll|PageHandlerFactory|SimpleHandlerFactory|php-cgi)[^"]*"`)
	htHandler  = regexp.MustCompile(`(?im)^\s*(?:AddType|AddHandler|SetHandler)\s+[^\n]*php[^\n]*\.(?:jpe?g|png|gif|txt|css|ico)\b|^\s*php_value\s+auto_prepend_file\b|^\s*auto_(?:prepend|append)_file\s*=\s*\S+`)
)

// webConfig looks for settings that turn harmless files into programs.
func (h *hunter) webConfig(rel, s string) {
	for _, re := range []*regexp.Regexp{handlerAny, htHandler} {
		if m := re.FindStringIndex(s); m != nil {
			h.add("hunt-handler-for-pictures", issue.High, rel, lineOf(s, m[0]), "a setting makes the server run files that look like pictures or text, or adds a file to every page: "+short(s[m[0]:m[1]]), "compare with the original setting and remove it after saving a copy")
		}
	}
	if m := regexp.MustCompile(`(?i)<%@|<script\s+runat`).FindStringIndex(s); m != nil {
		h.add("hunt-code-in-config", issue.High, rel, lineOf(s, m[0]), "server code inside a settings file", "compare with the original file")
	}
}

// late is a page in a folder called "upload" that looks like a part of the
// program. Many programs have such source folders. The neighbours decide.
type late struct{ rel, dir string }

func (h *hunter) uploads() {
	for _, l := range h.maybe {
		if c := h.near[l.dir]; c[1] >= 5 && c[1] > c[0] {
			h.addFile("hunt-script-in-upload", issue.High, l.rel, 0, "server code between uploaded documents or pictures: whoever can upload can run code here", "forbid running scripts in this folder, then find out how the file came here")
		}
	}
}
