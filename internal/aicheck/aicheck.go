// Package aicheck looks at the parts of an AI system that a package scanner
// does not see: model files that run code when loaded, switches that allow
// code from a model folder, MCP servers, and model servers in containers.
package aicheck

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Phuc1/stalecopy/internal/issue"
)

// Result of a walk.
type Result struct {
	Issues  []issue.Issue
	Models  int // model files opened
	Skipped []string
}

func (r *Result) add(rule string, s issue.Severity, file string, line int, msg, fix string) {
	r.Issues = append(r.Issues, issue.Issue{Rule: rule, Severity: s, File: file, Line: line, Message: msg, Fix: fix})
}

var pickleExt = map[string]bool{".pkl": true, ".pickle": true, ".pt": true, ".pth": true, ".ckpt": true, ".bin": true, ".joblib": true, ".dill": true}

// Tree walks a folder.
func Tree(root string) (*Result, error) {
	r := &Result{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, e := filepath.Rel(root, p)
		if e != nil || rel == "." {
			rel = filepath.Base(p)
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == root {
				return err
			}
			r.Skipped = append(r.Skipped, rel+": cannot read")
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
		if !d.Type().IsRegular() {
			return nil
		}
		n := strings.ToLower(d.Name())
		ext := filepath.Ext(n)
		if pickleExt[ext] {
			r.model(p, rel)
			return nil
		}
		in, err := d.Info()
		if err != nil || in.Size() > 4<<20 {
			return nil
		}
		isMCP := n == ".mcp.json" || n == "mcp.json" || n == "mcp_config.json" || n == "claude_desktop_config.json" || (ext == ".json" && (strings.Contains(rel, ".cursor/") || strings.Contains(rel, ".vscode/") || strings.Contains(rel, ".claude/") || strings.Contains(rel, ".gemini/")))
		switch {
		case n == "config.json" || isMCP || ext == ".py" || ext == ".sh" || ext == ".yml" || ext == ".yaml" || ext == ".service" || strings.Contains(n, "dockerfile") || n == ".env":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			r.Skipped = append(r.Skipped, rel+": cannot read")
			return nil
		}
		if n == "config.json" {
			r.modelConfig(rel, b)
		}
		if isMCP {
			r.mcp(rel, b)
		}
		if ext != ".json" {
			r.lines(rel, string(b), ext)
		}
		return nil
	})
	// A pickle that runs code stays an alarm wherever it lies.
	var keep, rest []issue.Issue
	for _, i := range r.Issues {
		if i.Rule == "ai-pickle-runs-code" || i.Rule == "ai-mcp-secret-in-file" {
			keep = append(keep, i)
		} else {
			rest = append(rest, i)
		}
	}
	r.Issues = append(keep, issue.Calm(rest)...)
	issue.Sort(r.Issues)
	return r, err
}

func (r *Result) modelConfig(rel string, b []byte) {
	var c struct {
		AutoMap map[string]any `json:"auto_map"`
	}
	if json.Unmarshal(b, &c) != nil || len(c.AutoMap) == 0 {
		return
	}
	keys := make([]string, 0, len(c.AutoMap))
	for k := range c.AutoMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	r.add("ai-model-brings-code", issue.Medium, rel, 1, "this model needs its own Python code ("+strings.Join(keys, ", ")+"): loading it with trust_remote_code runs that code",
		"read the .py files, pin the model to a commit (revision=...), or use a model that the library supports itself")
}

var (
	trustRe  = regexp.MustCompile(`trust_remote_code\s*[=:]\s*["']?[Tt]rue|--trust[-_]remote[-_]code\b`)
	notTrust = regexp.MustCompile(`--trust[-_]remote[-_]code[= ]+["']?[Ff]alse`)
	imageRe  = regexp.MustCompile(`^\s*(?:-\s*)?(?:image:|FROM)\s+["']?([^\s"'#]+)`)
	aiImage  = regexp.MustCompile(`(?i)(?:^|/)(?:vllm[^/]*|sglang|ollama|text-generation-inference|text-embeddings-inference|localai|open-webui|litellm[^/]*|langfuse[^/]*|dify[^/]*|flowise|n8n|comfyui[^/]*|tritonserver|qdrant|milvus|weaviate|chroma)(?:$|[:@])`)
	ollamaRe = regexp.MustCompile(`OLLAMA_HOST\s*[=:]\s*["']?(?:http://)?(?:0\.0\.0\.0|\[::\]|::)`)
	unsafeRe = regexp.MustCompile(`weights_only\s*=\s*False`)
)

func (r *Result) lines(rel, s, ext string) {
	for i, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' || ext == ".py" && strings.Contains(l, "``") {
			continue
		}
		if trustRe.MatchString(l) && !notTrust.MatchString(l) {
			r.add("ai-trust-remote-code", issue.Medium, rel, i+1, "trust_remote_code is on: the model folder may run any Python code in this process", "turn it off, or pin revision= to a commit that you have read")
		}
		if ext == ".py" && unsafeRe.MatchString(l) {
			r.add("ai-unsafe-load", issue.Medium, rel, i+1, "weights_only=False lets a weight file run code", "weights_only=True, or safetensors")
		}
		if ollamaRe.MatchString(l) {
			r.add("ai-ollama-open", issue.Medium, rel, i+1, "Ollama listens on all addresses and has no login of its own", "bind to 127.0.0.1 or put a proxy with login in front")
		}
		if m := imageRe.FindStringSubmatch(l); m != nil && aiImage.MatchString(m[1]) && !strings.Contains(m[1], "@sha256:") {
			_, tag, ok := strings.Cut(path.Base(m[1]), ":")
			if !ok || tag == "latest" || tag == "main" || tag == "nightly" {
				r.add("ai-image-not-pinned", issue.Medium, rel, i+1, "AI server image "+m[1]+" has no fixed version: nobody can tell which fixes it has", "name a version, better also the digest")
			}
		}
	}
}

var (
	secretKey = regexp.MustCompile(`(?i)(?:token|secret|passw|api[_-]?key|access[_-]?key|private[_-]?key)`)
	pinnedNpm = regexp.MustCompile(`^(?:@[^/@]+/)?[^@/]+@[0-9]+\.[0-9]+\.[0-9]+`)
)

func (r *Result) mcp(rel string, b []byte) {
	type server struct {
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"env"`
		Headers map[string]string `json:"headers"`
		URL     string            `json:"url"`
	}
	var c struct {
		A map[string]server `json:"mcpServers"`
		B map[string]server `json:"servers"`
	}
	if json.Unmarshal(b, &c) != nil {
		return
	}
	if c.A == nil {
		c.A = c.B
	}
	names := make([]string, 0, len(c.A))
	for n := range c.A {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s := c.A[n]
		line := 1 + bytes.Count(b[:max(0, bytes.Index(b, []byte(`"`+n+`"`)))], []byte("\n"))
		switch strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(s.Command, `\`, "/"))), ".cmd") {
		case "npx", "bunx", "pnpx":
			if p := firstArg(s.Args); p != "" && !pinnedNpm.MatchString(p) && !strings.HasPrefix(p, ".") && !strings.HasPrefix(p, "/") {
				r.add("ai-mcp-not-pinned", issue.Medium, rel, line, "MCP server "+n+" downloads the newest "+p+" at each start: a stolen package runs at once with your rights", p+"@<exact version>")
			}
		case "uvx":
			if p := firstArg(s.Args); p != "" && !strings.Contains(p, "==") && !regexp.MustCompile(`@[0-9]`).MatchString(p) {
				r.add("ai-mcp-not-pinned", issue.Medium, rel, line, "MCP server "+n+" downloads the newest "+p, p+"==<exact version>")
			}
		}
		if u, err := url.Parse(s.URL); err == nil && u.Scheme == "http" {
			if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" && h != "::1" && h != "host.docker.internal" {
				r.add("ai-mcp-plain-http", issue.High, rel, line, "MCP server "+n+" is reached without TLS: commands and answers can be read and changed on the way", "use https")
			}
		}
		for _, m := range []map[string]string{s.Env, s.Headers} {
			for k, v := range m {
				hdr := strings.EqualFold(k, "authorization")
				if (secretKey.MatchString(k) || hdr) && len(v) >= 12 && !strings.Contains(v, "${") && !strings.Contains(v, "<") && !regexp.MustCompile(`(?i)your|xxx|example|changeme|placeholder|\.\.\.`).MatchString(v) {
					r.add("ai-mcp-secret-in-file", issue.High, rel, line, "MCP server "+n+" has the secret "+k+" in the file (value not shown)", "use an environment variable or the client's secret store, and change the secret if the file was shared")
				}
			}
		}
	}
}

func firstArg(a []string) string {
	for i := 0; i < len(a); i++ {
		if a[i] == "-p" || a[i] == "--package" || a[i] == "--from" {
			if i+1 < len(a) {
				return a[i+1]
			}
			return ""
		}
		if !strings.HasPrefix(a[i], "-") {
			return a[i]
		}
	}
	return ""
}

// model opens a weight file. PyTorch files are zip archives with a pickle.
func (r *Result) model(p, rel string) {
	f, err := os.Open(p)
	if err != nil {
		r.Skipped = append(r.Skipped, rel+": cannot read")
		return
	}
	defer f.Close()
	head := make([]byte, 4)
	n, _ := io.ReadFull(f, head)
	if n < 2 {
		return
	}
	check := func(rd io.Reader, name string) bool {
		names, err := Globals(rd)
		if err != nil && len(names) == 0 {
			return false
		}
		r.Models++
		if err != nil {
			r.Skipped = append(r.Skipped, name+": pickle read only in part ("+err.Error()+")")
		}
		var bad []string
		for _, g := range names {
			if Dangerous(g) {
				bad = append(bad, g)
			}
		}
		if len(bad) > 0 {
			r.add("ai-pickle-runs-code", issue.High, name, 1, "loading this file calls "+strings.Join(bad, ", "), "do not load it; get the model again from its author, in safetensors format")
		} else {
			r.add("ai-pickle-format", issue.Info, name, 1, "pickle format: it can run code when loaded; nothing dangerous was seen", "prefer safetensors")
		}
		return true
	}
	if string(head) == "PK\x03\x04" {
		st, err := f.Stat()
		if err != nil {
			return
		}
		z, err := zip.NewReader(f, st.Size())
		if err != nil {
			r.Skipped = append(r.Skipped, rel+": damaged archive, not checked")
			return
		}
		for _, e := range z.File {
			if !strings.HasSuffix(e.Name, ".pkl") {
				continue
			}
			rc, err := e.Open()
			if err != nil {
				r.Skipped = append(r.Skipped, rel+"!"+e.Name+": cannot read")
				continue
			}
			check(rc, rel+"!"+e.Name)
			rc.Close()
		}
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return
	}
	ext := strings.ToLower(filepath.Ext(rel))
	if head[0] == 0x80 && head[1] <= 5 {
		check(f, rel)
		return
	}
	// Protocols 0 and 1 have no marker. Python loads them all the same.
	switch names, err := Globals(f); {
	case err == nil && len(names) > 0 && plain(names), ext != ".bin" && slices.ContainsFunc(names, Dangerous) && plain(names), err == nil && ext == ".pkl":
		if _, err := f.Seek(0, io.SeekStart); err == nil {
			check(f, rel)
		}
	case ext != ".bin": // most .bin files are something else
		r.Skipped = append(r.Skipped, rel+": not a pickle that can be read here (compressed or another format)")
	}
}

var nameRe = regexp.MustCompile(`^[A-Za-z_][\w.]* [A-Za-z_][\w.]*$`)

// plain tells real names from text that only looks like an opcode.
func plain(names []string) bool {
	return !slices.ContainsFunc(names, func(n string) bool { return !nameRe.MatchString(n) })
}

// Modules that have no place in model weights.
var badModule = map[string]bool{"os": true, "posix": true, "nt": true, "subprocess": true, "sys": true, "socket": true, "shutil": true, "runpy": true, "pty": true, "commands": true, "importlib": true, "ctypes": true, "webbrowser": true, "asyncio": true, "multiprocessing": true, "http": true, "urllib": true, "requests": true, "pip": true, "code": true, "codeop": true, "bdb": true, "pdb": true, "timeit": true, "pydoc": true, "cProfile": true, "profile": true, "marshal": true, "types": true, "threading": true, "signal": true, "venv": true, "ensurepip": true, "idlelib": true, "distutils": true, "ssl": true, "smtplib": true, "ftplib": true, "telnetlib": true, "imaplib": true, "poplib": true, "doctest": true, "trace": true, "unittest": true}

// Dangerous tells whether "module.name" can start programs or run code.
func Dangerous(g string) bool {
	mod, name, _ := strings.Cut(g, " ")
	top, _, _ := strings.Cut(mod, ".")
	if badModule[top] {
		return true
	}
	first, _, _ := strings.Cut(name, ".")
	if top == "builtins" || top == "__builtin__" {
		switch first {
		case "eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr", "globals", "locals", "vars", "input", "breakpoint", "apply", "execfile", "file":
			return true
		}
	}
	switch mod {
	case "operator", "_operator":
		return name == "attrgetter" || name == "itemgetter" || name == "methodcaller" || name == "call"
	case "functools":
		return name == "partial" || name == "reduce"
	case "torch.hub", "torch.serialization", "torch.utils._config_module":
		return true
	case "torch":
		return first == "load" || first == "hub" || first == "compile"
	case "numpy.testing._private.utils", "numpy.testing", "numpy.f2py", "numpy.distutils":
		return true
	}
	return strings.Contains(name, "__") && name != "__newobj__" && name != "__reduce_ex__"
}

const maxPickle = 512 << 20

// Globals lists "module name" of everything a pickle imports. It follows the
// opcodes and never builds objects.
func Globals(rd io.Reader) ([]string, error) {
	b := bufio.NewReaderSize(io.LimitReader(rd, maxPickle), 1<<16)
	out, err := one(b)
	// Old PyTorch files hold several pickles in a row, then raw numbers.
	for i := 0; err == nil && i < 64; i++ {
		if h, e := b.Peek(2); e != nil || h[0] != 0x80 || h[1] > 5 {
			break
		}
		more, e := one(b)
		for _, m := range more {
			if !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
		if e != nil {
			break
		}
	}
	return out, err
}

func one(b *bufio.Reader) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(m, n string) {
		k := m + " " + n
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	// Strings that STACK_GLOBAL may take. Memo reads are followed, so a name
	// that was stored earlier is found again.
	var strs []string
	memo := map[int]string{}
	push := func(s string) {
		strs = append(strs, s)
		if len(strs) > 64 {
			strs = append(strs[:0], strs[len(strs)-32:]...)
		}
	}
	last, lastOK := "", false
	next := 0
	u := func(n int) (int, error) {
		v := 0
		for i := 0; i < n; i++ {
			c, err := b.ReadByte()
			if err != nil {
				return 0, err
			}
			if i < 8 {
				v |= int(c) << (8 * i)
			}
		}
		if v < 0 {
			return 0, errors.New("bad length")
		}
		return v, nil
	}
	skip := func(n int) error { _, err := b.Discard(n); return err }
	str := func(n int) error {
		if n > 4096 { // no module or function name is that long
			last, lastOK = "", false
			return skip(n)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(b, buf); err != nil {
			return err
		}
		last, lastOK = string(buf), true
		push(last)
		return nil
	}
	line := func() (string, error) {
		s, err := b.ReadString('\n')
		if len(s) > 1<<20 {
			return "", errors.New("line too long")
		}
		return strings.TrimRight(s, "\r\n"), err
	}
	for {
		op, err := b.ReadByte()
		if err != nil {
			return out, errors.New("no end mark")
		}
		keep := false // does "last" still describe the top of the stack?
		switch op {
		case '.':
			return out, nil
		case 0x80: // PROTO
			_, err = u(1)
		case 0x95: // FRAME
			_, err = u(8)
			keep = true
		case 'c', 'i': // GLOBAL, INST
			var m, n string
			if m, err = line(); err == nil {
				n, err = line()
			}
			if err == nil {
				add(m, n)
			}
		case 0x93: // STACK_GLOBAL
			if len(strs) < 2 {
				add("unknown", "__computed_name__")
			} else {
				add(strs[len(strs)-2], strs[len(strs)-1])
			}
		case 0x8c, 'U', 'C': // SHORT_BINUNICODE, SHORT_BINSTRING, SHORT_BINBYTES
			var n int
			if n, err = u(1); err == nil {
				err = str(n)
				keep = true
			}
		case 'X', 'T', 'B': // BINUNICODE, BINSTRING, BINBYTES
			var n int
			if n, err = u(4); err == nil {
				err = str(n)
				keep = true
			}
		case 0x8d, 0x8e, 0x96: // BINUNICODE8, BINBYTES8, BYTEARRAY8
			var n int
			if n, err = u(8); err == nil {
				err = str(n)
				keep = true
			}
		case 'V', 'S': // UNICODE, STRING
			var s string
			if s, err = line(); err == nil {
				last, lastOK = strings.Trim(s, `'"`), true
				push(last)
				keep = true
			}
		case 0x94: // MEMOIZE
			if lastOK {
				memo[next] = last
			}
			next++
			keep = true
		case 'q', 'r', 'p': // BINPUT, LONG_BINPUT, PUT
			var n int
			n, err = index(op == 'p', op == 'q', line, u)
			if lastOK && err == nil {
				memo[n] = last
			}
			keep = true
		case 'h', 'j', 'g': // BINGET, LONG_BINGET, GET
			var n int
			n, err = index(op == 'g', op == 'h', line, u)
			if s, ok := memo[n]; ok && err == nil {
				last, lastOK, keep = s, true, true
				push(s)
			}
		case 'I', 'L', 'F', 'P': // numbers and ids as text
			_, err = line()
		case 'K':
			err = skip(1)
		case 'M':
			err = skip(2)
		case 'J':
			err = skip(4)
		case 'G':
			err = skip(8)
		case 0x8a: // LONG1
			var n int
			if n, err = u(1); err == nil {
				err = skip(n)
			}
		case 0x8b: // LONG4
			var n int
			if n, err = u(4); err == nil {
				err = skip(n)
			}
		case 0x82: // EXT1
			err = skip(1)
			add("copyreg", "__extension__")
		case 0x83:
			err = skip(2)
			add("copyreg", "__extension__")
		case 0x84:
			err = skip(4)
			add("copyreg", "__extension__")
		case '0': // POP: forget a string that was only put there to hide another
			if lastOK && len(strs) > 0 {
				strs = strs[:len(strs)-1]
			}
		case '(', '1', '2', 'N', 'Q', 'R', 'a', 'b', 'd', 'e', 'l', 'o', 's', 't', 'u', ')', ']', '}', 0x81, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8f, 0x90, 0x91, 0x92, 0x97, 0x98:
		default:
			return out, fmt.Errorf("unknown opcode 0x%02x", op)
		}
		if err != nil {
			return out, err
		}
		if !keep {
			lastOK = false
		}
	}
}

func index(text, short bool, line func() (string, error), u func(int) (int, error)) (int, error) {
	if text {
		s, err := line()
		n := 0
		if err == nil {
			_, err = fmt.Sscanf(s, "%d", &n)
		}
		return n, err
	}
	if short {
		return u(1)
	}
	return u(4)
}
