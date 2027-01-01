package aicheck

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The files in testdata are written by Python's own pickle module. The bad ones
// would run "echo MARKER_OK" when loaded; nothing here loads them.
func TestPickles(t *testing.T) {
	r, err := Tree("testdata")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, i := range r.Issues {
		f, _, _ := strings.Cut(i.File, "!")
		got[f] = i.Rule
	}
	for _, f := range []string{"bad2.pkl", "bad4.pkl", "bad5.pkl", "bad0.pkl", "eval4.pkl", "memo.pkl", "bad.pt", "legacy.pt"} {
		if got[f] != "ai-pickle-runs-code" {
			t.Errorf("%s: %q", f, got[f])
		}
	}
	for _, f := range []string{"good0.pkl", "good2.pkl", "good4.pkl", "good5.pkl"} {
		if got[f] != "ai-pickle-format" {
			t.Errorf("%s: %q", f, got[f])
		}
	}
}

func TestNotAPickle(t *testing.T) {
	r, err := Tree(write(t, map[string]string{"a.bin": "cfg\nsomething else\n.", "b.pth": "\x1f\x8b\x08 compressed", "c.bin": strings.Repeat("\x00\x01", 500)}))
	if err != nil || len(r.Issues) != 0 {
		t.Error(err, r.Issues)
	}
	if len(r.Skipped) != 1 || !strings.HasPrefix(r.Skipped[0], "b.pth") {
		t.Error(r.Skipped)
	}
}

func write(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for n, s := range files {
		p := filepath.Join(d, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func rules(t *testing.T, files map[string]string) string {
	t.Helper()
	r, err := Tree(write(t, files))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range r.Issues {
		if strings.Contains(i.Message, "s3cr3t-value-1234") {
			t.Error("a secret is printed")
		}
		out = append(out, string(i.Severity)+" "+i.Rule)
	}
	return strings.Join(out, ",")
}

func TestSettings(t *testing.T) {
	for _, c := range []struct{ name, file, text, want string }{
		{"trust on", "serve.py", "m = load(x, trust_remote_code=True)", "MEDIUM ai-trust-remote-code"},
		{"trust off", "serve.py", "m = load(x, trust_remote_code=False)", ""},
		{"trust flag", "run.sh", "vllm serve m --trust-remote-code", "MEDIUM ai-trust-remote-code"},
		{"comment", "run.sh", "# vllm serve m --trust-remote-code", ""},
		{"test file", "tests/a.py", "torch.load(p, weights_only=False)", "INFO ai-unsafe-load"},
		{"load", "a.py", "torch.load(p, weights_only=False)", "MEDIUM ai-unsafe-load"},
		{"model code", "m/config.json", `{"auto_map":{"AutoModel":"modeling_x.X"}}`, "MEDIUM ai-model-brings-code"},
		{"plain model", "m/config.json", `{"model_type":"llama"}`, ""},
		{"image latest", "compose.yml", "    image: vllm/vllm-openai:latest", "MEDIUM ai-image-not-pinned"},
		{"image no tag", "Dockerfile", "FROM ollama/ollama", "MEDIUM ai-image-not-pinned"},
		{"image version", "compose.yml", "    image: vllm/vllm-openai:v0.11.0", ""},
		{"image digest", "compose.yml", "    image: ollama/ollama@sha256:abcd", ""},
		{"other image", "compose.yml", "    image: nginx:latest", ""},
		{"ollama", "compose.yml", "  OLLAMA_HOST: 0.0.0.0", "MEDIUM ai-ollama-open"},
		{"mcp loose", ".mcp.json", `{"mcpServers":{"a":{"command":"npx","args":["-y","@x/y"]}}}`, "MEDIUM ai-mcp-not-pinned"},
		{"mcp pinned", ".mcp.json", `{"mcpServers":{"a":{"command":"npx","args":["-y","@x/y@1.2.3"]}}}`, ""},
		{"mcp http", ".mcp.json", `{"mcpServers":{"a":{"url":"http://mcp.example.com/x"}}}`, "HIGH ai-mcp-plain-http"},
		{"mcp local", ".mcp.json", `{"mcpServers":{"a":{"url":"http://127.0.0.1:3000/x"}}}`, ""},
		{"mcp secret", ".vscode/mcp.json", `{"servers":{"a":{"command":"x","env":{"API_KEY":"s3cr3t-value-1234"}}}}`, "HIGH ai-mcp-secret-in-file"},
		{"mcp variable", ".vscode/mcp.json", `{"servers":{"a":{"command":"x","env":{"API_KEY":"${input:key}"}}}}`, ""},
	} {
		if got := rules(t, map[string]string{c.file: c.text}); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func FuzzGlobals(f *testing.F) {
	m, _ := filepath.Glob("testdata/*.pkl")
	for _, p := range m {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = Globals(bytes.NewReader(b)) })
}
