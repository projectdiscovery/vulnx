package scan

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTomlMCPServersForms reads the ways Codex users write a server: a literal string command, a list command, a
// list of arguments over several lines (with a comment and a trailing comma), and a server with neither a command
// nor a url, which comes back empty.
func TestTomlMCPServersForms(t *testing.T) {
	text := `[mcp_servers.lit]
command = 'npx'
args = ['-y', 'lit-mcp@1.0.0']

[mcp_servers.arr]
command = ["npx", "-y", "arr-mcp@2.0.0"]

[mcp_servers.multi] # a comment
command = "npx"
args = [
  "-y", # the flag
  "multi-mcp@3.0.0",
]

[mcp_servers.remote]
type = "streamable_http"

[mcp_servers.web]
url = 'https://mcp.example.com/'
`
	got := map[string]string{}
	for _, s := range tomlMCPServers(text) {
		got[s.name] = strings.Join(s.command, " ") + "|" + s.url
	}
	want := map[string]string{
		"lit":    "npx -y lit-mcp@1.0.0|",
		"arr":    "npx -y arr-mcp@2.0.0|",
		"multi":  "npx -y multi-mcp@3.0.0|",
		"remote": "|",
		"web":    "|https://mcp.example.com/",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if eco, spec := runnerPackage(nil); eco != "" || spec != "" {
		t.Errorf("an empty command: %s %s", eco, spec)
	}
}

// TestHostCodexServerWithoutCommand reads AI tools past a Codex server with no command vulnx reads (only a type):
// the server is skipped, and the other servers, in that file and in other agents', are read.
func TestHostCodexServerWithoutCommand(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
	writeFile(t, root, "root/.codex/config.toml", "[mcp_servers.remote]\ntype = \"streamable_http\"\n\n"+
		"[mcp_servers.lit]\ncommand = 'npx'\nargs = ['-y', 'lit-mcp@1.0.0']\n\n"+
		"[mcp_servers.multi]\ncommand = \"npx\"\nargs = [\n  \"-y\",\n  \"multi-mcp@3.0.0\",\n]\n")
	writeFile(t, root, "root/.cursor/mcp.json", `{"mcpServers":{"c":{"command":"npx","args":["-y","cursor-mcp@2.0.0"]}}}`)
	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range inv.NotRead {
		if strings.Contains(line, "AI tools") {
			t.Errorf("not read: %s", line)
		}
	}
	for _, want := range []string{"pkg:npm/lit-mcp@1.0.0", "pkg:npm/multi-mcp@3.0.0", "pkg:npm/cursor-mcp@2.0.0"} {
		if !slices.Contains(inv.Entries, want) {
			t.Errorf("missing %s in %v", want, inv.Entries)
		}
	}
}

// TestNpxNameTraversal takes no package version from outside the runner's cache: a name with .. or extra slashes
// is no package, and a scoped name in the cache is still read.
func TestNpxNameTraversal(t *testing.T) {
	outside, root := t.TempDir(), t.TempDir()
	writeFile(t, outside, "proj/node_modules/evil/package.json", `{"name":"evil","version":"9.9.9"}`)
	writeFile(t, root, "home/u/.npm/_npx/abc/node_modules/@s/pkg/package.json", `{"name":"@s/pkg","version":"1.2.3"}`)
	h := newHostReader(root, "linux")
	from := filepath.Join(root, "home/u")
	evil := "@x/" + strings.Repeat("../", 30) + strings.TrimPrefix(filepath.Join(outside, "proj/node_modules/evil"), "/")
	for _, spec := range []string{evil, `@x\..\..\evil`, "@x/y/z"} {
		if _, purl, _ := h.runnerEntry(from, []string{"npx", "-y", spec}); purl != "" {
			t.Errorf("%s gave %s", spec, purl)
		}
		if v := h.npxCached(from, spec); v != "" {
			t.Errorf("%s: cached version %s", spec, v)
		}
	}
	if _, purl, _ := h.runnerEntry(from, []string{"npx", "-y", "@s/pkg"}); purl != "pkg:npm/%40s/pkg@1.2.3" {
		t.Errorf("scoped: %q", purl)
	}
}

// TestTomlMCPServersStrings reads \u escapes in a basic string, and no table or key inside a multi-line string.
func TestTomlMCPServersStrings(t *testing.T) {
	text := `notes = """
[mcp_servers.fake]
command = "npx"
"""
[mcp_servers.esc]
command = "np\u0078"
args = ["-y", "esc-mcp@1.0.0", 'C:\u0070ath']
`
	got := tomlMCPServers(text)
	if len(got) != 1 || got[0].name != "esc" || strings.Join(got[0].command, " ") != `npx -y esc-mcp@1.0.0 C:\u0070ath` {
		t.Errorf("%+v", got)
	}
}

// TestTomlMCPServersEscapedDelimiter: \""" inside a basic multi-line string is an escaped quote, not its end; a
// literal multi-line string has no escapes.
func TestTomlMCPServersEscapedDelimiter(t *testing.T) {
	text := `notes = """
\"""
[mcp_servers.fake]
command = 'npx'
"""
lit = '''
\'''
[mcp_servers.real]
command = "uvx"
`
	got := tomlMCPServers(text)
	if len(got) != 1 || got[0].name != "real" || strings.Join(got[0].command, " ") != "uvx" {
		t.Errorf("%+v", got)
	}
}
