package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unicode/utf8"
)

const bom = "\xef\xbb\xbf"

// TestFolderBOM: a leading UTF-8 byte order mark, which Windows editors write and every tool here skips, does not
// cost a lockfile, an SBOM, an MCP configuration or a Dockerfile anything.
func TestFolderBOM(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"npm/package-lock.json":     bom + `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.20"}}}`,
		"yarn/yarn.lock":            bom + "minimist@^1.2.0:\n  version \"1.2.0\"\n",
		"py/Pipfile.lock":           bom + `{"_meta": {}, "default": {"requests": {"version": "==2.19.0"}}, "develop": {}}`,
		"req/requirements.txt":      bom + "flask==2.3.3\n",
		"php/composer.lock":         bom + `{"packages": [{"name": "monolog/monolog", "version": "2.0.0"}], "packages-dev": []}`,
		"net/packages.lock.json":    bom + `{"version": 1, "dependencies": {"net6.0": {"Newtonsoft.Json": {"type": "Direct", "requested": "[13.0.1, )", "resolved": "13.0.1"}}}}`,
		"rb/Gemfile.lock":           bom + "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nDEPENDENCIES\n  rack\n",
		"sbom/app.cdx.json":         bom + `{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "ws", "version": "7.4.0", "purl": "pkg:npm/ws@7.4.0"}]}`,
		".mcp.json":                 bom + `{"mcpServers": {"files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.1.14"]}}}`,
		"docker/Dockerfile":         bom + "FROM alpine:3.20\n",
		"docker/docker-compose.yml": bom + "services:\n  db:\n    image: postgres:16\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pkg:npm/lodash@4.17.20", "pkg:npm/minimist@1.2.0", "pkg:pypi/requests@2.19.0",
		"pkg:pypi/flask@2.3.3", "pkg:composer/monolog/monolog@2.0.0", "pkg:nuget/Newtonsoft.Json@13.0.1",
		"pkg:gem/rack@2.2.3", "pkg:npm/ws@7.4.0", "pkg:npm/%40modelcontextprotocol/server-filesystem@2025.1.14"} {
		if !slices.Contains(inv.Entries, want) {
			t.Errorf("missing %s", want)
		}
	}
	if len(inv.NotAssessed) != 0 || len(inv.NotRead) != 1 {
		t.Errorf("not assessed %+v, not read %q", inv.NotAssessed, inv.NotRead)
	}
	var refs []string
	for _, im := range inv.Images {
		refs = append(refs, im.Ref)
	}
	if slices.Sort(refs); !slices.Equal(refs, []string{"alpine:3.20", "postgres:16"}) {
		t.Errorf("images %q", refs)
	}
}

// TestFolderInvalidUTF8: names that differ only in bytes that are not UTF-8 become one, valid, name, so the SBOM's
// bom-refs stay unique once JSON has replaced those bytes.
func TestFolderInvalidUTF8(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"a/Dockerfile":       "FROM alpine:3.\xff\n",
		"b/Dockerfile":       "FROM alpine:3.\xfe\n",
		"a/requirements.txt": "q\xff\nq\xfe\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Images) != 1 || !utf8.ValidString(inv.Images[0].Ref) {
		t.Errorf("images %+v", inv.Images)
	}
	for _, c := range inv.NotAssessed {
		if !utf8.ValidString(c.Name) {
			t.Errorf("not assessed %q", c.Name)
		}
	}
	raw, err := inv.CycloneDX(time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Ref string `json:"bom-ref"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range doc.Components {
		if seen[c.Ref] {
			t.Errorf("bom-ref %q twice", c.Ref)
		}
		seen[c.Ref] = true
	}
}

// TestFolderNonUTF8Directory: a lockfile in a directory whose name is not UTF-8 (Linux allows it) reads the files
// beside it by their own names, not by the name output gives the directory.
func TestFolderNonUTF8Directory(t *testing.T) {
	fakeHome(t)
	root := t.TempDir()
	dir := filepath.Join(root, "caf\xe9")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("this file system takes only UTF-8 names: %v", err)
	}
	for name, body := range map[string]string{"requirements.txt": "-r base.txt\n", "base.txt": "django==3.2.0\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(inv.Entries, "pkg:pypi/django@3.2.0") {
		t.Errorf("entries %q, not read %q", inv.Entries, inv.NotRead)
	}
}
