package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// sbomMeta is what a test reads of an SBOM's metadata.
type sbomMeta struct {
	Metadata struct {
		Component struct {
			Type       string        `json:"type"`
			BOMRef     string        `json:"bom-ref"`
			Name       string        `json:"name"`
			Properties []cdxProperty `json:"properties"`
		} `json:"component"`
		Properties []cdxProperty `json:"properties"`
	} `json:"metadata"`
}

func (m sbomMeta) props() map[string][]string {
	out := map[string][]string{}
	for _, p := range m.Metadata.Properties {
		out[p.Name] = append(out[p.Name], p.Value)
	}
	return out
}

func folderSBOMDoc(t *testing.T, inv Inventory, name string) (sbomDoc, sbomMeta, int) {
	t.Helper()
	raw, n, err := inv.SBOM(time.Unix(0, 0), name)
	if err != nil {
		t.Fatal(err)
	}
	var doc sbomDoc
	var meta sbomMeta
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	return doc, meta, n
}

// TestSBOMRecordsWhatWasNotRead: a folder whose lockfile cannot be parsed, whose ignore rules and nested repository
// leave paths out, and whose --resolve run failed says so in the SBOM's metadata, not only on the terminal.
func TestSBOMRecordsWhatWasNotRead(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		".gitignore":               "build/\n",
		"build/requirements.txt":   "django==3.2.0\n",
		"nested/.git/HEAD":         "ref: refs/heads/main\n",
		"nested/requirements.txt":  "flask==2.0.0\n",
		"broken/package-lock.json": "{not json",
		"requirements.txt":         "requests==2.19.0\n",
	})
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inv.Resolved = []Resolution{{Tool: "maven", Path: "svc", Err: "mvn exited 1"}, {Tool: "gradle", Path: ".", Manifests: 2}}
	_, meta, _ := folderSBOMDoc(t, inv, "app")
	p := meta.props()
	if len(p["vulnx:not_read"]) != 1 || !strings.HasPrefix(p["vulnx:not_read"][0], "broken/package-lock.json: ") {
		t.Errorf("not_read %q", p["vulnx:not_read"])
	}
	if slices.Contains(p["vulnx:not_read"], FolderNotRead) {
		t.Errorf("not_read carries what a folder scan never reads: %q", p["vulnx:not_read"])
	}
	if !slices.Equal(p["vulnx:skipped_paths"], []string{`{"ignored":1,"nested_repositories":1}`}) {
		t.Errorf("skipped_paths %q", p["vulnx:skipped_paths"])
	}
	want := []string{`{"tool":"maven","path":"svc","status":"failed","manifests":0,"error":"mvn exited 1"}`,
		`{"tool":"gradle","path":".","status":"resolved","manifests":2}`}
	if !slices.Equal(p["vulnx:resolve_run"], want) {
		t.Errorf("resolve_run %q", p["vulnx:resolve_run"])
	}
}

// TestSBOMNotReadLimit: the walk's entry limit is in the SBOM.
func TestSBOMNotReadLimit(t *testing.T) {
	inv := Inventory{folder: true, NotRead: []string{fmt.Sprintf("everything after the first %d files and directories", maxFolderEntries), FolderNotRead}}
	_, meta, _ := folderSBOMDoc(t, inv, "big")
	if got := meta.props()["vulnx:not_read"]; len(got) != 1 || !strings.Contains(got[0], "everything after") {
		t.Errorf("not_read %q", got)
	}
}

// TestSBOMDirectness: a Go // indirect module and a gradle.lockfile entry have a known scope with no edge; the SBOM
// says vulnx:direct so a reader needs no vulnx:scope. A module direct in one go.mod and indirect in another says
// which manifest is which.
func TestSBOMDirectness(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"go.mod":         "module example.com/a\n\ngo 1.22\n\nrequire (\n\tgithub.com/x/direct v1.0.0\n\tgithub.com/davecgh/go-spew v1.1.1 // indirect\n)\n",
		"example/go.mod": "module example.com/a/example\n\ngo 1.22\n\nrequire github.com/davecgh/go-spew v1.1.1\n",
		"lib/go.mod":     "module example.com/a/lib\n\ngo 1.22\n\nrequire github.com/x/only-indirect v0.1.0 // indirect\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	doc, _, _ := folderSBOMDoc(t, inv, "a")
	spew := doc.props("pkg:golang/github.com/davecgh/go-spew@v1.1.1")
	if !slices.Equal(spew["vulnx:scope"], []string{"direct"}) || !slices.Equal(spew["vulnx:direct"], []string{"true"}) ||
		!slices.Equal(spew["vulnx:direct_in"], []string{"example/go.mod"}) || !slices.Equal(spew["vulnx:transitive_in"], []string{"go.mod"}) {
		t.Errorf("go-spew: %v", spew)
	}
	ind := doc.props("pkg:golang/github.com/x/only-indirect@v0.1.0")
	if !slices.Equal(ind["vulnx:scope"], []string{"transitive"}) || !slices.Equal(ind["vulnx:direct"], []string{"false"}) ||
		!slices.Equal(ind["vulnx:transitive_in"], []string{"lib/go.mod"}) || ind["vulnx:direct_in"] != nil {
		t.Errorf("only-indirect: %v", ind)
	}
	if d := doc.props("pkg:golang/github.com/x/direct@v1.0.0"); !slices.Equal(d["vulnx:direct"], []string{"true"}) {
		t.Errorf("direct: %v", d)
	}
}

// TestSBOMUnknownScopeHasNoDirect: a component whose graph no manifest records gets no vulnx:direct.
func TestSBOMUnknownScopeHasNoDirect(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{"requirements.txt": "django==3.2.0\n"})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	doc, _, _ := folderSBOMDoc(t, inv, "a")
	if p := doc.props("pkg:pypi/django@3.2.0"); p["vulnx:direct"] != nil || !slices.Equal(p["vulnx:scope"], []string{"unknown"}) {
		t.Errorf("django: %v", p)
	}
}

// TestSBOMResolveErrorPerManifest: a resolve error names its manifest, and the module that resolved keeps its own
// directness.
func TestSBOMResolveErrorPerManifest(t *testing.T) {
	inv := Inventory{folder: true}
	a := lockResult{eco: "maven", graph: newGraph(true, true, "")}
	a.add("pkg:maven/commons-io/commons-io@2.6")
	a.graph.setDirect("pkg:maven/commons-io/commons-io@2.6")
	a.resolvedBy = "maven"
	b := lockResult{eco: "maven", graph: newGraph(true, true, ""), resolveErr: "maven resolution failed: boom"}
	b.add("pkg:maven/commons-io/commons-io@2.6")
	inv.addGraph("a/pom.xml", a)
	inv.addGraph("b/pom.xml", b)
	inv.Entries = []string{"pkg:maven/commons-io/commons-io@2.6"}
	doc, _, _ := folderSBOMDoc(t, inv, "m")
	p := doc.props("pkg:maven/commons-io/commons-io@2.6")
	if !slices.Equal(p["vulnx:resolve_error"], []string{"b/pom.xml: maven resolution failed: boom"}) ||
		!slices.Equal(p["vulnx:direct_in"], []string{"a/pom.xml"}) || !slices.Equal(p["vulnx:transitive_in"], []string{"b/pom.xml"}) {
		t.Errorf("commons-io: %v", p)
	}
}

// TestSBOMFolderSubject: a folder scan's metadata component is the folder (an application by its name), with the
// bom-ref "host" the graph roots at, and nothing of the machine that ran the scan.
func TestSBOMFolderSubject(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{"requirements.txt": "django==3.2.0\n"})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inv.HostOS, inv.HostArch = runtime.GOOS, runtime.GOARCH // as a scan that also stamped them would
	_, meta, _ := folderSBOMDoc(t, inv, "myapp")
	c := meta.Metadata.Component
	if c.Type != "application" || c.Name != "myapp" || c.BOMRef != "host" {
		t.Errorf("metadata component %+v", c)
	}
	for _, p := range c.Properties {
		if p.Name == "vulnx:host_os" || p.Name == "vulnx:host_arch" {
			t.Errorf("folder SBOM carries %s", p.Name)
		}
	}
	host := Inventory{OS: "macOS 26.4", HostOS: "darwin"}
	_, hm, _ := folderSBOMDoc(t, host, "")
	if hm.Metadata.Component.Type != "device" || hm.Metadata.Component.Name != "macOS 26.4" || len(hm.Metadata.Component.Properties) != 1 {
		t.Errorf("host metadata component %+v", hm.Metadata.Component)
	}
}

// TestSBOMSkippedMCPFoundIn: a skipped MCP server names the configuration that starts it, as checked ones do.
func TestSBOMSkippedMCPFoundIn(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		".mcp.json":        `{"mcpServers": {"git": {"command": "uvx", "args": ["mcp-server-git"]}}}`,
		".cursor/mcp.json": `{"mcpServers": {"git": {"command": "uvx", "args": ["mcp-server-git"]}}}`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	doc, _, _ := folderSBOMDoc(t, inv, "a")
	var found []string
	for _, c := range doc.Components {
		p := doc.props(c.BOMRef)
		if slices.Contains(p["vulnx:skipped"], "true") && slices.Contains(p["vulnx:source"], "mcp servers") {
			found = append(found, p["vulnx:found_in"]...)
		}
	}
	slices.Sort(found)
	if !slices.Equal(found, []string{".cursor/mcp.json", ".mcp.json"}) {
		t.Errorf("skipped MCP server found in %q", found)
	}
}

// TestSBOMTooManyComponents: an SBOM over MaxSBOMComponents is written whole, and says so.
func TestSBOMTooManyComponents(t *testing.T) {
	inv := Inventory{folder: true, EntrySource: map[string]string{}}
	for i := range MaxSBOMComponents + 1 {
		inv.Entries = append(inv.Entries, fmt.Sprintf("pkg:npm/p%d@1.0.0", i))
	}
	_, meta, n := folderSBOMDoc(t, inv, "big")
	if n != MaxSBOMComponents+1 {
		t.Errorf("%d components", n)
	}
	if got := meta.props()["vulnx:too_many_components"]; !slices.Equal(got, []string{"50001 (limit 50000)"}) {
		t.Errorf("too_many_components %q", got)
	}
	inv.Entries = inv.Entries[:MaxSBOMComponents]
	if _, meta, _ := folderSBOMDoc(t, inv, "big"); meta.props()["vulnx:too_many_components"] != nil {
		t.Error("too_many_components at the limit")
	}
}
