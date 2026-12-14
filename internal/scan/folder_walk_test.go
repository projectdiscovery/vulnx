package scan

import (
	"slices"
	"strings"
	"testing"
)

// TestFolderVulnxOutputs: vulnx's own SBOMs and host scans in the folder are not read back as its input.
func TestFolderVulnxOutputs(t *testing.T) {
	fakeHome(t)
	sbom := `{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "ws", "version": "7.4.0", "purl": "pkg:npm/ws@7.4.0"}]}`
	root := writeTree(t, map[string]string{
		"vulnx-folder-2026-12-15.cdx.json": sbom,
		"vulnx-host-2026-11-12.cdx.json":   sbom,
		"vulnx-host-2026-11-12.json":       sbom,
		"app.cdx.json":                     strings.ReplaceAll(sbom, "7.4.0", "8.0.0"),
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(inv.Entries, []string{"pkg:npm/ws@8.0.0"}) {
		t.Errorf("entries %q", inv.Entries)
	}
	for _, name := range []string{"vulnx-folder-2026-12-15.cdx.json", "vulnx-host-2026-11-12.cdx.json", "vulnx-host-2026-11-12.json"} {
		if folderNotRead(inv, name+": vulnx's own output") == "" {
			t.Errorf("no Not read for %s in %q", name, inv.NotRead)
		}
	}
}

// TestFolderRequirementsCase: pip reads whatever file -r names, so Requirements.txt is a requirements file;
// other lockfiles are matched by their exact names, as their tools look them up.
func TestFolderRequirementsCase(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"a/Requirements.txt":  "flask==2.3.3\n",
		"b/REQUIREMENTS.TXT":  "django==3.2.0\n",
		"c/Package-Lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Sort(inv.Entries); !slices.Equal(inv.Entries, []string{"pkg:pypi/django@3.2.0", "pkg:pypi/flask@2.3.3"}) {
		t.Errorf("entries %q", inv.Entries)
	}
}

// TestFolderTestdata: what a testdata directory holds is a test's fixture (the go tool ignores those directories):
// a go.mod or lockfile there is no dependency of the project, unless --no-ignore.
func TestFolderTestdata(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"go.mod":                              "module x\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n",
		"internal/testdata/old/go.mod":        "module y\n\ngo 1.11\n",
		"internal/testdata/package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(inv.Entries)
	if want := []string{"pkg:golang/github.com/pkg/errors@v0.9.1", "pkg:golang/stdlib@1.22.0"}; !slices.Equal(inv.Entries, want) {
		t.Errorf("entries %q, want %q", inv.Entries, want)
	}
	if inv.Skipped == nil || !slices.Contains(inv.Skipped.Paths, "internal/testdata") {
		t.Errorf("skipped %+v", inv.Skipped)
	}
	if inv, _ = Folder(t.Context(), root, FolderOptions{NoIgnore: true}); !slices.Contains(inv.Entries, "pkg:npm/lodash@4.17.20") {
		t.Errorf("--no-ignore: entries %q", inv.Entries)
	}
}
