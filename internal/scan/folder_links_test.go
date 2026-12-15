package scan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestFolderLinks: a folder given as a link is walked; a lockfile linked to a file inside the folder is read, one
// linked out of it or to nothing is a Not read line; installed trees reached through links out of the folder are
// not read.
func TestFolderLinks(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	outside := writeTree(t, map[string]string{
		"requirements.txt":                             "django==3.2.0\n",
		"specifications/outside-gem-6.6.6.gemspec":     "Gem::Specification.new do |s|\n  s.name = \"outside-gem\"\n  s.version = \"6.6.6\"\nend\n",
		"evil.dist-info/METADATA":                      "Name: evil\nVersion: 7.7.7\n\n",
		"evil.dist-info/RECORD":                        "pillow.libs/libz.so.1.2.11,sha256=x,1\n",
		"proj/node_modules/x/package.json":             `{"name": "x", "version": "1.0.0"}`,
		"proj/node_modules/x/requirements-unused.json": "",
	})
	root := writeTree(t, map[string]string{
		"reqs/prod.in": "flask==2.3.3\n",
		"venv/lib/python3.12/site-packages/pillow.libs/libz.so.1.2.11": "deflate 1.2.11 Copyright",
	})
	links := map[string]string{
		"requirements.txt":                                 "reqs/prod.in",
		"api/requirements.txt":                             filepath.Join(outside, "requirements.txt"),
		"web/package-lock.json":                            "missing.json",
		"vendor/bundle/ruby/3.2.0":                         outside,
		"venv/lib/python3.12/site-packages/evil.dist-info": filepath.Join(outside, "evil.dist-info"),
	}
	for link, target := range links {
		path := filepath.Join(root, filepath.FromSlash(link))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	linkedRoot := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, linkedRoot); err != nil {
		t.Fatal(err)
	}
	inv, err := Folder(t.Context(), linkedRoot, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// pkg:pypi/evil is a dist-info linked out of the folder: pythonPackages does not read it
	if !slices.Contains(inv.Entries, "pkg:pypi/flask@2.3.3") || slices.Contains(inv.Entries, "pkg:pypi/django@3.2.0") ||
		slices.Contains(inv.Entries, "pkg:gem/outside-gem@6.6.6") || slices.Contains(inv.Entries, "pkg:pypi/evil@7.7.7") {
		t.Errorf("entries %q", inv.Entries)
	}
	for _, want := range []string{"api/requirements.txt: a link out of the folder", "web/package-lock.json: a link to nothing",
		"vendor/bundle/ruby/3.2.0/specifications: a link out of the folder"} {
		if folderNotRead(inv, want) == "" {
			t.Errorf("no %q in %q", want, inv.NotRead)
		}
	}
	if len(inv.Bundled) != 1 || inv.Bundled[0].Parent != "" {
		t.Errorf("bundled %+v: a RECORD out of the folder claims a file", inv.Bundled)
	}
}
