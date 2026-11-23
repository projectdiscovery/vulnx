package vulnx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func namedPlist(id, version, display string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>CFBundleIdentifier</key><string>` + id + `</string>
	<key>CFBundleShortVersionString</key><string>` + version + `</string>
	<key>CFBundleDisplayName</key><string>` + display + `</string>
</dict></plist>`
}

// TestHostKegs sends a formula's product only for a keg with something runnable, labels an older keg apart (brew
// cleanup removes it), skips Cellar aliases, and sends llama.cpp with the build its keg records.
func TestHostKegs(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	cellar := "opt/homebrew/Cellar/"
	// python@3.9 3.9.6: what an upgrade left (an app and man pages); 3.9.12: the interpreter, opt points at it
	writeFile(t, root, cellar+"python@3.9/3.9.6/Python Launcher 3.app/Contents/MacOS/Python Launcher", "")
	if err := os.Chmod(filepath.Join(root, cellar+"python@3.9/3.9.6/Python Launcher 3.app/Contents/MacOS/Python Launcher"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, cellar+"python@3.9/3.9.6/share/man/man1/python3.9.1", "")
	writeFile(t, root, cellar+"python@3.9/3.9.12/lib/libpython3.9.dylib", "")
	symlink(t, "../Cellar/python@3.9/3.9.12", filepath.Join(root, "opt/homebrew/opt/python@3.9"))
	// go: two kegs, opt at the newer; the older one still runs, so it is sent, as an old keg
	writeFile(t, root, cellar+"go/1.21.3/libexec/lib/x.a", "")
	writeFile(t, root, cellar+"go/1.25.4/libexec/lib/x.a", "")
	symlink(t, "../Cellar/go/1.25.4", filepath.Join(root, "opt/homebrew/opt/go"))
	// postgresql is an old name of postgresql@14
	writeFile(t, root, cellar+"postgresql@14/14.23/lib/libpq.dylib", "")
	symlink(t, "postgresql@14", filepath.Join(root, cellar+"postgresql"))
	writeFile(t, root, cellar+"llama.cpp/0.8.0/lib/libllama.dylib", "")
	writeFile(t, root, cellar+"llama.cpp/0.8.0/lib/cmake/llama/llama-config.cmake", "set(LLAMA_VERSION 0.8.0)\nset(LLAMA_BUILD_NUMBER 11960)\n")

	h := newHostReader(root, "darwin")
	h.homebrew()
	hasAll(t, h.inv.Entries, "cpe:2.3:a:python:python:3.9.12:*:*:*:*:*:*:*", "cpe:2.3:a:golang:go:1.25.4:*:*:*:*:*:*:*",
		"cpe:2.3:a:golang:go:1.21.3:*:*:*:*:*:*:*", "cpe:2.3:a:postgresql:postgresql:14.23:*:*:*:*:*:*:*",
		"cpe:2.3:a:ggml:llama.cpp:b11960:*:*:*:*:*:*:*")
	hasNone(t, h.inv.Entries, "3.9.6", "llama.cpp:0.8.0")
	if got := h.inv.FoundIn["cpe:2.3:a:postgresql:postgresql:14.23:*:*:*:*:*:*:*"]; len(got) != 1 || got[0] != "postgresql@14 (formula)" {
		t.Errorf("postgresql found in %v", got)
	}
	if got := h.inv.FoundIn["cpe:2.3:a:golang:go:1.21.3:*:*:*:*:*:*:*"]; len(got) != 1 || got[0] != "go 1.21.3 (old keg)" {
		t.Errorf("old go found in %v", got)
	}
	if f := h.inv.Fixes["go 1.21.3 (old keg)"]; f.Line() != "brew cleanup go" {
		t.Errorf("old keg fix %q", f.Line())
	}
	if linked, ok := h.inv.KegLinked["go 1.21.3 (old keg)"]; !ok || linked || !h.inv.KegLinked["go (formula)"] {
		t.Errorf("keg_linked %v", h.inv.KegLinked)
	}
	if !slices.ContainsFunc(h.inv.DataOnly, func(c HostComponent) bool { return c.Name == "python@3.9" && c.Version == "3.9.6" }) {
		t.Errorf("data only %v", h.inv.DataOnly)
	}
}

// recordLine is a RECORD line for a file with body.
func recordLine(name, body string) string {
	sum := sha256.Sum256([]byte(body))
	return name + ",sha256=" + base64.RawURLEncoding.EncodeToString(sum[:]) + "," + "1\n"
}

// TestPythonLeftoverMetadata keeps, of several metadata directories for one distribution, the installed one: by
// the RECORD hash of a module file, then the module's __version__.
func TestPythonLeftoverMetadata(t *testing.T) {
	root := t.TempDir()
	sp := "lib/python3.8/site-packages/"
	for _, v := range []string{"0.36.2", "0.37.0", "0.37.1", "0.41.2"} {
		writeFile(t, root, sp+"wheel-"+v+"-py3.8.egg-info/PKG-INFO", "Name: wheel\nVersion: "+v+"\n")
		writeFile(t, root, sp+"wheel-"+v+"-py3.8.egg-info/top_level.txt", "wheel\n")
	}
	writeFile(t, root, sp+"wheel/__init__.py", "from __future__ import annotations\n\n__version__ = \"0.41.2\"\n")
	// six: a dist-info whose RECORD no longer matches six.py, and the egg-info of the install that replaced it
	writeFile(t, root, sp+"six.py", "# six 1.16.0\n")
	writeFile(t, root, sp+"six-1.15.0.dist-info/METADATA", "Name: six\nVersion: 1.15.0\n")
	writeFile(t, root, sp+"six-1.15.0.dist-info/RECORD", recordLine("six.py", "# six 1.15.0\n"))
	writeFile(t, root, sp+"six-1.16.0-py3.8.egg-info/PKG-INFO", "Name: six\nVersion: 1.16.0\n")
	// one with a matching RECORD stays
	writeFile(t, root, sp+"idna/__init__.py", "x = 1\n")
	writeFile(t, root, sp+"idna-3.4.dist-info/METADATA", "Name: idna\nVersion: 3.4\n")
	writeFile(t, root, sp+"idna-3.4.dist-info/RECORD", recordLine("idna/__init__.py", "x = 1\n")+"idna-3.4.dist-info/METADATA,,\n")

	got := pythonPackages(filepath.Join(root, sp))
	slices.Sort(got)
	if strings.Join(got, " ") != "pkg:pypi/idna@3.4 pkg:pypi/six@1.16.0 pkg:pypi/wheel@0.41.2" {
		t.Errorf("packages %v", got)
	}
	h := newHostReader(root, "linux")
	_, stale := h.pythonFound(filepath.Join(root, sp), "env")
	if len(stale) != 4 || !strings.Contains(stale[0].Reason, "leftover metadata") {
		t.Errorf("leftovers %+v", stale)
	}
}

// TestPythonOwnedByFormula reads a site-packages directory once by its real path, and counts a distribution whose
// metadata Homebrew linked in from another formula's keg at that formula.
func TestPythonOwnedByFormula(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	env := "opt/homebrew/lib/python3.10/site-packages/"
	writeFile(t, root, env+"pip-23.0.dist-info/METADATA", "Name: pip\nVersion: 23.0\n")
	certifi := "opt/homebrew/Cellar/certifi/2023.7.22_1/lib/python3.10/site-packages/certifi-2023.7.22.dist-info/METADATA"
	writeFile(t, root, certifi, "Name: certifi\nVersion: 2023.7.22\n")
	symlink(t, filepath.Join(root, certifi), filepath.Join(root, env+"certifi-2023.7.22.dist-info/METADATA"))
	// the interpreter's keg links its site-packages to the prefix's
	writeFile(t, root, "opt/homebrew/Cellar/python@3.10/3.10.11/bin/python3.10", "")
	symlink(t, filepath.Join(root, "opt/homebrew/lib/python3.10/site-packages"),
		filepath.Join(root, "opt/homebrew/Cellar/python@3.10/3.10.11/Frameworks/Python.framework/Versions/3.10/lib/python3.10/site-packages"))

	h := newHostReader(root, "darwin")
	h.languagePackages()
	h.homebrew()
	for entry, want := range map[string]string{
		"pkg:pypi/pip@23.0":          "/opt/homebrew (python3.10)",
		"pkg:pypi/certifi@2023.7.22": "certifi (formula)",
	} {
		if got := strings.Join(h.inv.FoundIn[entry], ","); got != want {
			t.Errorf("%s found in %q, want %q", entry, got, want)
		}
	}
}

// TestHostAppBundleExecutables reads the Go executables inside an application bundle (a CLI plugin with no execute
// bit too) and counts them at the bundle, named by the application; a link to one from Docker's plugin folder is
// the same file. A backup copy in a tool folder is not read.
func TestHostAppBundleExecutables(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	writeFile(t, root, "Applications/Docker.app/Contents/Info.plist", namedPlist("com.example.docker", "4.92.0", "Docker Desktop"))
	plugin := "Applications/Docker.app/Contents/Resources/cli-plugins/docker-x"
	copyTestBinary(t, root, plugin)
	if err := os.Chmod(filepath.Join(root, plugin), 0o644); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(root, plugin), filepath.Join(root, "Users/sam/.docker/cli-plugins/docker-x"))
	copyTestBinary(t, root, "Users/sam/.jarvis/bin/tool.bak-20261107")

	h := newHostReader(root, "darwin")
	h.binaries()
	h.applications()
	if got := h.inv.FoundIn[goStdlib()]; len(got) != 1 || got[0] != "Docker.app" {
		t.Fatalf("stdlib found in %v", got)
	}
	if h.inv.OwnerApps["Docker.app"] != "Docker Desktop" || h.inv.Fixes["Docker.app"].Note != "update Docker" {
		t.Errorf("owner %q fix %+v", h.inv.OwnerApps["Docker.app"], h.inv.Fixes["Docker.app"])
	}
	if h.backups != 1 || !slices.ContainsFunc(h.inv.NotRead, func(s string) bool { return strings.Contains(s, "backup cop") }) {
		t.Errorf("backups %d, not read %q", h.backups, h.inv.NotRead)
	}
	if len(h.inv.GoPackages[goStdlib()]) == 0 {
		t.Error("no Go packages recorded")
	}
	raw, err := h.inv.CycloneDX(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"name": "vulnx:owner_app"`, `"value": "Docker Desktop"`, `\"owner_app\":\"Docker Desktop\"`,
		`"name": "vulnx:go_packages"`, `"name": "vulnx:host_os"`, `"value": "darwin"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("SBOM misses %s", want)
		}
	}
}

// TestGoToolchainPlace keeps a Go toolchain installed from go.dev apart from Homebrew's: its own place and update.
func TestGoToolchainPlace(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	writeFile(t, root, "usr/local/go/VERSION", "go1.23.4\ntime 2024-12-03\n")
	copyTestBinary(t, root, "usr/local/go/bin/gofmt")
	h := newHostReader(root, "darwin")
	var b binaryModules
	h.readExecutable("gofmt", filepath.Join(root, "usr/local/go/bin/gofmt"), &b, false)
	if len(b.goEntries) == 0 || b.goEntries[0].in != "/usr/local/go" || !strings.Contains(h.inv.Fixes["/usr/local/go"].Note, "go.dev") {
		t.Errorf("%+v %+v", b.goEntries, h.inv.Fixes)
	}
}

// TestHomebrewNpm counts npm in a Homebrew prefix at the node formula it came with.
func TestHomebrewNpm(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	writeFile(t, root, "opt/homebrew/lib/node_modules/npm/package.json", `{"name":"npm","version":"10.2.0"}`)
	writeFile(t, root, "opt/homebrew/lib/node_modules/npm/node_modules/undici/package.json", `{"name":"undici","version":"6.0.0"}`)
	writeFile(t, root, "opt/homebrew/Cellar/node/21.0.0/bin/node", "")
	symlink(t, "../Cellar/node/21.0.0", filepath.Join(root, "opt/homebrew/opt/node"))
	h := newHostReader(root, "darwin")
	got := h.nodeFound(filepath.Join(root, "opt/homebrew/lib/node_modules"))
	if len(got) != 2 || got[1].in != "node (formula)" || h.inv.Fixes["node (formula)"].Line() != "brew upgrade node" {
		t.Errorf("%+v %+v", got, h.inv.Fixes)
	}
}

// TestSymbolPackage reads the import path of the function table's names.
func TestSymbolPackage(t *testing.T) {
	for in, want := range map[string]string{
		"net/http.(*Client).Do":                        "net/http",
		"gopkg.in/yaml%2ev3.Unmarshal":                 "gopkg.in/yaml.v3",
		"slices.SortFunc[go.shape.string]":             "slices",
		"github.com/a/b.F[go.shape.*github.com/c/d.T]": "github.com/a/b",
		"type:.eq.[2]interface {}":                     "",
		"go:buildid":                                   "",
		"main.main":                                    "",
		"runtime.text":                                 "runtime",
	} {
		if got := symbolPackage(in); got != want {
			t.Errorf("symbolPackage(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestGoPackagesOfSelf reads this test binary's packages per entry: the standard library's under stdlib.
func TestGoPackagesOfSelf(t *testing.T) {
	skipOnWindows(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	got := goPackagesFile(self)
	std := got[goStdlib()]
	for _, p := range []string{"testing", "encoding/json", "net/url"} {
		if !slices.Contains(std, p) {
			t.Errorf("stdlib misses %s (%d packages)", p, len(std))
		}
	}
	for e, pkgs := range got {
		for _, p := range pkgs {
			if strings.Contains(p, "vulnx") {
				t.Errorf("main module package %s sent under %s", p, e)
			}
		}
	}
}

// TestGoPackagesUnknown sends no list for an entry one of whose executables could not be read.
func TestGoPackagesUnknown(t *testing.T) {
	inv := HostInventory{Entries: []string{"pkg:golang/x.org/m@v1.0.0", "pkg:golang/x.org/n@v1.0.0"}}
	inv.addGoPackages([]string{"pkg:golang/x.org/m@v1.0.0", "pkg:golang/x.org/n@v1.0.0"},
		map[string][]string{"pkg:golang/x.org/m@v1.0.0": {"x.org/m/a"}, "pkg:golang/x.org/n@v1.0.0": {"x.org/n"}})
	inv.addGoPackages([]string{"pkg:golang/x.org/m@v1.0.0"}, nil)
	raw, err := inv.CycloneDX(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			BOMRef     string `json:"bom-ref"`
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lists := map[string]string{}
	for _, c := range doc.Components {
		for _, p := range c.Properties {
			if p.Name == "vulnx:go_packages" {
				lists[c.BOMRef] = p.Value
			}
		}
	}
	if len(lists) != 1 || lists["pkg:golang/x.org/n@v1.0.0"] != `["x.org/n"]` {
		t.Errorf("%v", lists)
	}
}

// TestRuntimeBundlePlace counts an executable only the runtime read, inside an application bundle, at the bundle.
func TestRuntimeBundlePlace(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "Applications/Neo Local.app/Contents/Resources/runtime/neo-proxy")
	runtimeInventoryFile(t, exe)
	inv := HostInventory{Runtime: &HostRuntime{Status: "partial", Processes: []HostProcess{runtimeInventoryProcess(t, 1, exe)}}}
	inv.enrichRuntimeInventory(context.Background(), func(*os.File) runtimeModules {
		return runtimeModules{entries: []string{"pkg:golang/x.org/m@v1.0.0"}, goBinary: true, packages: map[string][]string{"pkg:golang/x.org/m@v1.0.0": {"x.org/m"}}}
	})
	if got := inv.FoundIn["pkg:golang/x.org/m@v1.0.0"]; len(got) != 1 || got[0] != "Neo Local.app" || inv.OwnerApps["Neo Local.app"] != "Neo Local" {
		t.Fatalf("found in %v, owners %v", got, inv.OwnerApps)
	}
	if !slices.Equal(inv.GoPackages["pkg:golang/x.org/m@v1.0.0"], []string{"x.org/m"}) {
		t.Errorf("packages %v", inv.GoPackages)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if inv.Paths["Neo Local.app"] != filepath.Join(root, "Applications/Neo Local.app") {
		t.Errorf("path %q", inv.Paths["Neo Local.app"])
	}
}
