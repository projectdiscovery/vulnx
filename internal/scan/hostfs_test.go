package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestHostRootLinksStayInside reads a mounted root whose links point out of it, by absolute and by climbing
// relative targets: nothing outside the root is read or named, and an absolute link inside the image finds the
// image's own file (an image's /usr/local/bin/tool -> /opt/tool/bin/tool).
func TestHostRootLinksStayInside(t *testing.T) {
	skipOnWindows(t)
	outside, root := t.TempDir(), t.TempDir()
	writeFile(t, outside, "os-release", "ID=evil\nVERSION_ID=1\n")
	writeFile(t, outside, "status", "Package: outsidepkg\nStatus: install ok installed\nVersion: 1.0\n\n")
	writeFile(t, outside, "node_modules/outsidenpm/package.json", `{"name":"outsidenpm","version":"9.9.9"}`)
	writeFile(t, outside, "site/outsidepy-7.7.7.dist-info/METADATA", "Name: outsidepy\nVersion: 7.7.7\n")
	writeFile(t, outside, "home/.local/lib/python3.12/site-packages/homepy-1.0.dist-info/METADATA", "Name: homepy\nVersion: 1.0\n")
	writeFile(t, outside, "home/.cursor/mcp.json", `{"mcpServers":{"x":{"command":"npx","args":["-y","outside-mcp@1.0.0"]}}}`)
	copyTestBinary(t, outside, "bin/gh")

	writeFile(t, root, "usr/lib/os-release", "ID=debian\nVERSION_ID=12\n")
	symlink(t, filepath.Join(outside, "os-release"), filepath.Join(root, "etc/os-release"))
	symlink(t, filepath.Join(outside, "status"), filepath.Join(root, "var/lib/dpkg/status"))
	symlink(t, strings.Repeat("../", 40)+strings.TrimPrefix(filepath.Join(outside, "node_modules"), "/"),
		filepath.Join(root, "usr/local/lib/node_modules"))
	symlink(t, filepath.Join(outside, "site"), filepath.Join(root, "usr/local/lib/python3.12/site-packages"))
	symlink(t, filepath.Join(outside, "home"), filepath.Join(root, "home/bob"))
	symlink(t, filepath.Join(outside, "bin/gh"), filepath.Join(root, "usr/local/bin/gh"))
	// the image's own absolute link
	copyTestBinary(t, root, "opt/tool/bin/tool")
	symlink(t, "/opt/tool/bin/tool", filepath.Join(root, "usr/local/bin/tool"))

	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if inv.OS != "debian 12" {
		t.Errorf("os %q: read from outside the root", inv.OS)
	}
	for _, e := range inv.Entries {
		for _, leak := range []string{"outside", "homepy"} {
			if strings.Contains(e, leak) {
				t.Errorf("entry %s read from outside the root", e)
			}
		}
	}
	if got := inv.FoundIn[goStdlib()]; !slices.Equal(got, []string{"tool"}) {
		t.Errorf("stdlib found in %v, want the image's tool only", got)
	}
	if inv.Paths["tool"] != "/opt/tool/bin/tool" {
		t.Errorf("tool at %q", inv.Paths["tool"])
	}
	for label, p := range inv.Paths {
		if strings.Contains(p, outside) || strings.Contains(p, "/bin/gh") {
			t.Errorf("%s names %s", label, p)
		}
	}
}

// TestResolveUnder resolves links the way the root's own machine would: an absolute target from the root, ..
// stopping at it, a loop an error; within a directory a link out of it is refused.
func TestResolveUnder(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	writeFile(t, root, "etc/real", "x")
	symlink(t, "/etc/real", filepath.Join(root, "a/abs"))
	symlink(t, "../../../../../../etc/real", filepath.Join(root, "a/b/up"))
	symlink(t, "loop2", filepath.Join(root, "loop1"))
	symlink(t, "loop1", filepath.Join(root, "loop2"))
	symlink(t, "/etc", filepath.Join(root, "etcdir"))
	for rel, want := range map[string]string{"a/abs": "etc/real", "a/b/up": "etc/real", "etcdir/real": "etc/real", "../../etc/real": "etc/real"} {
		got, err := resolveUnder(root, rel, true)
		if err != nil || got != filepath.Join(root, want) {
			t.Errorf("%s: %s %v", rel, got, err)
		}
	}
	if _, err := resolveUnder(root, "loop1", true); err == nil {
		t.Error("a loop resolved")
	}
	if _, err := resolveUnder(root, "a/missing", true); !os.IsNotExist(err) {
		t.Errorf("missing: %v", err)
	}
	if _, err := resolveUnder(filepath.Join(root, "a"), "abs", false); err == nil {
		t.Error("within a directory, an absolute link out of it resolved")
	}
	if _, err := resolveUnder(filepath.Join(root, "a"), "b/up", false); err == nil {
		t.Error("within a directory, .. out of it resolved")
	}
	fs := chrootFS(root, root)
	if got := fs.glob(filepath.Join(root, "etcdir/*")); len(got) != 1 || got[0] != filepath.Join(root, "etcdir/real") {
		t.Errorf("glob %v", got)
	}
}

// TestFolderPackagesStayInside reads a node_modules and a site-packages directory (as a folder scan does) without
// following a link out of them.
func TestFolderPackagesStayInside(t *testing.T) {
	skipOnWindows(t)
	outside, dir := t.TempDir(), t.TempDir()
	writeFile(t, outside, "pkg/package.json", `{"name":"outside-secret-pkg","version":"9.9.9"}`)
	writeFile(t, outside, "dist/METADATA", "Name: outside-dist\nVersion: 7.7.7\n")
	writeFile(t, outside, "meta", "Name: outside-meta\nVersion: 7.7.8\n")

	nm := filepath.Join(dir, "node_modules")
	writeFile(t, nm, "ok/package.json", `{"name":"ok","version":"1.0.0"}`)
	symlink(t, filepath.Join(outside, "pkg/package.json"), filepath.Join(nm, "leak/package.json"))
	symlink(t, "../../../"+strings.Repeat("../", 20)+strings.TrimPrefix(filepath.Join(outside, "pkg/package.json"), "/"),
		filepath.Join(nm, "leak2/package.json"))
	if got := nodePackages(nm, 0); !slices.Equal(got, []string{"pkg:npm/ok@1.0.0"}) {
		t.Errorf("node_modules: %v", got)
	}

	sp := filepath.Join(dir, "site-packages")
	writeFile(t, sp, "ok-1.0.dist-info/METADATA", "Name: ok\nVersion: 1.0\n")
	symlink(t, filepath.Join(outside, "dist"), filepath.Join(sp, "outside_dist-7.7.7.dist-info"))
	symlink(t, filepath.Join(outside, "meta"), filepath.Join(sp, "outside_meta-7.7.8.dist-info/METADATA"))
	if got := pythonPackages(sp); !slices.Equal(got, []string{"pkg:pypi/ok@1.0"}) {
		t.Errorf("site-packages: %v", got)
	}
}

// TestHostScratchRoot reads a root with no os-release (an image built FROM scratch): no OS packages and a line
// saying so, and its Go binary still read.
func TestHostScratchRoot(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	copyTestBinary(t, root, "usr/local/bin/app")
	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(inv.Entries, goStdlib()) {
		t.Errorf("the Go binary was not read: %v", inv.Entries)
	}
	if !slices.ContainsFunc(inv.NotRead, func(s string) bool { return strings.Contains(s, "no os-release") }) {
		t.Errorf("not read %q", inv.NotRead)
	}
}

// TestHostDistroless reads dpkg's status.d, one file per package and no Status line, leaving its md5sums out.
func TestHostDistroless(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
	writeFile(t, root, "var/lib/dpkg/status.d/base-files", "Package: base-files\nVersion: 12.4+deb12u5\nArchitecture: amd64\n")
	writeFile(t, root, "var/lib/dpkg/status.d/base-files.md5sums", "d41d8cd98f00b204e9800998ecf8427e  etc/issue\n")
	writeFile(t, root, "var/lib/dpkg/status.d/tzdata", "Package: tzdata\nVersion: 2024a-0+deb12u1\nArchitecture: all\n")
	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pkg:deb/debian/base-files@12.4%2Bdeb12u5?arch=amd64&distro=debian-12",
		"pkg:deb/debian/tzdata@2024a-0%2Bdeb12u1?arch=all&distro=debian-12"}
	if !slices.Equal(inv.Entries, want) || inv.Source != "dpkg" {
		t.Errorf("%s %v", inv.Source, inv.Entries)
	}
}

// TestHostPurlNames escapes names read from disk: a / or ? in one stays in the name, and apk's architecture is a
// qualifier as dpkg's and rpm's are.
func TestHostPurlNames(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
	writeFile(t, root, "var/lib/dpkg/status", "Package: a/b?c=d\nStatus: install ok installed\nVersion: 1.0\n\n")
	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Entries) != 1 || inv.Entries[0] != "pkg:deb/debian/a%2Fb%3Fc=d@1.0?distro=debian-12" {
		t.Errorf("deb %v", inv.Entries)
	}
	if ns, name, _ := purlParts(inv.Entries[0]); ns != "debian" || name != "a/b?c=d" {
		t.Errorf("parts %s %s", ns, name)
	}
	apk := t.TempDir()
	writeFile(t, apk, "etc/os-release", "ID=alpine\nVERSION_ID=3.20.1\n")
	writeFile(t, apk, "lib/apk/db/installed", "P:x/y\nV:1.0-r0\nA:x86_64\n\n")
	if inv, err := Host(context.Background(), apk); err != nil || !slices.Equal(inv.Entries, []string{"pkg:apk/alpine/x%2Fy@1.0-r0?arch=x86_64&distro=alpine-3.20"}) {
		t.Errorf("apk %v %v", inv.Entries, err)
	}
	if got := (pyDist{name: "a/b", version: "1.0"}).entry(); got != "pkg:pypi/a%2Fb@1.0" {
		t.Errorf("pypi %s", got)
	}
	writeRustBinary(t, root, "bin/tool", `{"packages":[{"name":"x/y?z","version":"1.0.0","source":"crates.io"}]}`)
	if got, _ := rustCrates(filepath.Join(root, "bin/tool")); !slices.Equal(got, []string{"pkg:cargo/x%2Fy%3Fz@1.0.0"}) {
		t.Errorf("cargo %v", got)
	}
}

// TestHostPackageDatabaseUnreadable says a database that is there and cannot be read (a directory, a link loop,
// an empty file) could not be read, not that there is none.
func TestHostPackageDatabaseUnreadable(t *testing.T) {
	skipOnWindows(t)
	for name, setup := range map[string]func(root string){
		"directory": func(root string) {
			if err := os.MkdirAll(filepath.Join(root, "var/lib/dpkg/status"), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"loop": func(root string) {
			symlink(t, "status", filepath.Join(root, "var/lib/dpkg/status"))
		},
		"empty dpkg": func(root string) { writeFile(t, root, "var/lib/dpkg/status", "") },
		"empty apk":  func(root string) { writeFile(t, root, "lib/apk/db/installed", "\n") },
	} {
		root := t.TempDir()
		writeFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
		setup(root)
		inv, err := Host(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		notRead := strings.Join(inv.NotRead, "\n")
		if strings.Contains(notRead, "no dpkg, apk or rpm") || !strings.Contains(notRead, "could not be read") && !strings.Contains(notRead, "is empty") {
			t.Errorf("%s: %s", name, notRead)
		}
	}
}

// TestHostOSReleaseForms reads os-release as systemd does: comments, blanks around =, export, quotes, CRLF, and the
// first ID winning.
func TestHostOSReleaseForms(t *testing.T) {
	for in, want := range map[string]string{
		"ID=debian\nVERSION_ID=12\n":                   "debian 12",
		"ID=\"debian\" # comment\nVERSION_ID=\"12\" ":  "debian 12",
		"ID = debian\nVERSION_ID = 12\n":               "debian 12",
		"export ID=debian\nexport VERSION_ID=12\n":     "debian 12",
		"ID=ubuntu\nVERSION_ID=\"22.04\"\nID=debian\n": "ubuntu 22.04",
		"# ID=evil\nID='rhel'\nVERSION_ID='9.4'\n":     "rhel 9.4",
		"ID=Debian\r\nVERSION_ID=12\r\n":               "debian 12",
		"ID=debian\t#x\nVERSION_ID=\"1\"'2'\n":         "debian 12",
	} {
		root := t.TempDir()
		writeFile(t, root, "etc/os-release", in)
		inv, err := Host(context.Background(), root)
		if err != nil || inv.OS != want {
			t.Errorf("%q: %q %v, want %q", in, inv.OS, err, want)
		}
	}
}
