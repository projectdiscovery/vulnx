package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func copyRPMDB(t *testing.T, root, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "rpmdb", "rpmdb.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, rel, string(raw))
	return raw
}

// TestHostRPMSQLite reads an RPM root's SQLite database without rpm: a small-paged file whose rows spill onto
// overflow pages under interior pages, read through var/lib/rpm's link to usr/lib/sysimage/rpm.
func TestHostRPMSQLite(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "ID=rhel\nVERSION_ID=9.4\n")
	copyRPMDB(t, root, "usr/lib/sysimage/rpm/rpmdb.sqlite")
	symlink(t, "../../usr/lib/sysimage/rpm", filepath.Join(root, "var/lib/rpm"))
	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Source != "rpm" || len(inv.Entries) != 42 {
		t.Fatalf("%s %d %v %q", inv.Source, len(inv.Entries), inv.Entries, inv.NotRead)
	}
	for _, want := range []string{
		"pkg:rpm/redhat/bash@5.1.8-9.el9?arch=aarch64&distro=rhel-9&upstream=bash-5.1.8-9.el9.src.rpm",
		"pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rhel-9&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm",
		"pkg:rpm/redhat/pad39@1.39-1.el9?arch=noarch&distro=rhel-9&upstream=pad-1.src.rpm",
	} {
		if !slices.Contains(inv.Entries, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, e := range inv.Entries {
		if strings.Contains(e, "gpg-pubkey") {
			t.Errorf("a signing key read as a package: %s", e)
		}
	}
}

// TestHostRPMNeedsProgram says that rpm is needed when an RPM database only rpm reads (Berkeley DB) is there and
// no rpm is installed.
func TestHostRPMNeedsProgram(t *testing.T) {
	saved := rpmProgram
	t.Cleanup(func() { rpmProgram = saved })
	rpmProgram = func() string { return "" }
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "ID=rhel\nVERSION_ID=8.10\n")
	writeFile(t, root, "var/lib/rpm/Packages", "\x00\x06\x15\x61")
	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(inv.NotRead, "\n"), "needs the rpm program") {
		t.Errorf("%q", inv.NotRead)
	}
}

// TestRPMSQLiteDamaged reads a cut or altered database as an error, never a panic or a hang.
func TestRPMSQLiteDamaged(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "rpmdb", "rpmdb.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	try := func(data []byte) {
		p := filepath.Join(dir, "db")
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		_, _ = rpmSQLitePackages(rootFS{}, p)
	}
	for _, n := range []int{0, 50, 100, 512, 1000, 4096, len(raw) / 2, len(raw) - 1} {
		try(raw[:n])
	}
	for i := 0; i < len(raw); i += 97 {
		bad := slices.Clone(raw)
		bad[i] ^= 0xff
		try(bad)
	}
	if _, err := rpmHeaderPackage([]byte{0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff}); err == nil {
		t.Error("a header whose store overruns it")
	}
}
