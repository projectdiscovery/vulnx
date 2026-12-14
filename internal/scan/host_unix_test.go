//go:build !windows

package scan

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestHostUntrustedFiles reads no package database or os-release that is not a regular file: a symlink to
// /dev/zero or a FIFO would never end or block.
func TestHostUntrustedFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
	if err := os.MkdirAll(filepath.Join(root, "var/lib/dpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(root, "var/lib/dpkg/status")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "lib/apk/db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "lib/apk/db/installed"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := Host(context.Background(), root)
	if err != nil || len(inv.Entries) != 0 || inv.Source != "" {
		t.Errorf("%v: %q from %q", err, inv.Entries, inv.Source)
	}
}
