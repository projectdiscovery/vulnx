//go:build !windows

package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestHostPackageDatabaseFIFO says a dpkg status file that is a FIFO could not be read, not that there is none.
func TestHostPackageDatabaseFIFO(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
	if err := os.MkdirAll(filepath.Join(root, "var/lib/dpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "var/lib/dpkg/status"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := Host(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if notRead := strings.Join(inv.NotRead, "\n"); !strings.Contains(notRead, "could not be read") {
		t.Errorf("%s", notRead)
	}
}
