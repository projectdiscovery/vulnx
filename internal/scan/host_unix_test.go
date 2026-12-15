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

// TestHostUntrustedFiles reads no package database that is not a regular file: a symlink to /dev/zero or a FIFO
// would never end or block. Each database is in a root of its own, as the first one found ends the search.
func TestHostUntrustedFiles(t *testing.T) {
	for _, tc := range []struct{ name, db, want string }{
		{"dpkg", "var/lib/dpkg/status", "dpkg's status file"},
		{"apk", "lib/apk/db/installed", "apk's installed database"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=12\n")
			db := filepath.Join(root, tc.db)
			if err := os.MkdirAll(filepath.Dir(db), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.name == "dpkg" {
				if err := os.Symlink("/dev/zero", db); err != nil {
					t.Fatal(err)
				}
			} else if err := syscall.Mkfifo(db, 0o600); err != nil {
				t.Fatal(err)
			}
			inv, err := Host(context.Background(), root)
			if err != nil || len(inv.Entries) != 0 || inv.Source != "" {
				t.Errorf("%v: %q from %q", err, inv.Entries, inv.Source)
			}
			if !strings.Contains(strings.Join(inv.NotRead, "\n"), tc.want) {
				t.Errorf("not read %q", inv.NotRead)
			}
		})
	}
}
