//go:build !windows

package fsread

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadCapped(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.json")
	if err := os.WriteFile(file, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := ReadFile(file, 5); err != nil || string(raw) != "12345" {
		t.Fatalf("%q %v", raw, err)
	}
	if _, err := ReadFile(file, 4); err == nil {
		t.Error("a file over its cap was read")
	}
	if _, err := ReadFile(dir, 1<<20); !errors.Is(err, errNotRegular) {
		t.Errorf("a directory: %v", err)
	}
	zero := filepath.Join(dir, "zero")
	if err := os.Symlink("/dev/zero", zero); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(zero, 1<<20); !errors.Is(err, errNotRegular) {
		t.Errorf("a symlink to /dev/zero: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(fifo, 1<<20); !errors.Is(err, errNotRegular) { // returns at once: nothing writes to it
		t.Errorf("a FIFO: %v", err)
	}
}
