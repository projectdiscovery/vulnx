package scan

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestSafelyTurnsAPanicIntoAnError(t *testing.T) {
	if err := safely(func() {}); err != nil {
		t.Fatalf("no panic: err = %v", err)
	}
	err := safely(func() {
		var m map[string]int
		m["x"]++ //nolint:staticcheck // the runtime panic is what this test needs
	})
	if err == nil || !strings.Contains(err.Error(), "assignment to entry in nil map") {
		t.Fatalf("err = %v, want the panic's message", err)
	}
}

// TestFolderSurvivesAMalformedYarnLock: an indented line before any entry once crashed the whole scan; now the
// lockfile reads as empty and the rest of the folder is still read.
func TestFolderSurvivesAMalformedYarnLock(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"web/yarn.lock":         "  dependencies:\n    foo \"1\"\n",
		"z-py/requirements.txt": "django==3.2.0\n", // walked after web/yarn.lock
	})
	inv, err := Folder(context.Background(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(inv.Entries, "pkg:pypi/django@3.2.0") {
		t.Errorf("entries = %v, want django read beside the malformed yarn.lock", inv.Entries)
	}
}

func TestYarnLockIndentedLineFirst(t *testing.T) {
	r, err := parseYarnLock([]byte("  dependencies:\n    foo \"1\"\n\nlodash@^4:\n  version \"4.17.21\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"pkg:npm/lodash@4.17.21"}; !slices.Equal(r.entries, want) {
		t.Errorf("entries = %v, want %v", r.entries, want)
	}
}
