package scan

import (
	"os/exec"
	"slices"
	"testing"
)

// git runs git in dir for a test, which is skipped without git.
func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// TestFolderTrackedFiles: git ignores no file it tracks, so a committed lockfile an ignore rule matches (or one in
// an ignored directory) is read; what is not tracked in an ignored directory stays left out.
func TestFolderTrackedFiles(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	root := writeTree(t, map[string]string{
		".gitignore":                   "*.lock\nbuild\n",
		"Cargo.lock":                   "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
		"build/requirements.txt":       "flask==2.3.3\n",
		"build/other/requirements.txt": "django==3.2.0\n",
		"web/yarn.lock":                "minimist@^1.2.0:\n  version \"1.2.0\"\n",
	})
	git(t, root, "init", "-q")
	git(t, root, "add", "-f", "Cargo.lock", "build/requirements.txt", ".gitignore")
	git(t, root, "commit", "-q", "-m", "x")
	for _, version := range []string{"2", "3", "4"} {
		git(t, root, "update-index", "--index-version", version)
		inv, err := Folder(t.Context(), root, FolderOptions{})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(inv.Entries)
		if want := []string{"pkg:cargo/serde@1.0.0", "pkg:pypi/flask@2.3.3"}; !slices.Equal(inv.Entries, want) {
			t.Errorf("index version %s: entries %q, want %q", version, inv.Entries, want)
		}
		if inv.Skipped == nil || inv.Skipped.Ignored != 2 {
			t.Errorf("index version %s: skipped %+v", version, inv.Skipped)
		}
	}
}
