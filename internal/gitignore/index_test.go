package gitignore

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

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

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func realTempDir(t *testing.T) string {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestTrackedNotIgnored: a file the index tracks is never ignored, in each index version and in a worktree (whose
// index is in its own git directory), and an excluded directory holding one is entered for it alone.
func TestTrackedNotIgnored(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	root := realTempDir(t)
	write(t, root, map[string]string{".gitignore": "*.lock\nbuild\n", "Cargo.lock": "", "a/b/Cargo.lock": "",
		"build/requirements.txt": "", "build/other.txt": "", "build/sub/x.txt": "", "untracked.lock": ""})
	git(t, root, "init", "-q")
	git(t, root, "add", "-f", ".gitignore", "Cargo.lock", "a/b/Cargo.lock", "build/requirements.txt")
	git(t, root, "commit", "-q", "-m", "x")
	check := func(name, top string) {
		t.Helper()
		g := New(top)
		g.Load(top) // as the walk does on entering it
		for _, c := range []struct {
			path  string
			isDir bool
			want  bool
		}{
			{"Cargo.lock", false, false},
			{"a/b/Cargo.lock", false, false},
			{"untracked.lock", false, true},
			{"build", true, false}, // entered for build/requirements.txt
			{"build/requirements.txt", false, false},
			{"build/other.txt", false, true},
			{"build/sub", true, true},
		} {
			if got := g.Ignored(filepath.Join(top, c.path), c.isDir); got != c.want {
				t.Errorf("%s: %s ignored %v, want %v", name, c.path, got, c.want)
			}
		}
	}
	for _, v := range []string{"2", "3", "4"} {
		git(t, root, "update-index", "--index-version", v)
		check("index version "+v, root)
	}
	wt := filepath.Join(realTempDir(t), "wt")
	git(t, root, "worktree", "add", "-q", wt)
	write(t, wt, map[string]string{"build/other.txt": "", "untracked.lock": ""})
	check("worktree", wt)
}

// TestNoIndex: outside a repository, or with an index that cannot be read, the rules alone decide.
func TestNoIndex(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	root := realTempDir(t)
	write(t, root, map[string]string{".gitignore": "*.lock\n", "Cargo.lock": "", ".git/index": "DIRC\x00\x00\x00\x09garbage"})
	g := New(root)
	g.Load(root)
	if !g.Ignored(filepath.Join(root, "Cargo.lock"), false) {
		t.Error("a malformed index: Cargo.lock not ignored")
	}
}

// TestIgnoreCase: with core.ignorecase, as git sets on a case-insensitive file system, patterns match any case;
// without it, only their own.
func TestIgnoreCase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("paths")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, c := range []struct {
		config string
		want   bool
	}{
		{"[core]\n\tignorecase = true\n", true},
		{"[core]\n\tignoreCase = false\n", false},
		{"[core]\n\tbare = false\n", false},
		{"[core]\n\tignorecase\n", true},
		{"[core]\n\tignorecase = true\n[core]\n\tignorecase = false\n", false}, // the last setting wins
		{"[core]\n\tignorecase = false\n\tignorecase = yes\n", true},
	} {
		root := realTempDir(t)
		write(t, root, map[string]string{".gitignore": "node_modules/\n", ".git/config": c.config})
		g := New(root)
		g.Load(root)
		if got := g.Ignored(filepath.Join(root, "Node_Modules"), true); got != c.want {
			t.Errorf("%q: Node_Modules ignored %v, want %v", c.config, got, c.want)
		}
	}
}

// TestTrackedIgnoreCase: with core.ignorecase, a file the index tracks in one case is tracked in any other, as git
// looks it up on a case-insensitive file system.
func TestTrackedIgnoreCase(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	root := realTempDir(t)
	write(t, root, map[string]string{".gitignore": "*.lock\n", "Vendor/x.lock": ""})
	git(t, root, "init", "-q")
	git(t, root, "config", "core.ignorecase", "true")
	git(t, root, "add", "-f", ".gitignore", "Vendor/x.lock")
	g := New(root)
	g.Load(root)
	if g.Ignored(filepath.Join(root, "vendor", "x.lock"), false) {
		t.Error("vendor/x.lock, tracked as Vendor/x.lock, ignored")
	}
	if !g.Ignored(filepath.Join(root, "vendor", "y.lock"), false) {
		t.Error("vendor/y.lock, untracked, not ignored")
	}
}
