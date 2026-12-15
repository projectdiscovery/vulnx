package gitignore

import (
	"testing"
)

// TestIgnorePatterns matches gitignore patterns as git does: a name at any depth, a slash anchoring, a trailing
// slash for directories only, ** across directories, classes, escapes and a later negation winning.
func TestIgnorePatterns(t *testing.T) {
	f := parseIgnore("/r", []byte(`# comment
*.log
!keep.log
build/
/only-root.txt
docs/**/*.md
**/tmp
a/**
file[0-9].txt
\#hash
`+"trailing\\ \n"), false)
	for _, c := range []struct {
		path  string
		dir   bool
		want  bool
		match bool
	}{
		{"x.log", false, true, true},
		{"deep/dir/x.log", false, true, true},
		{"keep.log", false, false, true},
		{"build", true, true, true},
		{"build", false, false, false}, // a file named build: the pattern is for directories
		{"src/build", true, true, true},
		{"only-root.txt", false, true, true},
		{"sub/only-root.txt", false, false, false},
		{"docs/x.md", false, true, true},
		{"docs/a/b/x.md", false, true, true},
		{"other/docs/x.md", false, false, false},
		{"tmp", true, true, true},
		{"x/y/tmp", false, true, true},
		{"a/b/c", false, true, true},
		{"a", true, false, false}, // a/** is what is inside a, not a
		{"file7.txt", false, true, true},
		{"filex.txt", false, false, false},
		{"#hash", false, true, true},
		{"trailing ", false, true, true},
	} {
		m, excluded := f.match("/r/"+c.path, c.dir)
		if m != c.match || excluded != c.want {
			t.Errorf("%s (dir %v): matched %v excluded %v, want %v %v", c.path, c.dir, m, excluded, c.match, c.want)
		}
	}
}

// TestIgnoreCRLF reads an ignore file with Windows line endings as the same patterns.
func TestIgnoreCRLF(t *testing.T) {
	f := parseIgnore("/r", []byte("*.log\r\n!keep.log\r\nbuild/\r\n"), false)
	for path, want := range map[string]bool{"a.log": true, "keep.log": false, "build": true} {
		if _, excluded := f.match("/r/"+path, path == "build"); excluded != want {
			t.Errorf("%s: %v", path, excluded)
		}
	}
}
