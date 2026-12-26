// Package gitignore applies git's ignore rules, for a folder scan: what a repository ignores (build output,
// installed dependencies, local files) is not part of the project and is skipped unless --no-ignore. The rules are
// read as git reads them: the global excludes file, the repository's info/exclude, then each .gitignore from the
// top down, a later match winning, and a pattern's slashes anchoring it to its file's directory.
package gitignore

import (
	"bufio"
	"bytes"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// ignorePattern is one line of an ignore file.
type ignorePattern struct {
	re      *regexp.Regexp // matched against the path relative to the file's directory
	negate  bool           // !pattern: re-includes what an earlier pattern excluded
	dirOnly bool           // pattern/: matches directories only
}

// ignoreFile is an ignore file's patterns and the directory they are relative to (an absolute, slashed path).
type ignoreFile struct {
	base     string
	patterns []ignorePattern
}

// parseIgnore reads an ignore file whose patterns are relative to base; foldCase matches them ignoring case, as git
// does with core.ignorecase.
func parseIgnore(base string, raw []byte, foldCase bool) ignoreFile {
	f := ignoreFile{base: filepath.ToSlash(base)}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		// trailing spaces are dropped unless escaped
		for strings.HasSuffix(line, " ") && !strings.HasSuffix(line, `\ `) {
			line = line[:len(line)-1]
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var p ignorePattern
		if strings.HasPrefix(line, "!") {
			p.negate, line = true, line[1:]
		} else if strings.HasPrefix(line, `\!`) || strings.HasPrefix(line, `\#`) {
			line = line[1:]
		}
		if strings.HasSuffix(line, "/") {
			p.dirOnly, line = true, strings.TrimRight(line, "/")
		}
		if line == "" {
			continue
		}
		// a slash before the end anchors the pattern to the file's directory; otherwise it matches at any depth
		anchored := strings.Contains(line, "/")
		line = strings.TrimPrefix(line, "/")
		expr := globRegexp(line)
		if anchored {
			expr = "^" + expr + "$"
		} else {
			expr = "(?:^|/)" + expr + "$"
		}
		if foldCase {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			continue // a malformed pattern matches nothing, as in git
		}
		p.re = re
		f.patterns = append(f.patterns, p)
	}
	return f
}

// globRegexp turns a gitignore glob into a regular expression: * and ? stop at a slash, ** crosses them, and a
// bracket expression is a character class.
func globRegexp(glob string) string {
	var b strings.Builder
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case c == '*' && strings.HasPrefix(glob[i:], "**"):
			switch rest := glob[i+2:]; {
			case i == 0 && strings.HasPrefix(rest, "/"): // **/x: x in any directory
				b.WriteString("(?:.*/)?")
				i += 2
			case rest == "": // x/**: everything inside x
				b.WriteString(".*")
				i++
			case strings.HasPrefix(rest, "/"): // a/**/b: zero or more directories between
				b.WriteString("(?:.*/)?")
				i += 2
			default:
				b.WriteString("[^/]*")
				i++
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		case c == '[':
			end := strings.IndexByte(glob[i+1:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := glob[i+1 : i+1+end]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + strings.ReplaceAll(class, `\`, `\\`) + "]")
			i += end + 1
		case c == '\\' && i+1 < len(glob):
			i++
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		default:
			// the byte itself: string(c) would turn each byte of a non-ASCII character into a character of its own
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}
	return b.String()
}

// match is whether the file's last pattern to match abs (an absolute, slashed path) excludes it: matched is
// false when none does.
func (f ignoreFile) match(abs string, isDir bool) (matched, excluded bool) {
	rel, ok := strings.CutPrefix(abs, f.base+"/")
	if !ok || rel == "" {
		return false, false
	}
	for _, p := range f.patterns {
		if p.dirOnly && !isDir || !p.re.MatchString(rel) {
			continue
		}
		matched, excluded = true, !p.negate
	}
	return matched, excluded
}

// Rules is the ignore rules that apply in a folder: those of the repository it is in (or is), with each
// .gitignore under the folder read as the walk enters its directory.
type Rules struct {
	outer    []ignoreFile          // the global excludes file, info/exclude, .gitignore files above the folder
	perDir   map[string]ignoreFile // a directory under the folder -> its .gitignore
	root     string
	foldCase bool // core.ignorecase
	// the files the repository's index tracks and the directories holding them, relative to its top (nil when
	// there is no index to read), and the excluded directories the walk entered for the tracked files in them
	top     string
	tracked map[string]bool
	entered map[string]bool
}

// New reads the rules that apply in root before any of its own .gitignore files: the global excludes
// file (core.excludesFile, else git's default), and, when root is in a repository, that repository's
// info/exclude and the .gitignore files between its top and root, and its index: a file it tracks is never ignored.
func New(root string) *Rules {
	g := &Rules{perDir: map[string]ignoreFile{}, root: filepath.ToSlash(root), entered: map[string]bool{}}
	top, gitDir, commonDir := repositoryOf(root)
	if top != "" {
		config, _ := fsread.ReadFile(filepath.Join(commonDir, "config"), fsread.MaxConfigFile)
		g.foldCase = gitConfigTrue(config, "core", "ignorecase")
		hashLen := 20
		if gitConfigSHA256.Match(gitConfigSection(config, "extensions")) {
			hashLen = 32
		}
		g.top, g.tracked = filepath.ToSlash(top), readIndex(filepath.Join(gitDir, "index"), hashLen)
		if g.foldCase && g.tracked != nil { // isTracked looks paths up in lower case
			g.top = strings.ToLower(g.top)
			folded := make(map[string]bool, len(g.tracked))
			for name := range g.tracked {
				folded[strings.ToLower(name)] = true
			}
			g.tracked = folded
		}
	}
	if global := globalExcludesFile(); global != "" {
		if raw, err := fsread.ReadFile(global, fsread.MaxConfigFile); err == nil {
			base := root
			if top != "" {
				base = top
			}
			g.outer = append(g.outer, parseIgnore(base, raw, g.foldCase))
		}
	}
	if top == "" {
		return g
	}
	if raw, err := fsread.ReadFile(filepath.Join(commonDir, "info", "exclude"), fsread.MaxConfigFile); err == nil {
		g.outer = append(g.outer, parseIgnore(top, raw, g.foldCase))
	}
	var above []string // the directories from the repository's top down to root's parent
	for dir := filepath.Dir(root); dir != top && strings.HasPrefix(dir, top); dir = filepath.Dir(dir) {
		above = append([]string{dir}, above...)
	}
	if root != top {
		above = append([]string{top}, above...)
	}
	for _, dir := range above {
		if raw, err := fsread.ReadFile(filepath.Join(dir, ".gitignore"), fsread.MaxConfigFile); err == nil {
			g.outer = append(g.outer, parseIgnore(dir, raw, g.foldCase))
		}
	}
	return g
}

// Load reads a directory's .gitignore, if it has one, as the walk enters it.
func (g *Rules) Load(dir string) {
	if raw, err := fsread.ReadFile(filepath.Join(dir, ".gitignore"), fsread.MaxConfigFile); err == nil {
		g.perDir[filepath.ToSlash(dir)] = parseIgnore(dir, raw, g.foldCase)
	}
}

// Ignored is whether the rules exclude a path under the folder: the last pattern to match it wins, a deeper
// .gitignore's over a shallower one's. A file the index tracks is never excluded, nor a directory holding one; the
// walk enters such a directory, and what in it is not tracked stays excluded, as nothing inside an excluded
// directory can be re-included. Any other path inside an excluded directory is never reached: the walk skips the
// directory, as git does.
func (g *Rules) Ignored(abs string, isDir bool) bool {
	p := filepath.ToSlash(abs)
	excluded := g.entered[path.Dir(p)] || g.excluded(p, isDir)
	if excluded && g.isTracked(p) {
		if isDir {
			g.entered[p] = true
		}
		return false
	}
	return excluded
}

// isTracked is whether the index tracks a file, or a file below a directory; with core.ignorecase in any case, as
// git looks it up there (the index's Vendor/x.lock is the file vendor/x.lock on disk).
func (g *Rules) isTracked(p string) bool {
	if g.foldCase {
		p = strings.ToLower(p)
	}
	rel, ok := strings.CutPrefix(p, g.top+"/")
	return ok && g.tracked[rel]
}

// excluded is whether the ignore rules alone exclude a path.
func (g *Rules) excluded(p string, isDir bool) bool {
	excluded := false
	check := func(f ignoreFile) {
		if m, e := f.match(p, isDir); m {
			excluded = e
		}
	}
	for _, f := range g.outer {
		check(f)
	}
	var dirs []string
	for dir := path.Dir(p); ; dir = path.Dir(dir) {
		dirs = append([]string{dir}, dirs...)
		if dir == g.root || !strings.HasPrefix(dir, g.root) || dir == path.Dir(dir) {
			break
		}
	}
	for _, dir := range dirs {
		if f, ok := g.perDir[dir]; ok {
			check(f)
		}
	}
	return excluded
}

// repositoryOf finds the repository a directory is in: its top directory, its git directory (for a worktree, its
// own, where its index is) and the common one (where config and info/exclude live). All are empty outside a
// repository.
func repositoryOf(dir string) (top, gitDir, commonDir string) {
	for d := dir; ; d = filepath.Dir(d) {
		dotGit := filepath.Join(d, ".git")
		if st, err := os.Stat(dotGit); err == nil {
			if st.IsDir() {
				return d, dotGit, dotGit
			}
			gitDir, commonDir := worktreeDirs(d, dotGit)
			return d, gitDir, commonDir
		}
		if parent := filepath.Dir(d); parent == d {
			return "", "", ""
		}
	}
}

// worktreeDirs reads a worktree's .git file (gitdir: <path>) and that git directory's commondir.
func worktreeDirs(top, dotGit string) (gitDir, commonDir string) {
	raw, err := fsread.ReadFile(dotGit, fsread.MaxConfigFile)
	if err != nil {
		return "", ""
	}
	gitDir, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir:")
	if !ok {
		return "", ""
	}
	gitDir = strings.TrimSpace(gitDir)
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(top, gitDir)
	}
	if raw, err := fsread.ReadFile(filepath.Join(gitDir, "commondir"), fsread.MaxConfigFile); err == nil {
		common := strings.TrimSpace(string(raw))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitDir, common)
		}
		return gitDir, common
	}
	return gitDir, gitDir
}

// gitConfigExcludes is core.excludesFile in a git config file.
var gitConfigExcludes = regexp.MustCompile(`(?im)^\s*excludesfile\s*=\s*(.+?)\s*$`)

// globalExcludesFile is the user's global ignore file: core.excludesFile from ~/.gitconfig or the XDG git config,
// else git's default, $XDG_CONFIG_HOME/git/ignore.
func globalExcludesFile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	xdg := os.Getenv("XDG_CONFIG_HOME")
	if xdg == "" {
		xdg = filepath.Join(home, ".config")
	}
	for _, cfg := range []string{filepath.Join(home, ".gitconfig"), filepath.Join(xdg, "git", "config")} {
		raw, err := fsread.ReadFile(cfg, fsread.MaxConfigFile)
		if err != nil {
			continue
		}
		if core := gitConfigSection(raw, "core"); core != nil {
			if m := gitConfigExcludes.FindSubmatch(core); m != nil {
				file := strings.Trim(string(m[1]), `"`)
				if rest, ok := strings.CutPrefix(file, "~/"); ok {
					file = filepath.Join(home, rest)
				}
				return file
			}
		}
	}
	return filepath.Join(xdg, "git", "ignore")
}

var gitConfigSHA256 = regexp.MustCompile(`(?im)^\s*objectformat\s*=\s*"?sha256"?\s*$`)

// gitConfigTrue is whether a git config file sets a boolean key in a section: key = true, yes, on or 1, or the key
// alone. As in git, the key's last setting wins: a later key = false undoes an earlier true.
func gitConfigTrue(raw []byte, section, key string) bool {
	re := regexp.MustCompile(`(?im)^\s*` + regexp.QuoteMeta(key) + `\s*(?:=\s*"?([^"#;]*?)"?)?\s*(?:[#;].*)?$`)
	set := re.FindAllSubmatch(gitConfigSection(raw, section), -1)
	if len(set) == 0 {
		return false
	}
	value := set[len(set)-1][1] // nil for the key alone, which is true
	switch strings.ToLower(string(value)) {
	case "true", "yes", "on", "1":
		return true
	}
	return value == nil
}

// gitConfigSection is the text of a git config file's sections of one name ([core]).
func gitConfigSection(raw []byte, section string) []byte {
	var out []byte
	in := false
	for _, line := range bytes.Split(raw, []byte("\n")) {
		t := bytes.TrimSpace(line)
		if bytes.HasPrefix(t, []byte("[")) {
			in = bytes.EqualFold(bytes.TrimSpace(bytes.Trim(t, "[]")), []byte(section))
			continue
		}
		if in {
			out = append(append(out, line...), '\n')
		}
	}
	return out
}
