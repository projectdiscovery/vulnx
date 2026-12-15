package scan

// A folder scan: the lockfiles, manifests and SBOMs under a directory, read here, with the packages installed in
// it (node_modules, site-packages, gem specifications) and the Go and Rust programs it holds. Only names and
// versions are checked; every path stays relative to the folder.

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/projectdiscovery/vulnx/v2"
	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
	"github.com/projectdiscovery/vulnx/v2/internal/gitignore"
)

// Bounds on a folder walk.
const (
	maxFolderEntries  = 200_000   // files and directories visited
	maxFolderDepth    = 32        // directories below the folder
	maxFolderBinaries = 4_000     // executables read for embedded module lists
	minBinarySize     = 256 << 10 // smaller executables are scripts, not Go or Rust programs
)

// FolderNotRead is what a folder scan never reads, the last of its NotRead.
const FolderNotRead = "OS packages, the runtime snapshot and AI tools configured outside the folder (vulnx scan --host reads those)"

// folderSkip are directories a folder walk does not enter: version control holds no installed package.
var folderSkip = map[string]bool{".git": true, ".hg": true, ".svn": true}

// folderMCP are the MCP configurations a project keeps in its own tree.
var folderMCP = []string{".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".roo/mcp.json"}

// folderSBOM is whether a file name is a JSON SBOM's: bom.json, *.cdx.json, *.spdx.json, sbom*.json.
func folderSBOM(name string) bool {
	n := strings.ToLower(name)
	return n == "bom.json" || strings.HasSuffix(n, ".cdx.json") || strings.HasSuffix(n, ".cyclonedx.json") ||
		strings.HasSuffix(n, ".spdx.json") || strings.HasPrefix(n, "sbom") && strings.HasSuffix(n, ".json")
}

// vulnxOutput is whether a file name is one vulnx itself writes: vulnx-folder-<date>.cdx.json (a bare --sbom writes
// it into the working directory, often the folder), vulnx-host-<date>.cdx.json and .json. Read back as an input, a
// scan's own output would keep every component it ever found, and a host scan's would add the machine's packages.
func vulnxOutput(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "vulnx-folder-") && strings.HasSuffix(n, ".cdx.json") ||
		strings.HasPrefix(n, "vulnx-host-") && strings.HasSuffix(n, ".json")
}

var errVulnxOutput = errors.New("vulnx's own output, not read as an input")

// folderWalk collects a folder's sources before they are added, so each source is one row however many
// directories fed it.
type folderWalk struct {
	h        *hostReader
	root     string
	visited  int
	binaries int
	order    []string           // source names, in the order first seen
	entries  map[string][]found // source -> entries, with where each was found
	skipped  map[string][]Component
	details  map[string]int // source -> files or directories read
	left     *Skipped       // what was skipped; nil with --no-ignore
	// pom.xml files, read once the walk has found every module of the project, and with --resolve the Gradle
	// lockfiles and the directories holding a Gradle build file, resolved once the walk is done
	poms       []pendingPOM
	gradleLock []pendingPOM
	gradleDirs []string
	imageFiles []imageFile // Dockerfiles and Compose files, read once the walk is done
	resolve    bool
	modules    map[string]bool // group:artifact:version of each pom.xml in the folder (pomCoordinates)
	nativeRead int             // libraries read for their versions

	nativeBytes int64 // bytes read from bundled libraries, on disk or inflated from wheels
	nativeSpent bool  // a library budget is spent: no more are read
}

// pendingPOM is a pom.xml read during the walk, its dependencies on the project's own modules not yet told apart.
type pendingPOM struct {
	rel string
	r   lockResult
}

// skip decides whether the walk leaves a path out: what the ignore rules exclude, and a repository or worktree
// nested in the folder (a directory below it with a .git of its own). A directory's .gitignore is read as the
// walk enters it. ret is what the walk function returns for a skipped path.
func (w *folderWalk) skip(ignore *gitignore.Rules, path, rel string, d fs.DirEntry) (skip bool, ret error) {
	if rel == "." {
		ignore.Load(path)
		return false, nil
	}
	ret = nil
	if d.IsDir() {
		if folderSkip[d.Name()] {
			return false, nil // never entered, and not counted: version control is no part of the project
		}
		ret = fs.SkipDir
	}
	note := func(n *int) {
		*n++
		if len(w.left.Paths) < maxSkippedPaths {
			w.left.Paths = append(w.left.Paths, rel)
		}
	}
	if d.IsDir() && d.Name() == "testdata" {
		// test fixtures, by Go's convention (the go tool ignores testdata directories, and a Go project keeps the
		// lockfiles, go.mod files and Dockerfiles its tests read there): no dependency of the project
		note(&w.left.Ignored)
		return true, ret
	}
	if ignore.Ignored(path, d.IsDir()) {
		note(&w.left.Ignored)
		return true, ret
	}
	if d.IsDir() {
		if _, err := os.Lstat(filepath.Join(path, ".git")); err == nil {
			note(&w.left.Repositories)
			return true, ret
		}
		ignore.Load(path)
	}
	return false, nil
}

// rel is a path relative to the folder, slashed, as output names it: valid UTF-8 (a Linux file name need not be).
func (w *folderWalk) rel(path string) string {
	rel, err := filepath.Rel(w.root, path)
	if err != nil {
		rel = path
	}
	return validUTF8(filepath.ToSlash(rel))
}

// fsRel is a path relative to the folder, slashed, as the file system names it: what a read of a file beside it
// starts from, where rel's name for output may have replaced bytes.
func (w *folderWalk) fsRel(path string) string {
	rel, err := filepath.Rel(w.root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}

func (w *folderWalk) collect(source, in string, entries []string, skipped []Component) {
	for i := range entries {
		entries[i] = validUTF8(entries[i])
	}
	for i := range skipped {
		skipped[i].Name, skipped[i].Version = validUTF8(skipped[i].Name), validUTF8(skipped[i].Version)
	}
	if _, ok := w.details[source]; !ok {
		w.order = append(w.order, source)
	}
	w.details[source]++
	w.entries[source] = append(w.entries[source], foundIn(in, entries)...)
	w.skipped[source] = append(w.skipped[source], skipped...)
}

func (w *folderWalk) notRead(rel string, err error) {
	w.h.inv.NotRead = append(w.h.inv.NotRead, fmt.Sprintf("%s: %v", rel, err))
}

// cleanText is a lockfile's, manifest's or configuration's bytes as its parser takes them: a leading UTF-8 byte
// order mark dropped (Windows editors write one; npm, pip, Bundler, Composer, NuGet and Docker skip it), and what is
// not UTF-8 replaced, so that no two names read from it become the same once written as JSON.
func cleanText(raw []byte) []byte {
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(raw) {
		raw = bytes.ToValidUTF8(raw, []byte(string(utf8.RuneError)))
	}
	return raw
}

// FolderOptions are Folder's options.
type FolderOptions struct {
	// NoIgnore reads what the folder's git ignore rules exclude and the repositories nested in it too.
	NoIgnore bool
	// Resolve runs the mvn and gradle on PATH to resolve the folder's Maven and Gradle builds (resolve.go): it
	// executes the project's build configuration, for a sandbox. ResolveTimeout bounds each run
	// (DefaultResolveTimeout when zero).
	Resolve        bool
	ResolveTimeout time.Duration
}

// Skipped counts what a folder walk left out, with the paths (relative, at most maxSkippedPaths).
type Skipped struct {
	Ignored      int      `json:"ignored"`
	Repositories int      `json:"nested_repositories"`
	Paths        []string `json:"paths,omitempty"`
}

// maxSkippedPaths bounds the skipped paths a result lists.
const maxSkippedPaths = 200

// Folder reads what a directory installs and holds: lockfiles and manifests (parsed here), JSON SBOMs, the
// packages installed under it, its Go and Rust executables and the MCP servers its own configuration starts. The
// walk stays inside the folder: a symlink is followed only to a file the walk reads that is inside the folder, and
// version control directories are not entered. The folder itself may be a link: its target is walked.
func Folder(ctx context.Context, dir string, opts FolderOptions) (Inventory, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return Inventory{}, err
	}
	if st, err := os.Stat(root); err != nil {
		return Inventory{}, err
	} else if !st.IsDir() {
		return Inventory{}, fmt.Errorf("%s is not a directory", dir)
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return Inventory{}, err
	}
	w := &folderWalk{h: newHostReader(root, runtime.GOOS), root: root, entries: map[string][]found{},
		skipped: map[string][]Component{}, details: map[string]int{}, modules: map[string]bool{}}
	w.h.ctx = ctx
	w.h.inv.folder = true
	w.resolve = opts.Resolve
	var ignore *gitignore.Rules
	if !opts.NoIgnore {
		ignore = gitignore.New(root)
		w.left = &Skipped{}
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			if path == root {
				return err
			}
			w.notRead(w.rel(path), err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if w.visited++; w.visited > maxFolderEntries {
			w.h.inv.NotRead = append(w.h.inv.NotRead, fmt.Sprintf("everything after the first %d files and directories", maxFolderEntries))
			return fs.SkipAll
		}
		rel := w.rel(path)
		if ignore != nil {
			if skip, why := w.skip(ignore, path, rel, d); skip {
				return why
			}
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if err := safely(func() { w.link(path, rel, d.Name()) }); err != nil {
				w.notRead(rel, err)
			}
			return nil
		}
		if d.IsDir() {
			var next error
			if err := safely(func() { next = w.dir(path, rel, d.Name()) }); err != nil {
				w.notRead(rel, err)
				return fs.SkipDir
			}
			return next
		}
		if d.Type().IsRegular() {
			if err := safely(func() { w.file(path, rel, d) }); err != nil {
				w.notRead(rel, err)
			}
		}
		return nil
	})
	if err != nil {
		return w.h.inv, err
	}
	if err := w.readImages(ctx); err != nil {
		return w.h.inv, err
	}
	for i := range w.poms {
		w.poms[i].r.keepModules(w.modules)
	}
	if opts.Resolve {
		if err := safely(func() { w.resolveBuilds(ctx, cmp.Or(opts.ResolveTimeout, DefaultResolveTimeout)) }); err != nil {
			w.h.inv.NotRead = append(w.h.inv.NotRead, "the Maven and Gradle resolution "+err.Error())
		}
	}
	if err := ctx.Err(); err != nil { // cancelled during the reads after the walk: no inventory is complete
		return w.h.inv, err
	}
	for _, p := range w.poms {
		w.lockfile(p.rel, p.r)
	}
	// what pins a version counts a package first: a lockfile or SBOM, then a project's MCP configuration, then
	// what is installed, then programs;
	rank := func(source string) int {
		switch {
		case source == "mcp servers":
			return 1
		case strings.HasPrefix(source, "installed "):
			return 2
		case strings.HasSuffix(source, " binaries"):
			return 3
		}
		return 0
	}
	// and among lockfiles the project's own before a nested copy (a worktree, an example)
	slices.SortStableFunc(w.order, func(a, b string) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Count(a, "/") - strings.Count(b, "/")
	})
	for _, source := range w.order {
		detail := count(w.details[source], "file", "files")
		if strings.HasPrefix(source, "installed ") {
			detail = count(w.details[source], "directory", "directories")
		} else if strings.HasSuffix(source, "binaries") {
			detail = count(w.details[source], "binary", "binaries")
		}
		w.h.add(source, detail, w.entries[source], w.skipped[source])
	}
	w.h.inv.NotRead = append(w.h.inv.NotRead, FolderNotRead)
	if w.left != nil && (w.left.Ignored > 0 || w.left.Repositories > 0) {
		w.h.inv.Skipped = w.left
	}
	return w.h.inv, nil
}

// dir reads an installed-package directory whole and does not enter it; any other directory is walked.
func (w *folderWalk) dir(path, rel, name string) error {
	if rel != "." && strings.Count(rel, "/") >= maxFolderDepth {
		w.h.inv.NotRead = append(w.h.inv.NotRead, rel+": deeper than "+fmt.Sprint(maxFolderDepth)+" directories")
		return fs.SkipDir
	}
	switch {
	case folderSkip[name]:
		return fs.SkipDir
	case name == "node_modules":
		w.collect("installed npm", rel, nodePackages(path, 0), nil)
		w.nativeTree(path, npmOwner(path))
		return fs.SkipDir
	case name == "site-packages" || name == "dist-packages":
		w.collect("installed python", rel, pythonPackages(path), nil)
		w.nativeTree(path, pythonOwner(path, w.root))
		return fs.SkipDir
	case name == "specifications" && w.gemDir(path):
		w.collect("installed gems", rel, rubyGems(path), nil)
		return fs.SkipDir
	case name == "vendor":
		// Bundler's vendored gems; Go's and Composer's vendor trees are what go.mod and composer.lock name
		for _, spec := range globAll(filepath.Join(path, "bundle", "ruby", "*", "specifications")) {
			if !within(w.root, spec) {
				w.notRead(w.rel(spec), errLinkOut)
				continue
			}
			w.collect("installed gems", w.rel(spec), rubyGems(spec), nil)
		}
		w.vendoredWheels(path) // and the wheels a Python project vendors, for the libraries they bundle
		return fs.SkipDir
	}
	return nil
}

// gemDir is whether a specifications directory holds gemspecs.
func (w *folderWalk) gemDir(path string) bool {
	matches, err := filepath.Glob(filepath.Join(path, "*.gemspec"))
	return err == nil && len(matches) > 0
}

// lockfile records what one lockfile or manifest names, and its dependency graph for the SBOM.
// A resolved lockfile comes in parts: what the build tool resolved, then what only the lockfile names.
func (w *folderWalk) lockfile(rel string, r lockResult, more ...lockResult) {
	entries, skipped := r.entries, r.skipped
	for _, m := range more {
		entries, skipped = append(slices.Clone(entries), m.entries...), append(slices.Clone(skipped), m.skipped...)
	}
	w.collect(rel, rel, entries, skipped)
	for _, part := range append([]lockResult{r}, more...) {
		w.h.inv.addGraph(rel, part)
		for _, c := range part.kept {
			c.Source = rel
			w.h.inv.Kept = append(w.h.inv.Kept, c)
		}
	}
}

// resolveBuilds resolves the folder's Maven and Gradle builds with the tools on PATH: a pom.xml or gradle.lockfile
// they resolve takes their graph (with what its own reading named and they did not), a Gradle project with no
// lockfile is a source of its own (its build file), and one they could not resolve keeps its own reading, with why.
func (w *folderWalk) resolveBuilds(ctx context.Context, timeout time.Duration) {
	rv := resolver{ctx: ctx, root: w.root, timeout: timeout}
	if len(w.poms) > 0 {
		var rels []string
		for _, p := range w.poms {
			rels = append(rels, p.rel)
		}
		resolved, runs, warnings := rv.resolveMaven(rels, w.modules)
		for i, p := range w.poms {
			if r, ok := resolved[p.rel]; ok {
				w.poms[i].r = mergeResolved(r, p.r)
				// a dependency Maven warned about (its POM missing) carries the warning, in the same place in the graph
				for _, purl := range sortedKeys(warnings[p.rel]) {
					w.h.inv.addGraph(p.rel, lockResult{eco: r.eco, entries: []string{purl}, graph: r.graph,
						resolvedBy: r.resolvedBy, resolveWarn: warnings[p.rel][purl]})
				}
			} else {
				w.poms[i].r.resolveErr = runError(runs, p.rel)
			}
		}
		w.h.inv.Resolved = append(w.h.inv.Resolved, runs...)
	}
	lockfiles := map[string]bool{}
	for _, l := range w.gradleLock {
		lockfiles[l.rel] = true
		w.gradleDirs = append(w.gradleDirs, path.Dir(l.rel))
	}
	slices.Sort(w.gradleDirs)
	w.gradleDirs = slices.Compact(w.gradleDirs)
	var resolved map[string]lockResult
	if len(w.gradleDirs) > 0 {
		var runs []Resolution
		resolved, runs = rv.resolveGradle(w.gradleDirs, lockfiles)
		w.h.inv.Resolved = append(w.h.inv.Resolved, runs...)
		for _, l := range w.gradleLock {
			r, ok := resolved[l.rel]
			if !ok {
				l.r.resolveErr = runError(runs, l.rel)
				w.lockfile(l.rel, l.r)
				continue
			}
			// what the lockfile pins that no classpath read holds (an annotation processor, a test fixture) keeps
			// the lockfile's own reading
			rest := lockResult{eco: l.r.eco, graph: l.r.graph}
			for _, e := range l.r.entries {
				if !slices.Contains(r.entries, e) {
					rest.add(e)
				}
			}
			w.lockfile(l.rel, r, rest)
			delete(resolved, l.rel)
		}
		for _, rel := range sortedKeys(resolved) {
			w.lockfile(rel, resolved[rel])
		}
	}
	// what a run did not resolve is named by its file (a Gradle project with no lockfile whose run failed has no
	// component to carry the error), else by the run's directory
	for _, run := range w.h.inv.Resolved {
		w.h.inv.NotRead = append(w.h.inv.NotRead, run.NotResolved...)
		if run.Err != "" && len(run.NotResolved) == 0 {
			w.notRead(run.Path, fmt.Errorf("%s resolution: %s", run.Tool, run.Err))
		}
	}
}

// runError is why the run covering a manifest failed, the nearest one when several do (a build's run, then the run
// of the manifest's own directory); "" when it ran, or none covers it.
func runError(runs []Resolution, rel string) string {
	dir := path.Dir(rel)
	var nearest *Resolution
	for i, run := range runs {
		if run.Err != "" && (run.Path == "." || dir == run.Path || strings.HasPrefix(dir, run.Path+"/")) &&
			(nearest == nil || len(run.Path) > len(nearest.Path) || nearest.Path == ".") {
			nearest = &runs[i]
		}
	}
	if nearest != nil {
		return nearest.Tool + " resolution failed: " + nearest.Err
	}
	if len(runs) > 0 {
		return "not in a build " + runs[0].Tool + " resolved"
	}
	return ""
}

// file reads a lockfile or manifest, an SBOM, an MCP configuration, a wheel's bundled libraries or a Go or Rust
// executable; other files are passed over.
func (w *folderWalk) file(path, rel string, d fs.DirEntry) {
	name := d.Name()
	if name == "pom.xml" {
		r, err := parsePOM(path, w.root)
		if err != nil {
			w.notRead(rel, err)
			return
		}
		if coords := pomCoordinates(path); coords != "" {
			w.modules[coords] = true
		}
		w.poms = append(w.poms, pendingPOM{rel, r})
		return
	}
	if w.resolve && slices.Contains(gradleBuildFiles, name) {
		dir, _ := filepath.Split(rel)
		w.gradleDirs = append(w.gradleDirs, cmp.Or(strings.TrimSuffix(dir, "/"), "."))
	}
	if name == "bun.lockb" && !folderFileExists(w.root, filepath.Join(filepath.Dir(w.fsRel(path)), "bun.lock")) {
		w.notRead(rel, errBunBinary)
		return
	}
	if parse := parserFor(w.root, w.fsRel(path), name); parse != nil {
		raw, err := fsread.ReadFile(path, fsread.MaxPackageDB)
		if err == nil {
			var r lockResult
			if r, err = parse(cleanText(raw)); err == nil {
				applyRoots(path, name, &r)
				if w.resolve && name == "gradle.lockfile" {
					w.gradleLock = append(w.gradleLock, pendingPOM{rel, r})
					return
				}
				w.lockfile(rel, r)
				return
			}
		}
		w.notRead(rel, err)
		return
	}
	if wheelFile(name, d) {
		w.wheel(path, rel)
		return
	}
	if dockerfileName(name) || composeName(name) {
		w.imageFiles = append(w.imageFiles, imageFile{path: path, rel: rel, dockerfile: dockerfileName(name)})
		return
	}
	if vulnxOutput(name) {
		w.notRead(rel, errVulnxOutput)
		return
	}
	if folderSBOM(name) {
		raw, err := fsread.ReadFile(path, fsread.MaxUploadFile)
		if err != nil {
			w.notRead(rel, err)
			return
		}
		if entries, _, ok := vulnx.SBOMEntries(cleanText(raw)); ok {
			w.collect(rel, rel, entries, nil)
		}
		return
	}
	for _, cfg := range folderMCP {
		if rel == cfg || strings.HasSuffix(rel, "/"+cfg) {
			w.mcp(path, rel)
			return
		}
	}
	info, err := d.Info()
	if err != nil || info.Size() < minBinarySize || info.Mode()&0o111 == 0 && !strings.HasSuffix(name, ".exe") {
		return
	}
	if w.binaries >= maxFolderBinaries || !executableFormat(path) {
		return
	}
	w.binaries++
	if mods, renamed, _, ok := goModules(path); ok {
		w.collect("go binaries", rel, mods, nil)
		for _, m := range mods {
			if !renamed[m] {
				w.h.inv.GoBinaries[m] = append(w.h.inv.GoBinaries[m], Binary{Path: path, Name: rel})
			}
		}
	} else if crates, ok := rustCrates(path); ok {
		w.collect("rust binaries", rel, crates, nil)
	}
}

// parserFor is the parser for a lockfile or manifest at rel, name its base name; nil for any other file.
// requirements*.txt is matched whatever its case (pip reads any file -r names, and Requirements.txt is common);
// every other lockfile's name is matched exactly, as its tool looks it up on a case-sensitive file system.
func parserFor(root, rel, name string) lockParser {
	parse := lockParserForPath(root, rel) // by path: requirements files in any directory, go.work, .NET projects
	if parse == nil && gradleLegacyLock(rel) {
		parse = parseGradleLock
	}
	return parse
}

// mcp reads the MCP servers a project's own configuration starts: a pinned package is checked, anything else
// listed as not checked.
func (w *folderWalk) mcp(path, rel string) {
	raw, err := fsread.ReadFile(path, fsread.MaxConfigFile)
	if err != nil {
		w.notRead(rel, err)
		return
	}
	var entries []string
	var skipped []Component
	for _, s := range launches(path, cleanText(raw)) {
		if s.url != "" {
			continue // a remote server: nothing installed here
		}
		spec, purl, reason := w.h.runnerEntry(filepath.Dir(path), s.command)
		switch {
		case purl != "":
			entries = append(entries, purl)
		case spec != "":
			skipped = append(skipped, Component{Name: spec, Reason: reason})
			w.h.inv.noteFoundIn(Component{Name: spec, Source: "mcp servers"}, rel) // the SBOM's vulnx:found_in
		}
	}
	if len(entries) > 0 || len(skipped) > 0 {
		w.collect("mcp servers", rel, entries, skipped)
	}
}

// within is whether p, its links followed, is root or below it; root is a real path (its links resolved).
func within(root, p string) bool {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, real)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

var (
	errLinkOut     = errors.New("a link out of the folder, not followed")
	errBunBinary   = errors.New("bun's binary lockfile is not read; bun install --save-text-lockfile writes bun.lock, which is")
	errLinkNowhere = errors.New("a link to nothing that exists")
)

// reads is whether the walk reads a file of this name (rel its path): a lockfile or manifest, an SBOM, an MCP
// configuration, a wheel, a Dockerfile or a Compose file. Executables are not: a link to one is not followed.
func reads(root, rel, name string) bool {
	if name == "pom.xml" || name == "bun.lockb" || parserFor(root, rel, name) != nil || strings.HasSuffix(strings.ToLower(name), ".whl") ||
		dockerfileName(name) || composeName(name) || folderSBOM(name) || vulnxOutput(name) {
		return true
	}
	for _, cfg := range folderMCP {
		if rel == cfg || strings.HasSuffix(rel, "/"+cfg) {
			return true
		}
	}
	return false
}

// link reads a symlink named as a file the walk reads: followed when it leads to a regular file inside the folder,
// a Not read line when it leads out of the folder or nowhere. A link to a directory, or to any other file, is not
// followed (what it leads to inside the folder is walked where it is).
func (w *folderWalk) link(path, rel, name string) {
	if !reads(w.root, w.fsRel(path), name) {
		return
	}
	if _, err := filepath.EvalSymlinks(path); err != nil {
		w.notRead(rel, errLinkNowhere)
		return
	}
	if !within(w.root, path) {
		w.notRead(rel, errLinkOut)
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		w.notRead(rel, err)
		return
	}
	if !info.Mode().IsRegular() {
		return // a directory named like a file: walked where it is
	}
	w.file(path, rel, linkEntry{fs.FileInfoToDirEntry(info), name})
}

// linkEntry is a link's target as a directory entry, under the link's name.
type linkEntry struct {
	fs.DirEntry
	name string
}

func (e linkEntry) Name() string { return e.name }

// executableFormat is whether a file starts like an ELF, Mach-O or PE executable: anything else (a script, an
// image) is not opened as one.
func executableFormat(path string) bool {
	f, err := fsread.Open(path)
	if err != nil {
		return false
	}
	magic := make([]byte, 4)
	_, err = io.ReadFull(f, magic)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false // shorter than any executable, or unreadable
	}
	switch string(magic) {
	case "\x7fELF", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xfe\xed\xfa\xce", "\xca\xfe\xba\xbe":
		return true
	}
	return magic[0] == 'M' && magic[1] == 'Z'
}

// imageFile is a Dockerfile or Compose file found by the walk: read once the walk is done, so that a Dockerfile
// gets the build arguments of the Compose services that build it, wherever in the folder they are.
type imageFile struct {
	path, rel  string
	dockerfile bool
}

// readImages records the container images the folder's Dockerfiles and Compose files name, in the order found. The
// Compose files are read first for the Dockerfiles they build and the build arguments they give (a Dockerfile they
// build that the walk did not take for one by its name, build/base.txt, is read too), then each file is read again
// for its images: no file is held for longer than its own reading. The error is the context's, when cancelled.
func (w *folderWalk) readImages(ctx context.Context) error {
	builds := map[string][]map[string]string{} // a Dockerfile's path -> the build arguments of each service building it
	queued := map[string]bool{}
	for _, f := range w.imageFiles {
		queued[f.path] = true
	}
	for _, f := range w.imageFiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.dockerfile {
			continue
		}
		raw, err := fsread.ReadFile(f.path, fsread.MaxConfigFile)
		if err != nil {
			continue // said when its images are read
		}
		dir := filepath.Dir(f.path)
		_ = safely(func() { // what a Compose file does not let us read is said when its images are read
			for _, b := range composeBuilds(cleanText(raw), composeEnv(w.root, w.fsRel(dir))) {
				dockerfile := composeDockerfile(dir, b)
				switch {
				case queued[dockerfile]:
				case !within(w.root, dockerfile):
					// not read, and said: a Dockerfile that is not there, or one outside the folder
					queued[dockerfile] = true
					shown, _ := filepath.Rel(w.root, dockerfile)
					_, err := os.Stat(dockerfile) // through a link: one to nothing names nothing
					var pathErr *fs.PathError
					switch {
					case errors.Is(err, fs.ErrNotExist):
						w.notRead(f.rel, fmt.Errorf("the Dockerfile a build names, %s, does not exist", filepath.ToSlash(shown)))
					case errors.As(err, &pathErr): // the reason only: its path is this machine's
						w.notRead(f.rel, fmt.Errorf("the Dockerfile a build names, %s: %w", filepath.ToSlash(shown), pathErr.Err))
					case err != nil:
						w.notRead(f.rel, fmt.Errorf("the Dockerfile a build names, %s: %w", filepath.ToSlash(shown), err))
					default:
						w.notRead(f.rel, fmt.Errorf("the Dockerfile a build names, %s, is outside the folder", filepath.ToSlash(shown)))
					}
				case !dockerfileName(filepath.Base(dockerfile)):
					queued[dockerfile] = true
					w.imageFiles = append(w.imageFiles, imageFile{path: dockerfile, rel: w.rel(dockerfile), dockerfile: true})
				}
				builds[dockerfile] = append(builds[dockerfile], b.args)
			}
		})
	}
	for _, f := range w.imageFiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := fsread.ReadFile(f.path, fsread.MaxConfigFile)
		if err != nil {
			w.notRead(f.rel, err)
			continue
		}
		if err := safely(func() { w.images(f, cleanText(raw), builds[f.path]) }); err != nil {
			w.notRead(f.rel, err)
		}
	}
	return nil
}

// composeDockerfile is the path of the Dockerfile a Compose build in dir reads: its context relative to dir and its
// dockerfile relative to the context, each unless absolute.
func composeDockerfile(dir string, b composeBuild) string {
	buildDir := filepath.FromSlash(b.context)
	if !filepath.IsAbs(buildDir) {
		buildDir = filepath.Join(dir, buildDir)
	}
	dockerfile := filepath.FromSlash(b.dockerfile)
	if filepath.IsAbs(dockerfile) {
		return filepath.Clean(dockerfile)
	}
	return filepath.Join(buildDir, dockerfile)
}

// images records the container images a Dockerfile's FROM lines or a Compose file's services name; argSets are the
// build arguments each Compose service building a Dockerfile gives it.
func (w *folderWalk) images(f imageFile, raw []byte, argSets []map[string]string) {
	rel := f.rel
	var refs, unresolved []string
	if f.dockerfile {
		if len(argSets) == 0 {
			argSets = []map[string]string{nil}
		}
		for _, args := range argSets {
			r, u := dockerfileImages(raw, args)
			refs, unresolved = append(refs, r...), append(unresolved, u...)
		}
	} else {
		var err error
		if refs, unresolved, err = composeImages(raw, composeEnv(w.root, w.fsRel(filepath.Dir(f.path)))); err != nil {
			w.notRead(rel, err)
			return
		}
	}
	add := func(ref string, open bool) {
		ref = validUTF8(ref)
		for i := range w.h.inv.Images {
			if im := &w.h.inv.Images[i]; im.Ref == ref {
				if !slices.Contains(im.Files, rel) {
					im.Files = append(im.Files, rel)
				}
				return
			}
		}
		w.h.inv.Images = append(w.h.inv.Images, Image{Ref: ref, Files: []string{rel}, Unresolved: open})
	}
	for _, ref := range refs {
		add(ref, false)
	}
	for _, ref := range unresolved {
		add(ref, true)
	}
}

// readConfig reads a manifest or configuration file beside a lockfile, as cleanText leaves it.
func readConfig(path string) ([]byte, error) {
	raw, err := fsread.ReadFile(path, fsread.MaxConfigFile)
	return cleanText(raw), err
}
