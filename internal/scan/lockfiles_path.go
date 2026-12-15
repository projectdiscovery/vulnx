package scan

// What a lockfile's place in the folder decides: which files are read at all (a requirements file by its name, its
// directory or pip-compile's header; no go.mod under testdata), and what a file reads from the files around it
// (the files a requirements file includes, the go.work a module is used by). Every file read here is inside the
// folder: a path that climbs out of it, or a link that leads out, is not followed.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// lockParserForPath is the parser for the file at rel (slash-separated, relative to the folder root), or nil for a
// file a folder scan does not read. Beyond lockParserFor's names: a requirements file by its directory
// (requirements/*.txt) or by the header pip-compile or uv writes, following its -r and -c files; no go.mod under a
// testdata directory (goTestdata), and a module's go.work replaces; a .NET project file with no packages.lock.json
// beside it; a Cargo.toml with no Cargo.lock for its workspace (read as not read, with why).
func lockParserForPath(root, rel string) lockParser {
	rel = path.Clean(filepath.ToSlash(rel))
	name := path.Base(rel)
	switch {
	case name == "go.mod":
		if goTestdata(rel) {
			return nil
		}
		return goModAt(root, rel)
	case requirementsPath(root, rel):
		return requirementsAt(root, rel)
	case dotnetProject(name):
		// the lockfile beside it names what was restored: packages.<project>.lock.json (a space in the project's
		// name written _) where several projects share the directory, else packages.lock.json
		project := strings.ReplaceAll(strings.TrimSuffix(name, path.Ext(name)), " ", "_")
		for _, lock := range []string{"packages." + project + ".lock.json", "packages.lock.json"} {
			if folderFileExists(root, path.Join(path.Dir(rel), lock)) {
				return nil
			}
		}
		return parseProjectFile
	case name == "Cargo.toml":
		return cargoManifestAt(root, rel)
	}
	return lockParserFor(name)
}

// goTestdata is whether a go.mod at rel is under a testdata directory: test fixtures, which the go command never
// builds as modules.
func goTestdata(rel string) bool {
	return slices.Contains(strings.Split(path.Dir(rel), "/"), "testdata")
}

// readInFolder reads the regular file at rel inside root, of at most limit bytes: a path or a link leading out of
// the folder is refused (os.Root), and so is a FIFO or a device.
func readInFolder(root, rel string, limit int64) ([]byte, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.OpenFile(filepath.FromSlash(rel), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, cmpErr(err, fmt.Errorf("%s: not a regular file", rel))
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = fmt.Errorf("%s: larger than %d MiB", rel, limit>>20)
	}
	return raw, err
}

func cmpErr(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// readHead is the start of the file at rel inside root, up to n bytes.
func readHead(root, rel string, n int64) []byte {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.OpenFile(filepath.FromSlash(rel), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	head, _ := io.ReadAll(io.LimitReader(f, n))
	return head
}

// folderFileExists is whether rel names a regular file inside root (a link to one inside it included): a FIFO or a
// device named like a lockfile is not one.
func folderFileExists(root, rel string) bool {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }()
	st, err := dir.Stat(filepath.FromSlash(rel))
	return err == nil && st.Mode().IsRegular()
}

// inFolder is target, a path relative to the file at rel, as a path relative to the folder; false for a URL, an
// absolute path, a variable or a path climbing out of the folder.
func inFolder(rel, target string) (string, bool) {
	target = strings.TrimPrefix(target, "file:")
	if target == "" || strings.Contains(target, "://") || strings.Contains(target, "$") || filepath.VolumeName(target) != "" {
		return "", false
	}
	target = strings.ReplaceAll(target, `\`, "/")
	if path.IsAbs(target) {
		return "", false
	}
	joined := path.Join(path.Dir(rel), target)
	if joined == ".." || strings.HasPrefix(joined, "../") {
		return "", false
	}
	return joined, true
}

// requirementsName is whether a file's base name is a requirements file's: *requirements*.txt
// (requirements.txt, requirements-dev.txt, dev-requirements.txt).
func requirementsName(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, ".txt") && strings.Contains(n, "requirements")
}

// requirementsPath is whether the .txt file at rel is a requirements file to read: by its name, by its directory
// (requirements/*.txt) or by the header pip-compile or uv writes. A constraints file (constraints.txt) pins nothing
// on its own: it is read only for the files that name it (-c); and a README, LICENSE or similar is no requirements
// file wherever it lies.
func requirementsPath(root, rel string) bool {
	name := strings.ToLower(path.Base(rel))
	switch {
	case !strings.HasSuffix(name, ".txt"):
		return false
	case requirementsName(name):
		return true
	case strings.Contains(name, "constraint"):
		return false
	}
	for _, prose := range []string{"readme", "license", "licence", "notice", "changelog", "changes", "authors", "copying"} {
		if strings.HasPrefix(name, prose) {
			return false
		}
	}
	if strings.EqualFold(path.Base(path.Dir(rel)), "requirements") {
		return true
	}
	return pipCompiled(readHead(root, rel, 4<<10))
}

// pipCompiled is whether a file's start is the header pip-compile or uv (uv pip compile, uv export) writes.
func pipCompiled(head []byte) bool {
	return bytes.Contains(head, []byte("autogenerated by pip-compile")) ||
		bytes.Contains(head, []byte("autogenerated by uv via the following command"))
}

// Bounds on the files one requirements file includes, with theirs.
const maxRequirementFiles = 256

// requirementsAt is the parser for the requirements file at rel: what it names, with what each file it includes
// (-r, --requirement) names, as pip installs them; a constraints file it names (-c, --constraint) pins nothing on
// its own, but its versions are the ones installed for what the files name without one. An included path is
// relative to the file naming it and is followed only inside the folder, each file once.
func requirementsAt(root, rel string) lockParser {
	return func(raw []byte) (lockResult, error) {
		return readRequirementTree(root, rel, raw)
	}
}

func readRequirementTree(root, rel string, raw []byte) (lockResult, error) {
	type read struct {
		rel string
		raw []byte
		f   requirementsFile
	}
	var files []read
	constraints := map[string]string{}
	// each file once in each role: one read as constraints (-c) may still be included (-r)
	type visited struct {
		rel        string
		constraint bool
	}
	seen := map[visited]bool{{rel, false}: true}
	var visit func(rel string, raw []byte, constraint bool) error
	visit = func(rel string, raw []byte, constraint bool) error {
		f, err := readRequirements(raw, requirementsContext{})
		if constraint {
			for _, n := range sortedKeys(f.pins) {
				if _, ok := constraints[n]; !ok {
					constraints[n] = f.pins[n]
				}
			}
		} else {
			files = append(files, read{rel, raw, f})
		}
		for _, inc := range f.includes {
			target, ok := inFolder(rel, inc.target)
			// pip reads a file by how the line naming it does: -r in a constraints file still names requirements
			key := visited{target, inc.constraint}
			if !ok || seen[key] || len(seen) >= maxRequirementFiles {
				continue
			}
			seen[key] = true
			// an included file that is missing or unreadable is passed over, as one that is read where it lies
			// says so on its own
			if raw, err := readInFolder(root, target, fsread.MaxPackageDB); err == nil {
				_ = visit(target, raw, inc.constraint)
			}
		}
		return err
	}
	err := visit(rel, raw, false)
	parts := make([]lockResult, 0, len(files))
	for _, f := range files {
		if len(constraints) > 0 || len(f.f.r.skipped) > 0 { // read again, with the constraints and local names
			f.f, _ = readRequirements(f.raw, requirementsContext{constraints: constraints, localName: func(target string) string {
				return localProjectName(root, f.rel, target)
			}})
		}
		parts = append(parts, f.f.r)
	}
	if len(parts) == 1 {
		return parts[0], err
	}
	return mergeRequirements(parts), err
}

// mergeRequirements is what a requirements file and the files it includes name together. The graph is pip-compile's
// where each file naming packages records one; where one does not, what is recorded is kept, and the rest is unknown.
func mergeRequirements(parts []lockResult) lockResult {
	out := lockResult{eco: "pypi", graph: newGraph(true, true, "")}
	recorded := true
	for _, p := range parts {
		if len(p.entries)+len(p.skipped) == 0 {
			continue
		}
		for _, e := range p.entries {
			out.add(e)
		}
		for _, s := range p.skipped {
			out.skip(s.Name, s.Version, s.Reason)
		}
		if p.graph == nil {
			recorded = false
			continue
		}
		recorded = recorded && p.graph.linked
		for _, n := range sortedKeys(p.graph.direct) {
			out.graph.setDirect(n)
		}
		for _, child := range sortedKeys(p.graph.parents) {
			for _, parent := range p.graph.parents[child] {
				out.graph.edge(parent, child)
			}
		}
	}
	if !recorded {
		out.graph.scoped, out.graph.linked = false, false
		out.graph.note = "a requirements file it includes records no dependency graph (pip-compile's # via comments do)"
	}
	return out
}

// localProjectName is the name of the Python project an editable or path line installs (-e ., ./libs/pkg), from
// its pyproject.toml or setup.cfg; "" when neither names it.
func localProjectName(root, rel, target string) string {
	dir, ok := inFolder(rel, strings.TrimSuffix(target, "/")+"/x")
	if !ok {
		return ""
	}
	dir = path.Dir(dir)
	if raw, err := readInFolder(root, path.Join(dir, "pyproject.toml"), fsread.MaxConfigFile); err == nil {
		sections := tomlSections(raw)
		for _, table := range []string{"project", "tool.poetry"} {
			if s := tomlStrings(sections[table]["name"]); len(s) == 1 && s[0] != "" {
				return s[0]
			}
		}
	}
	if raw, err := readInFolder(root, path.Join(dir, "setup.cfg"), fsread.MaxConfigFile); err == nil {
		section := ""
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				section = line
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok && section == "[metadata]" && strings.TrimSpace(k) == "name" {
				if m := requirementName.FindString(strings.TrimSpace(v)); m != "" {
					return m
				}
			}
		}
	}
	return ""
}

// goModAt is the parser for the go.mod at rel: with the replace directives of the go.work that uses it (the first
// go.work in its directory or above it, inside the folder, as the go command finds it).
func goModAt(root, rel string) lockParser {
	return func(raw []byte) (lockResult, error) {
		return parseGoModWith(raw, goWorkReplaces(root, path.Dir(rel)))
	}
}

// goWorkReplaces is the replace directives of the go.work that uses the module in dir; nil when none does.
func goWorkReplaces(root, dir string) map[string][2]string {
	for d := dir; ; d = path.Dir(d) {
		work := path.Join(d, "go.work")
		if folderFileExists(root, work) {
			raw, err := readInFolder(root, work, fsread.MaxConfigFile)
			if err != nil {
				return nil
			}
			f, _ := readGoMod(raw)
			for _, use := range f.use {
				if member, ok := inFolder(work, use); ok && member == dir {
					return f.replace
				}
			}
			return nil // the go command uses the first go.work it finds, whether or not it lists the module
		}
		if d == "." || d == "/" {
			return nil
		}
	}
}

// errNoCargoLock is a Cargo project with no Cargo.lock: what it builds with is resolved at build time.
var errNoCargoLock = errors.New("no Cargo.lock: the crate versions this Cargo project builds with are not recorded, so none were read (cargo generate-lockfile writes one)")

// cargoManifestAt is the parser for a Cargo.toml with no Cargo.lock for its workspace: it reads as not read, with
// why, instead of as nothing. A workspace's root (or a lone package) says so; a member of a workspace above it
// leaves that to the root. nil when there is a Cargo.lock.
func cargoManifestAt(root, rel string) lockParser {
	raw, err := readInFolder(root, rel, fsread.MaxConfigFile)
	if err != nil {
		return nil
	}
	tables := cargoTables(raw)
	if !tables["workspace"] && !tables["package"] {
		return nil
	}
	dir := path.Dir(rel)
	// a package's workspace root is the first directory above it whose Cargo.toml has a [workspace] that does not
	// exclude it, as cargo finds it; with none, the package is its own root and its Cargo.lock lies beside it
	if !tables["workspace"] {
		for d := dir; d != "." && d != "/"; {
			d = path.Dir(d)
			above, err := readInFolder(root, path.Join(d, "Cargo.toml"), fsread.MaxConfigFile)
			if err == nil && cargoTables(above)["workspace"] && !cargoExcluded(above, d, dir) {
				return nil // the workspace's root says so
			}
		}
	}
	if folderFileExists(root, path.Join(dir, "Cargo.lock")) {
		return nil
	}
	return func([]byte) (lockResult, error) { return lockResult{}, errNoCargoLock }
}

// cargoExcluded is whether the workspace whose Cargo.toml (raw) is in wsDir excludes the package in dir: its
// [workspace] exclude names dir or a directory above it.
func cargoExcluded(raw []byte, wsDir, dir string) bool {
	for _, ex := range tomlStrings(tomlSections(raw)["workspace"]["exclude"]) {
		if p := path.Join(wsDir, ex); dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return false
}

// cargoTables is which of a Cargo.toml's top-level tables are present: [workspace], [package].
func cargoTables(raw []byte) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if m := manifestTable.FindStringSubmatch(line); m != nil && strings.HasPrefix(strings.TrimSpace(line), "[") &&
			!strings.HasPrefix(strings.TrimSpace(line), "[[") {
			out[m[1]] = true
		}
	}
	return out
}
