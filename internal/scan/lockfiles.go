package scan

// Lockfiles and manifests read here, for a folder scan: each names the package versions a project installs, as
// purls. A dependency that is not a registry release (a git checkout, a local path, a link) has no version
// SecurityContext can judge; it is returned as not checked, with why. The project's own packages (workspace
// members, linked packages) are kept for the SBOM only, and each parser records what its format says of the
// dependency graph (depgraph.go).

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// lockResult is what one lockfile names: purls to check, dependencies that cannot be, the project's own packages
// (in the SBOM only) and its dependency graph.
type lockResult struct {
	eco     string // the purl type of what it names, for the refs of what is not checked
	entries []string
	skipped []Component
	kept    []Component // in the SBOM only: the project's own packages, and what a folder scan never listed
	graph   *depGraph
	// with --resolve: the build tool that gave this graph (maven, gradle), why resolving it failed, and what went
	// wrong after it was resolved
	resolvedBy, resolveErr, resolveWarn string
	// what entries, skipped and kept hold, so adding one is not a search of the list; rebuilt when the list was
	// changed without them (its length differs)
	seen                  map[string]bool
	seenSkipped, seenKept map[[2]string]bool
}

// seenSet is a set of what list holds, by key: set as it is, or rebuilt when list was changed without it.
func seenSet[T any, K comparable](set map[K]bool, list []T, key func(T) K) map[K]bool {
	if set != nil && len(set) == len(list) {
		return set
	}
	set = make(map[K]bool, len(list))
	for _, v := range list {
		set[key(v)] = true
	}
	return set
}

func componentKey(c Component) [2]string { return [2]string{c.Name, c.Version} }

func (r *lockResult) add(purl string) string {
	if purl == "" {
		return purl
	}
	r.seen = seenSet(r.seen, r.entries, func(e string) string { return e })
	if !r.seen[purl] {
		r.seen[purl] = true
		r.entries = append(r.entries, purl)
	}
	return purl
}

// skip lists a dependency as not checked; its ref is the graph's node for it.
func (r *lockResult) skip(name, version, reason string) string {
	r.seenSkipped = seenSet(r.seenSkipped, r.skipped, componentKey)
	if key := [2]string{name, version}; !r.seenSkipped[key] {
		r.seenSkipped[key] = true
		r.skipped = append(r.skipped, Component{Name: name, Version: version, Reason: reason})
	}
	return componentRef(r.eco, name, version)
}

// keep keeps a dependency for the SBOM only, not checked: one of the project's own packages (a workspace member,
// a link to a local package, a path dependency), or one a folder scan has never listed as not checked.
func (r *lockResult) keep(name, version, reason string) string {
	r.seenKept = seenSet(r.seenKept, r.kept, componentKey)
	if key := [2]string{name, version}; !r.seenKept[key] {
		r.seenKept[key] = true
		r.kept = append(r.kept, Component{Name: name, Version: version, Reason: reason})
	}
	return componentRef(r.eco, name, version)
}

// sortedKeys is a map's keys in order, so a lockfile reads the same way every time.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// lockParser parses one kind of lockfile.
type lockParser func(raw []byte) (lockResult, error)

// lockParsers are the lockfiles read, by file name.
var lockParsers = map[string]lockParser{
	"package-lock.json":   parseNPMLock,
	"npm-shrinkwrap.json": parseNPMLock,
	"yarn.lock":           parseYarnLock,
	"pnpm-lock.yaml":      parsePNPMLock,
	"bun.lock":            parseBunLock,
	"Pipfile.lock":        parsePipfileLock,
	"poetry.lock":         parsePoetryLock,
	"uv.lock":             parseUVLock,
	"go.mod":              parseGoMod,
	"Cargo.lock":          parseCargoLock,
	"Gemfile.lock":        parseGemfileLock,
	"composer.lock":       parseComposerLock,
	"packages.lock.json":  parseNuGetLock,
	"gradle.lockfile":     parseGradleLock,
	"pylock.toml":         parsePylock,
	"mix.lock":            parseMixLock,
}

// lockParserFor is the parser for a file name: a lockfile's, *requirements*.txt's, pylock.<name>.toml's, a Gradle
// lockfile's (buildscript-gradle.lockfile) or packages.<project>.lock.json. A folder walk asks lockParserForPath,
// which knows where the file lies.
func lockParserFor(name string) lockParser {
	if p := lockParsers[name]; p != nil {
		return p
	}
	if requirementsName(name) {
		return parseRequirements
	}
	if pylockName(name) {
		return parsePylock
	}
	if strings.HasSuffix(name, "-gradle.lockfile") {
		return parseGradleLock
	}
	if nugetLockName(name) {
		return parseNuGetLock
	}
	return nil
}

func pypiPurl(name, version string) string {
	name = pypiNameSep.ReplaceAllString(strings.ToLower(name), "-")
	return fmt.Sprintf("pkg:pypi/%s@%s", name, purlVersion(version))
}

// pinnedRequirement is name[extras]==version, the only form a requirements file pins a version with.
var pinnedRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9!+._-]+)$`)

var requirementName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)`)

// viaProject is whether a pip-compile "# via" source is the project rather than a package: an -r or -c file
// ("-r requirements.in (line 3)"), a requirements file, or the project's own metadata, alone or after the
// project's name ("myapp (pyproject.toml)", "myapp (setup.py)").
func viaProject(by string) bool {
	if strings.HasPrefix(by, "-r ") || strings.HasPrefix(by, "-c ") {
		return true
	}
	if open := strings.LastIndex(by, " ("); open >= 0 && strings.HasSuffix(by, ")") {
		by = by[open+2 : len(by)-1]
	}
	base := path.Base(strings.ReplaceAll(by, "\\", "/"))
	return strings.HasSuffix(base, ".in") || strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".toml") ||
		strings.HasSuffix(base, ".cfg") || base == "setup.py"
}

// editableTarget is what an editable requirement installs: "-e x", "-ex", "--editable x" or "--editable=x".
func editableTarget(line string) (string, bool) {
	for _, opt := range []string{"--editable=", "--editable ", "-e"} {
		if rest, ok := strings.CutPrefix(line, opt); ok {
			if rest = strings.TrimSpace(rest); rest != "" {
				return rest, true
			}
		}
	}
	return "", false
}

var (
	eggFragment = regexp.MustCompile(`[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)`)
	// a distribution file's name: name-version.tar.gz, .zip, or a wheel's name-version-tags.whl
	distFile = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._]*?)-[0-9][^/]*\.(?:tar\.gz|tgz|tar\.bz2|zip|whl)$`)
)

// namedReference is a PEP 508 direct reference's start, its name before the @ (with or without spaces round it):
// name @ https://..., name[extra]@https://...
var namedReference = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*@`)

// referenceName reads a requirement that names a URL or a path instead of a release (https://.../pkg-1.0.tar.gz,
// git+https://...#egg=pkg, ./libs/pkg, file:///...): the project's name from its egg fragment, its distribution
// file's name or its last path element. ok is false for a requirement that is not such a reference, including
// "name @ url" (requirementName reads that one's name).
func referenceName(req string) (name string, ok bool) {
	isURL := strings.Contains(req, "://") && !namedReference.MatchString(req)
	isPath := strings.HasPrefix(req, ".") || strings.HasPrefix(req, "/") || strings.HasPrefix(req, "~") ||
		strings.HasPrefix(req, "file:") || strings.Contains(req, "/") && !strings.Contains(req, "@")
	if !isURL && !isPath {
		return "", false
	}
	if m := eggFragment.FindStringSubmatch(req); m != nil {
		return m[1], true
	}
	ref := req
	if i := strings.IndexAny(ref, "#?"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, "@"); i >= 0 && !strings.Contains(ref[i:], "/") { // a VCS URL's @revision
		ref = ref[:i]
	}
	base := path.Base(strings.TrimRight(strings.ReplaceAll(ref, "\\", "/"), "/"))
	base = strings.TrimSuffix(base, ".git")
	if m := distFile.FindStringSubmatch(base); m != nil {
		return m[1], true
	}
	if base == "." || base == "/" || base == "" {
		return req, true
	}
	return base, true
}

// parseRequirements reads a pip requirements file: name==version lines are checked; a range, a bare name, a URL
// or an editable install pins no release and is listed as not checked. Options and the files -r and -c name are
// passed over here (requirementsAt follows them). A file pip-compile wrote records, in "# via" comments, what asked
// for each line: an -r or -c file (the project) or the packages that depend on it; a file without them records no
// graph.
func parseRequirements(raw []byte) (lockResult, error) {
	f, err := readRequirements(raw, requirementsContext{})
	return f.r, err
}

// requirementsContext is what reading one requirements file needs from the files around it: the versions its
// constraints files pin (by normalized name), and the name of a local project an editable or path line installs.
type requirementsContext struct {
	constraints map[string]string
	localName   func(target string) string
}

// requirementsFile is one requirements file's reading: its packages, the files it includes (-r) and whose versions
// constrain it (-c), and the versions it pins, by normalized name (for a file read as constraints).
type requirementsFile struct {
	r        lockResult
	includes []requirementsInclude
	pins     map[string]string
}

type requirementsInclude struct {
	target     string
	constraint bool
}

// requirementsComment is an inline comment: a # at the start of the line or after white space (pip's rule).
var requirementsComment = regexp.MustCompile(`(^|\s)#.*$`)

// requirementsLines is a requirements file's logical lines, as pip joins them: a line ending in a backslash goes
// on with the next, until a line that does not end in one or is a comment.
func requirementsLines(raw []byte, line func(string)) error {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var joined strings.Builder
	cont := false
	for sc.Scan() {
		text := strings.TrimRight(sc.Text(), "\r")
		comment := strings.HasPrefix(strings.TrimLeft(text, " \t"), "#")
		if !strings.HasSuffix(text, `\`) || comment {
			if !cont {
				line(text)
				continue
			}
			if comment {
				text = " " + text
			}
			joined.WriteString(text)
			line(joined.String())
			joined.Reset()
			cont = false
			continue
		}
		joined.WriteString(strings.Trim(text, `\`))
		cont = true
	}
	if cont {
		line(joined.String())
	}
	return sc.Err()
}

// requirementsOption is the file an -r or -c line names: -r file, -rfile, --requirement file, --requirement=file.
func requirementsOption(line string) (requirementsInclude, bool) {
	for _, o := range []struct {
		prefix     string
		constraint bool
	}{{"--requirement", false}, {"--constraint", true}, {"-r", false}, {"-c", true}} {
		rest, ok := strings.CutPrefix(line, o.prefix)
		if !ok {
			continue
		}
		if strings.HasPrefix(o.prefix, "--") {
			if rest == "" || rest[0] != '=' && rest[0] != ' ' && rest[0] != '\t' {
				return requirementsInclude{}, false
			}
			rest = rest[1:]
		}
		if rest = strings.TrimSpace(rest); rest != "" {
			return requirementsInclude{rest, o.constraint}, true
		}
	}
	return requirementsInclude{}, false
}

// readRequirements reads one requirements file (parseRequirements); an unpinned line takes the version a
// constraints file pins for it, as pip installs it.
func readRequirements(raw []byte, ctx requirementsContext) (requirementsFile, error) {
	f := requirementsFile{r: lockResult{eco: "pypi"}, pins: map[string]string{}}
	r := &f.r
	var via [][2]string // name asked for, by: a package name or "" for the project
	cur, inVia, annotated := "", false, false
	// name -> its pins: more than one where environment markers pin it per platform (uv pip compile --universal),
	// and a "# via" naming it does not say which, so each is a parent
	byName := map[string][]string{}
	pin := func(name, n string) {
		cur = n
		if k := pypiName(name); !slices.Contains(byName[k], n) {
			byName[k] = append(byName[k], n)
		}
	}
	addVia := func(by string) {
		by = strings.TrimSpace(by)
		if cur == "" || by == "" {
			return
		}
		annotated = true
		if viaProject(by) {
			via = append(via, [2]string{cur, ""})
		} else if m := requirementName.FindString(by); m != "" {
			via = append(via, [2]string{cur, pypiName(m)})
		}
	}
	local := func(target, name string) string {
		if ctx.localName != nil && (name == target || name == "." || name == "..") {
			if n := ctx.localName(target); n != "" {
				return n
			}
		}
		return name
	}
	err := requirementsLines(raw, func(text string) {
		full := strings.TrimSpace(text)
		if comment, ok := strings.CutPrefix(full, "#"); ok {
			comment = strings.TrimSpace(comment)
			if rest, ok := strings.CutPrefix(comment, "via"); ok && (rest == "" || rest[0] == ' ') {
				inVia = strings.TrimSpace(rest) == ""
				for _, by := range strings.Split(rest, ",") {
					addVia(by)
				}
			} else if inVia {
				addVia(comment)
			}
			return
		}
		inVia = false
		line := strings.TrimSpace(requirementsComment.ReplaceAllString(full, ""))
		if line == "" {
			return
		}
		if target, ok := editableTarget(line); ok {
			name, _ := referenceName(target)
			name = local(target, name)
			pin(name, r.skip(name, "", "an editable install"))
			return
		}
		if strings.HasPrefix(line, "-") {
			if inc, ok := requirementsOption(line); ok {
				f.includes = append(f.includes, inc)
			}
			return
		}
		req, _, _ := strings.Cut(line, ";") // an environment marker
		req = strings.TrimSpace(strings.Split(strings.Join(strings.Fields(req), " "), " --hash")[0])
		if name, ok := referenceName(req); ok { // a URL or path line: pip installs what it names, no release
			name = local(req, name)
			pin(name, r.skip(name, "", "a URL or local path"))
		} else if m := pinnedRequirement.FindStringSubmatch(req); m != nil && !strings.Contains(m[2], "*") {
			pin(m[1], r.add(pypiPurl(m[1], m[2])))
			f.pins[pypiName(m[1])] = m[2]
		} else {
			name := req
			if m := requirementName.FindString(req); m != "" {
				name = m
			}
			reason := "no version pinned"
			if strings.Contains(req, "://") || namedReference.MatchString(req) {
				reason = "a URL or local path"
			}
			if v, ok := ctx.constraints[pypiName(name)]; ok && reason == "no version pinned" {
				pin(name, r.add(pypiPurl(name, v)))
			} else {
				pin(name, r.skip(name, "", reason))
			}
		}
		if i := strings.Index(full, " # via "); i >= 0 { // an older pip-compile: name==1.0  # via a, b
			for _, by := range strings.Split(full[i+len(" # via "):], ",") {
				addVia(by)
			}
		}
	})
	if !annotated {
		r.graph = newGraph(false, false, requirementsNoGraph)
		return f, err
	}
	r.graph = newGraph(true, true, "")
	for _, v := range via {
		if v[1] == "" {
			r.graph.setDirect(v[0])
		} else {
			for _, parent := range byName[v[1]] {
				r.graph.edge(parent, v[0])
			}
		}
	}
	return f, err
}

// requirementsNoGraph is what a requirements file pip-compile did not write does not record.
const requirementsNoGraph = "a requirements file records no dependency graph (pip-compile's # via comments do)"

// parsePipfileLock reads Pipfile.lock's default and develop packages: ==version, or a git or path source. It
// records no graph; the Pipfile beside it says what the project asks for (applyRoots).
func parsePipfileLock(raw []byte) (lockResult, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(raw, &lock); err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "pypi", graph: newGraph(false, false, "Pipfile.lock records which packages the project asks for (in its Pipfile), not which package requires which")}
	for _, group := range []string{"default", "develop"} {
		var pkgs map[string]struct {
			Version  string `json:"version"`
			Git      string `json:"git"`
			Path     string `json:"path"`
			File     string `json:"file"`
			Editable bool   `json:"editable"`
		}
		if lock[group] == nil {
			continue
		}
		if err := json.Unmarshal(lock[group], &pkgs); err != nil {
			return lockResult{}, err
		}
		for _, name := range sortedKeys(pkgs) {
			p := pkgs[name]
			n := ""
			switch {
			case p.Git != "":
				n = r.skip(name, "", "a git dependency")
			case p.Editable:
				n = r.skip(name, "", "an editable install") // as a requirements file's -e line says
			case p.Path != "" || p.File != "":
				n = r.skip(name, "", "a URL or local path")
			case strings.HasPrefix(p.Version, "=="):
				n = r.add(pypiPurl(name, strings.TrimPrefix(strings.TrimPrefix(p.Version, "=="), "=")))
			default:
				n = r.keep(name, p.Version, "no version pinned")
			}
			r.graph.root(pypiName(name), n)
		}
	}
	return r, nil
}

// tomlPackage is one [[package]] table of a TOML lockfile: its top-level string keys, the [package.source]
// subtable's as source.<key>, an inline source table as "source" (its raw text), and the raw text of every
// dependency array (dependencies = [...] in the table, any array in [package.optional-dependencies] and
// [package.dev-dependencies]) as "deps", and each key of [package.dependencies] (Poetry's) as "dep:<key>".
type tomlPackage map[string]string

var (
	tomlKey        = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*(.*)$`)
	tomlDepKey     = regexp.MustCompile(`^"?([A-Za-z0-9_.-]+)"?\s*=`)
	tomlLockString = regexp.MustCompile(`^"((?:[^"\\]|\\.)*)"`)
)

// tomlPackages reads the [[package]] tables of poetry.lock, uv.lock and Cargo.lock. Only what these need is
// read: string values at the start of a line, in [[package]] itself or its [package.source] table, and the
// dependency arrays and tables; other arrays and subtables are passed over.
func tomlPackages(raw []byte) ([]tomlPackage, error) {
	var out []tomlPackage
	var cur tomlPackage
	table := ""
	depth := 0 // inside a dependency array, its open brackets
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line, open := tomlCode(sc.Text())
		if depth > 0 {
			cur["deps"] += " " + line
			depth += open
			continue
		}
		if strings.HasPrefix(line, "[") {
			table = strings.TrimSpace(line)
			if table == "[[package]]" {
				cur = tomlPackage{}
				out = append(out, cur)
			}
			continue
		}
		if cur == nil {
			continue
		}
		if table == "[package.dependencies]" {
			if m := tomlDepKey.FindStringSubmatch(line); m != nil {
				cur["dep:"+m[1]] = "1"
			}
			continue
		}
		m := tomlKey.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		value := strings.TrimSpace(m[2])
		if strings.HasPrefix(value, "[") && (table == "[[package]]" && m[1] == "dependencies" ||
			table == "[package.optional-dependencies]" || table == "[package.dev-dependencies]") {
			cur["deps"] += " " + value
			_, depth = tomlCode(value)
			continue
		}
		if table != "[[package]]" && table != "[package.source]" {
			continue
		}
		key := m[1]
		if table == "[package.source]" {
			key = "source." + key
		}
		if s := tomlLockString.FindStringSubmatch(value); s != nil {
			cur[key] = s[1]
		} else if strings.HasPrefix(value, "{") {
			cur[key] = value
		}
	}
	return out, sc.Err()
}

// parsePoetryLock reads poetry.lock: a package from a git, directory, file or URL source is not a release. Each
// package's [package.dependencies] names what it depends on; pyproject.toml what the project asks for
// (applyRoots).
func parsePoetryLock(raw []byte) (lockResult, error) {
	pkgs, err := tomlPackages(raw)
	if err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "pypi", graph: newGraph(false, true, "")}
	byName := map[string][]string{}
	nodes := make([]string, len(pkgs))
	for i, p := range pkgs {
		switch p["source.type"] {
		case "git":
			nodes[i] = r.skip(p["name"], p["version"], "a git dependency")
		case "directory", "file", "url":
			nodes[i] = r.skip(p["name"], p["version"], "a URL or local path")
		default:
			if p["name"] != "" && p["version"] != "" {
				purl := pypiPurl(p["name"], p["version"])
				if p["source.type"] == "legacy" && !publicRegistry(p["source.url"], "pypi.org", "files.pythonhosted.org") {
					purl += repositoryQualifier(p["source.url"])
				}
				nodes[i] = r.add(purl)
			}
		}
		n := pypiName(p["name"])
		byName[n] = append(byName[n], nodes[i])
		r.graph.root(n, nodes[i])
	}
	for i, p := range pkgs {
		for key := range p {
			if dep, ok := strings.CutPrefix(key, "dep:"); ok {
				for _, child := range byName[pypiName(dep)] {
					r.graph.edge(nodes[i], child)
				}
			}
		}
	}
	return r, nil
}

var (
	uvDepName  = regexp.MustCompile(`(?:^|[\s{,])name\s*=\s*"([^"]+)"`)
	uvDepVer   = regexp.MustCompile(`(?:^|[\s{,])version\s*=\s*"([^"]+)"`)
	uvSourceOf = regexp.MustCompile(`^\{\s*([A-Za-z_-]+)\s*=\s*"((?:[^"\\]|\\.)*)"`)
)

// inlineTables is each top-level TOML inline table in s ({...}, nested tables and quoted strings included), with
// its nested tables cut out: a dependency's own keys, not its source's.
func inlineTables(s string) []string { return inlineTablesNested(s, false) }

// inlineTablesWhole is each top-level TOML inline table in s whole, its nested tables kept: a dependency's source
// selector (vcs = {url = ...}) with it.
func inlineTablesWhole(s string) []string { return inlineTablesNested(s, true) }

func inlineTablesNested(s string, whole bool) []string {
	var out []string
	var cur strings.Builder
	depth, quote := 0, byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' && i+1 < len(s) {
				if depth == 1 || whole && depth > 0 {
					cur.WriteByte(c)
					cur.WriteByte(s[i+1])
				}
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '{':
			depth++
			if whole && depth > 1 {
				cur.WriteByte(c)
				continue
			}
		case c == '}':
			if depth == 1 {
				cur.WriteByte(c)
				out = append(out, cur.String())
				cur.Reset()
				depth = 0
				continue
			}
			if depth > 0 {
				if whole {
					cur.WriteByte(c)
				}
				depth--
				continue
			}
		}
		if depth == 1 || whole && depth > 0 {
			cur.WriteByte(c)
		}
	}
	return out
}

// parseUVLock reads uv.lock: a package from a registry is a release; the project itself (editable or virtual at
// ".") asks for what it depends on, another workspace member is kept as the project's own, and a git, path or URL
// source is not checked.
func parseUVLock(raw []byte) (lockResult, error) {
	pkgs, err := tomlPackages(raw)
	if err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "pypi", graph: newGraph(true, true, "")}
	// the workspace's members, where it has more than the project itself ([manifest] members): any other editable or
	// virtual source is a path dependency outside the workspace
	members := map[string]bool{}
	for _, m := range tomlStrings(tomlSections(raw)["manifest"]["members"]) {
		members[pypiName(m)] = true
	}
	byName := map[string][]int{}
	nodes := make([]string, len(pkgs))
	own := make([]bool, len(pkgs))
	for i, p := range pkgs {
		// the source's kind is its inline table's first key: { registry = "..." }, { git = "..." }, { virtual = "." }
		kind, where := "", ""
		if m := uvSourceOf.FindStringSubmatch(p["source"]); m != nil {
			kind, where = m[1], m[2]
		}
		switch kind {
		case "editable", "virtual":
			if where != "." && !members[pypiName(p["name"])] {
				nodes[i] = r.skip(p["name"], p["version"], "a URL or local path")
				break
			}
			own[i] = true
			if where != "." {
				nodes[i] = r.keep(p["name"], p["version"], "a workspace member of this project")
				r.graph.setDirect(nodes[i])
			}
		case "git":
			nodes[i] = r.skip(p["name"], p["version"], "a git dependency")
		case "path", "directory", "url":
			nodes[i] = r.skip(p["name"], p["version"], "a URL or local path")
		default:
			if p["name"] != "" && p["version"] != "" {
				nodes[i] = r.add(pypiPurl(p["name"], p["version"]))
			}
		}
		byName[pypiName(p["name"])] = append(byName[pypiName(p["name"])], i)
	}
	for i, p := range pkgs {
		for _, table := range inlineTables(p["deps"]) {
			name := uvDepName.FindStringSubmatch(table)
			if name == nil {
				continue
			}
			version := ""
			if v := uvDepVer.FindStringSubmatch(table); v != nil {
				version = v[1]
			}
			for _, j := range byName[pypiName(name[1])] {
				if version != "" && pkgs[j]["version"] != version {
					continue
				}
				if own[i] {
					r.graph.setDirect(nodes[j])
				}
				r.graph.edge(nodes[i], nodes[j])
			}
		}
	}
	return r, nil
}

// parseCargoLock reads Cargo.lock: a crate from a registry is a release, a git source is not checked, and one with
// no source is this workspace's own (a member or a path dependency): kept for the SBOM, and what it depends on is
// direct. A dependency is written "name", "name version" or "name version (source)".
func parseCargoLock(raw []byte) (lockResult, error) {
	pkgs, err := tomlPackages(raw)
	if err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "cargo", graph: newGraph(true, true, "")}
	byName := map[string][]int{}
	nodes := make([]string, len(pkgs))
	for i, p := range pkgs {
		switch source := p["source"]; {
		case source == "":
			nodes[i] = r.keep(p["name"], p["version"], "a package in this workspace or a local path")
			r.graph.setDirect(nodes[i])
		case strings.HasPrefix(source, "git+"):
			nodes[i] = r.skip(p["name"], p["version"], "a git dependency")
		case strings.HasPrefix(source, "registry+") || strings.HasPrefix(source, "sparse+"):
			purl := fmt.Sprintf("pkg:cargo/%s@%s", p["name"], purlVersion(p["version"]))
			if index := source[strings.Index(source, "+")+1:]; !publicRegistry(index, "index.crates.io") &&
				index != "https://github.com/rust-lang/crates.io-index" {
				purl += repositoryQualifier(index)
			}
			nodes[i] = r.add(purl)
		default:
			nodes[i] = r.skip(p["name"], p["version"], "not from a registry")
		}
		byName[p["name"]] = append(byName[p["name"]], i)
	}
	for i, p := range pkgs {
		for _, dep := range tomlStrings(p["deps"]) {
			fields := strings.Fields(dep)
			if len(fields) == 0 {
				continue
			}
			for _, j := range byName[fields[0]] {
				if len(fields) > 1 && pkgs[j]["version"] != fields[1] {
					continue
				}
				// "name version (source)", written where the name and version alone are ambiguous
				if len(fields) > 2 && cargoSource(pkgs[j]["source"]) != cargoSource(strings.Trim(fields[2], "()")) {
					continue
				}
				if p["source"] == "" {
					r.graph.setDirect(nodes[j])
				}
				r.graph.edge(nodes[i], nodes[j])
			}
		}
	}
	return r, nil
}

// cargoSource is a Cargo source ID without a git source's commit (#...), which a dependency's ID may leave out.
func cargoSource(source string) string {
	source, _, _ = strings.Cut(source, "#")
	return source
}

// publicRegistry is whether a registry URL is on one of the ecosystem's public hosts (or names no host).
func publicRegistry(registry string, hosts ...string) bool {
	u, err := url.Parse(strings.TrimSpace(registry))
	if err != nil || u.Host == "" {
		return true
	}
	return slices.Contains(hosts, strings.ToLower(u.Hostname()))
}

// repositoryQualifier is a purl's repository_url qualifier, for a package from a registry other than its
// ecosystem's public one (purl-spec): the same name there is another package. Credentials, a query or a fragment
// in the URL are left out.
func repositoryQualifier(registry string) string {
	u, err := url.Parse(strings.TrimSpace(registry))
	if err != nil || u.Host == "" {
		return ""
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	return "?" + url.Values{"repository_url": {u.String()}}.Encode()
}

// goIndirectNote is what go.mod does not record.
const goIndirectNote = "go.mod marks the modules the project only needs indirectly (// indirect), not which module requires them"

// parseGoMod reads go.mod's requirements, with replace directives applied: a module replaced by another is that
// module; one replaced by a local directory is not checked. The toolchain (its toolchain line, else the go line,
// as SecurityContext reads an uploaded go.mod) is the standard library's version. go.sum is not read: it lists
// versions a build may never use. A requirement marked // indirect is transitive, any other direct.
func parseGoMod(raw []byte) (lockResult, error) {
	return parseGoModWith(raw, nil)
}

// goModFile is what a go.mod or go.work says: its go and toolchain lines, requirements, replace directives (path
// or path@version -> new path, new version; "" for a directory) and, in go.work, the module directories it uses.
type goModFile struct {
	goLine, toolchain string
	requires          []goRequire
	replace           map[string][2]string
	use               []string
}

type goRequire struct {
	path, version string
	indirect      bool
}

// readGoMod reads a go.mod or go.work's directives, single-line or in a block.
func readGoMod(raw []byte) (goModFile, error) {
	f := goModFile{replace: map[string][2]string{}}
	block := ""
	unquote := func(s string) string {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line, comment := sc.Text(), ""
		if i := strings.Index(line, "//"); i >= 0 {
			line, comment = line[:i], line[i+2:]
		}
		fields := goModFields(line)
		if len(fields) == 0 {
			continue
		}
		if block != "" && fields[0] == ")" {
			block = ""
			continue
		}
		directive := block
		if block == "" {
			directive, fields = fields[0], fields[1:]
			if len(fields) == 1 && fields[0] == "(" {
				block = directive
				continue
			}
		}
		switch directive {
		case "go":
			if len(fields) == 1 {
				f.goLine = fields[0]
			}
		case "toolchain":
			if len(fields) == 1 {
				f.toolchain = strings.TrimPrefix(fields[0], "go")
			}
		case "use":
			if len(fields) == 1 {
				f.use = append(f.use, unquote(fields[0]))
			}
		case "require":
			if len(fields) >= 2 {
				indirect := slices.Contains(strings.FieldsFunc(comment, func(r rune) bool { return r == ' ' || r == ';' || r == '\t' }), "indirect")
				f.requires = append(f.requires, goRequire{unquote(fields[0]), fields[1], indirect})
			}
		case "replace":
			arrow := -1
			for i, fl := range fields {
				if fl == "=>" {
					arrow = i
				}
			}
			if arrow < 1 || arrow+1 >= len(fields) {
				continue
			}
			from := unquote(fields[0])
			if arrow == 2 {
				from += "@" + fields[1]
			}
			to := [2]string{unquote(fields[arrow+1]), ""}
			if arrow+2 < len(fields) {
				to[1] = fields[arrow+2]
			}
			f.replace[from] = to
		}
	}
	return f, sc.Err()
}

// goModFields is a go.mod line's fields: a quoted one ("../my dir", `path`) is one field, quotes kept (unquote
// removes them).
func goModFields(line string) []string {
	var out []string
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		end := strings.IndexAny(line, " \t")
		if q := line[0]; q == '"' || q == '`' {
			end = len(line)
			for i := 1; i < len(line); i++ {
				if q == '"' && line[i] == '\\' {
					i++
				} else if line[i] == q {
					end = i + 1
					break
				}
			}
		}
		if end < 0 {
			end = len(line)
		}
		out = append(out, line[:end])
		line = line[end:]
	}
	return out
}

// parseGoModWith reads a go.mod in a workspace whose go.work replaces work (they win over the module's own, as the
// go command applies them).
func parseGoModWith(raw []byte, work map[string][2]string) (lockResult, error) {
	f, err := readGoMod(raw)
	r := lockResult{eco: "golang", graph: newGraph(true, false, goIndirectNote)}
	// a development toolchain (go1.21rc2) names no release: the go line's is the one to judge
	if v, ok := goRelease(f.toolchain, f.goLine); ok {
		if strings.Count(v, ".") == 1 {
			v += ".0" // go 1.20 is the release 1.20.0
		}
		r.graph.setDirect(r.add("pkg:golang/stdlib@" + purlVersion(v)))
	}
	replaced := func(m goRequire) ([2]string, bool) {
		for _, table := range []map[string][2]string{work, f.replace} {
			if to, ok := table[m.path+"@"+m.version]; ok {
				return to, true
			}
			if to, ok := table[m.path]; ok {
				return to, true
			}
		}
		return [2]string{}, false
	}
	for _, m := range f.requires {
		to, ok := replaced(m)
		n := ""
		switch {
		case ok && to[1] == "":
			n = r.skip(m.path, m.version, "replaced by a local directory")
		case ok:
			n = r.add(fmt.Sprintf("pkg:golang/%s@%s", to[0], purlVersion(to[1])))
		default:
			n = r.add(fmt.Sprintf("pkg:golang/%s@%s", m.path, purlVersion(m.version)))
		}
		if !m.indirect {
			r.graph.setDirect(n)
		}
	}
	return r, err
}

// goToolchain is a released Go version: 1.20, 1.21.4 (not a development name such as 1.22rc1).
var goToolchain = regexp.MustCompile(`^1\.\d+(\.\d+)?$`)

// goRelease is the first of versions that is a released Go version.
func goRelease(versions ...string) (string, bool) {
	for _, v := range versions {
		if goToolchain.MatchString(v) {
			return v, true
		}
	}
	return "", false
}

// gemVersion is a spec's version without its platform (1.15.4-x86_64-linux, 1.59.2-riscv64-linux, 9.4.3.0-java):
// a RubyGems version never holds a "-" (a pre-release is 1.0.0.pre1), so the platform is all after the first.
func gemVersion(v string) string {
	v, _, _ = strings.Cut(v, "-")
	return v
}

var (
	gemSpec       = regexp.MustCompile(`^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$`)
	gemSpecDep    = regexp.MustCompile(`^      ([A-Za-z0-9_.-]+)(?: \(.*\))?$`)
	gemDependency = regexp.MustCompile(`^  ([A-Za-z0-9_.-]+)(?: \(.*\))?!?$`)
)

// parseGemfileLock reads Gemfile.lock's GEM specs (four spaces in: a gem and the version installed, a platform
// gem's version without its platform); GIT and PATH gems are not releases. Six spaces in, a spec lists what it
// depends on; DEPENDENCIES lists what the Gemfile asks for.
func parseGemfileLock(raw []byte) (lockResult, error) {
	r := lockResult{eco: "gem", graph: newGraph(true, true, "")}
	section := ""
	byName := map[string][]string{}
	var specDeps [][2]string // spec node, dependency name
	var direct []string
	cur := ""
	var remotes []string // the GEM section's remotes
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line != "" && !strings.HasPrefix(line, " ") {
			section, cur, remotes = line, "", nil
			continue
		}
		if remote, ok := strings.CutPrefix(line, "  remote: "); ok {
			remotes = append(remotes, strings.TrimSpace(remote))
			continue
		}
		if section == "DEPENDENCIES" {
			if m := gemDependency.FindStringSubmatch(line); m != nil {
				direct = append(direct, m[1])
			}
			continue
		}
		if m := gemSpecDep.FindStringSubmatch(line); m != nil && cur != "" {
			specDeps = append(specDeps, [2]string{cur, m[1]})
			continue
		}
		m := gemSpec.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		version := gemVersion(m[2])
		switch section {
		case "GEM":
			purl := fmt.Sprintf("pkg:gem/%s@%s", m[1], purlVersion(version))
			// a section with one remote other than rubygems.org: an older Bundler lists several in one section,
			// with no saying which gem came from which
			if len(remotes) == 1 && !publicRegistry(remotes[0], "rubygems.org") {
				purl += repositoryQualifier(remotes[0])
			}
			cur = r.add(purl)
		case "GIT":
			cur = r.skip(m[1], version, "a git dependency")
		case "PATH":
			cur = r.skip(m[1], version, "a local path")
		default:
			cur = ""
			continue
		}
		if !slices.Contains(byName[m[1]], cur) {
			byName[m[1]] = append(byName[m[1]], cur)
		}
	}
	for _, d := range specDeps {
		for _, child := range byName[d[1]] {
			r.graph.edge(d[0], child)
		}
	}
	for _, name := range direct {
		for _, n := range byName[name] {
			r.graph.setDirect(n)
		}
	}
	return r, sc.Err()
}

// parseComposerLock reads composer.lock's packages and packages-dev: a release version (v1.2.3 read as 1.2.3);
// a branch (dev-main) or a path repository is not a release. Each package's require names what it depends on;
// composer.json what the project asks for (applyRoots).
func parseComposerLock(raw []byte) (lockResult, error) {
	var lock struct {
		Packages    []composerPackage `json:"packages"`
		PackagesDev []composerPackage `json:"packages-dev"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "composer", graph: newGraph(false, true, "")}
	all := append(lock.Packages, lock.PackagesDev...)
	nodes := make([]string, len(all))
	byName := map[string]string{}
	others := map[string][]string{} // a name a package replaces or provides -> the packages that do
	for i, p := range all {
		version := strings.TrimPrefix(p.Version, "v")
		switch {
		case p.Dist.Type == "path":
			nodes[i] = r.skip(p.Name, p.Version, "a local path")
		case strings.HasPrefix(p.Version, "dev-") || strings.HasSuffix(p.Version, "-dev"):
			nodes[i] = r.skip(p.Name, p.Version, "a branch, not a release")
		case p.Name != "" && version != "" && strings.Contains(p.Name, "/"):
			vendor, name := path.Split(p.Name)
			nodes[i] = r.add(fmt.Sprintf("pkg:composer/%s%s@%s", strings.ToLower(vendor), strings.ToLower(name), purlVersion(version)))
		}
		byName[strings.ToLower(p.Name)] = nodes[i]
		r.graph.root(strings.ToLower(p.Name), nodes[i])
		for _, other := range append(sortedKeys(p.Replace), sortedKeys(p.Provide)...) {
			if other = strings.ToLower(other); nodes[i] != "" && !slices.Contains(others[other], nodes[i]) {
				others[other] = append(others[other], nodes[i])
			}
		}
	}
	// what a package replaces (symfony/polyfill-php73 by polyfill-php80) or provides (psr/log-implementation by
	// monolog) resolves to that package, where no package of the name is installed
	resolve := func(name string) []string {
		if n, ok := byName[name]; ok {
			return []string{n}
		}
		return others[name]
	}
	for _, name := range sortedKeys(others) {
		if _, ok := byName[name]; !ok {
			r.graph.root(name, others[name][0])
		}
	}
	for i, p := range all {
		for _, dep := range sortedKeys(p.Require) {
			for _, n := range resolve(strings.ToLower(dep)) {
				r.graph.edge(nodes[i], n)
			}
		}
	}
	return r, nil
}

type composerPackage struct {
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Require map[string]string `json:"require"`
	Replace map[string]string `json:"replace"`
	Provide map[string]string `json:"provide"`
	Dist    struct {
		Type string `json:"type"`
	} `json:"dist"`
}
