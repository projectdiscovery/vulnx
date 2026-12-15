package scan

// How a lockfile's packages depend on each other, for the SBOM a folder scan writes: each component is direct (the
// project asks for it) or transitive (another package does), with the packages that depend on it and the manifests
// it came from. Where a format does not record it, the SBOM says so instead of guessing. None of this changes what
// is checked: only the SBOM carries it.

import (
	"cmp"
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// A component's scope in the SBOM (vulnx:scope).
const (
	ScopeDirect     = "direct"
	ScopeTransitive = "transitive"
	ScopeUnknown    = "unknown"
)

// depGraph is what one lockfile or manifest records of its dependency graph. Nodes are the purls of its entries and
// the refs (componentRef) of the dependencies it names that are not checked.
type depGraph struct {
	direct  map[string]bool     // nodes the project itself asks for
	parents map[string][]string // node -> the nodes that depend on it
	scoped  bool                // every direct node is marked: a node not in direct is transitive
	linked  bool                // which node depends on which is recorded
	note    string              // what the format does not record, for the SBOM's vulnx:graph_note
	roots   map[string]string   // a manifest's dependency (name@range or name) -> the node it resolves to: markRoots
	// once a manifest marked the roots of a linked graph: a node it does not ask for that nothing depends on is
	// unknown (not transitive), with this note
	orphanNote string
	// finish completes what the lockfile alone cannot from the files beside it, in dir (yarn's .yarnrc.yml catalogs,
	// package.json resolutions): applyRoots
	finish func(dir string, r *lockResult)
}

func newGraph(scoped, linked bool, note string) *depGraph {
	return &depGraph{direct: map[string]bool{}, parents: map[string][]string{}, scoped: scoped, linked: linked, note: note,
		roots: map[string]string{}}
}

func (g *depGraph) setDirect(node string) {
	if node != "" {
		g.direct[node] = true
	}
}

// edge records that parent depends on child; either "" (a package the lockfile could not name) records nothing.
func (g *depGraph) edge(parent, child string) {
	switch {
	case child == "" || parent == "" || parent == child:
	case !slices.Contains(g.parents[child], parent):
		g.parents[child] = append(g.parents[child], parent)
	}
}

// root records that a manifest's dependency written as key resolves to node.
func (g *depGraph) root(key, node string) {
	if _, ok := g.roots[key]; !ok && node != "" {
		g.roots[key] = node
	}
}

// markRoots marks what a manifest beside the lockfile asks for as direct; every direct node is then known.
func (g *depGraph) markRoots(keys []string) {
	for _, k := range keys {
		g.setDirect(g.roots[k])
	}
	g.scoped = true
}

// componentRef is the SBOM ref of a dependency that is not checked: its ecosystem, name and version as written.
func componentRef(eco, name, version string) string {
	return "vulnx:" + cmp.Or(eco, "unknown") + "/" + name + "@" + version
}

// Ref is the SBOM ref of a component that is not checked: by the ecosystem its lockfile names, or, for one no
// lockfile named (an MCP server's command), by where it was found.
func (c Component) Ref() string {
	if eco := manifestEcosystem(c.Source); eco != "" {
		return componentRef(eco, c.Name, c.Version)
	}
	return componentRef("", c.Source+"/"+c.Name, c.Version)
}

// manifestEcosystem is the purl type of what a lockfile or manifest names, by its path; "" for any other source.
func manifestEcosystem(source string) string {
	name := path.Base(source)
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock":
		return "npm"
	case "Pipfile.lock", "poetry.lock", "uv.lock":
		return "pypi"
	case "mix.lock":
		return "hex"
	case "go.mod":
		return "golang"
	case "Cargo.lock", "Cargo.toml":
		return "cargo"
	case "Gemfile.lock":
		return "gem"
	case "composer.lock":
		return "composer"
	case "packages.lock.json":
		return "nuget"
	case "pom.xml", "gradle.lockfile", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts":
		return "maven" // a Gradle build file is the manifest of a project --resolve read with no lockfile
	}
	switch {
	case strings.HasSuffix(strings.ToLower(name), ".txt"):
		return "pypi" // every .txt file a folder scan reads is a pip requirements file (lockParserForPath)
	case pylockName(name):
		return "pypi"
	case dotnetProject(name) || nugetLockName(name):
		return "nuget"
	case strings.HasSuffix(name, "-gradle.lockfile") || gradleLegacyLock(source):
		return "maven"
	}
	return ""
}

// Dep is how a folder's lockfiles and manifests depend on one component (an entry or a component not checked).
type Dep struct {
	Manifests []string // the lockfiles and manifests naming it, relative to the folder
	Scope     string   // ScopeDirect, ScopeTransitive or ScopeUnknown: the strongest across Manifests
	Parents   []string // the components depending on it (purls or refs), when recorded
	Notes     []string // what a manifest does not record about it ("go.mod: ...")
	// with --resolve: the build tools that resolved it (maven, gradle), and why resolving a manifest naming it
	// failed ("pom.xml: mvn failed: ...")
	ResolvedBy      []string
	ResolveErrors   []string
	ResolveWarnings []string // "pom.xml: maven resolution: its temporary copy was not removed: ..."
	// the manifests that ask for it themselves, and those that have it only through another package: Scope per
	// manifest (one whose graph does not tell is in neither)
	DirectIn     []string
	TransitiveIn []string
	// FoundIn are the files naming a component no lockfile does (an MCP server's command in a configuration)
	FoundIn []string
}

var scopeRank = map[string]int{ScopeUnknown: 0, ScopeTransitive: 1, ScopeDirect: 2}

// addGraph records what one lockfile says of its nodes: direct before transitive before unknown across manifests,
// parents together. Where the lockfile does not mark every direct node, one nothing in it depends on is direct:
// some manifest asks for it.
func (inv *Inventory) addGraph(manifest string, r lockResult) {
	if inv.Deps == nil {
		inv.Deps = map[string]*Dep{}
	}
	g := r.graph
	if g == nil {
		g = newGraph(false, false, "the file records no dependency graph")
	}
	nodes := slices.Clone(r.entries)
	for _, c := range append(slices.Clone(r.skipped), r.kept...) {
		nodes = append(nodes, componentRef(r.eco, c.Name, c.Version))
	}
	for _, n := range nodes {
		d := inv.Deps[n]
		if d == nil {
			d = &Dep{Scope: ScopeUnknown}
			inv.Deps[n] = d
		}
		if !slices.Contains(d.Manifests, manifest) {
			d.Manifests = append(d.Manifests, manifest)
		}
		scope := ScopeUnknown
		orphan := g.orphanNote != "" && !g.direct[n] && len(g.parents[n]) == 0
		switch {
		case g.direct[n]:
			scope = ScopeDirect
		case orphan:
		case g.scoped:
			scope = ScopeTransitive
		case g.linked && len(g.parents[n]) == 0:
			scope = ScopeDirect
		}
		if scopeRank[scope] > scopeRank[d.Scope] {
			d.Scope = scope
		}
		switch scope { // a resolved lockfile comes in parts: direct in any part is direct in the manifest
		case ScopeDirect:
			d.TransitiveIn = slices.DeleteFunc(d.TransitiveIn, func(m string) bool { return m == manifest })
			if !slices.Contains(d.DirectIn, manifest) {
				d.DirectIn = append(d.DirectIn, manifest)
			}
		case ScopeTransitive:
			if !slices.Contains(d.DirectIn, manifest) && !slices.Contains(d.TransitiveIn, manifest) {
				d.TransitiveIn = append(d.TransitiveIn, manifest)
			}
		}
		for _, p := range g.parents[n] {
			if !slices.Contains(d.Parents, p) {
				d.Parents = append(d.Parents, p)
			}
		}
		if r.resolvedBy != "" && !slices.Contains(d.ResolvedBy, r.resolvedBy) {
			d.ResolvedBy = append(d.ResolvedBy, r.resolvedBy)
		}
		if r.resolveWarn != "" {
			if e := manifest + ": " + r.resolveWarn; !slices.Contains(d.ResolveWarnings, e) {
				d.ResolveWarnings = append(d.ResolveWarnings, e)
			}
		}
		if r.resolveErr != "" {
			if e := manifest + ": " + r.resolveErr; !slices.Contains(d.ResolveErrors, e) {
				d.ResolveErrors = append(d.ResolveErrors, e)
			}
		}
		if g.note != "" && (scope == ScopeUnknown || !g.linked) {
			if note := manifest + ": " + g.note; !slices.Contains(d.Notes, note) {
				d.Notes = append(d.Notes, note)
			}
		}
		if orphan {
			if note := manifest + ": " + g.orphanNote; !slices.Contains(d.Notes, note) {
				d.Notes = append(d.Notes, note)
			}
		}
	}
}

// rootManifest is the manifest beside a lockfile that says what the project asks for, when the lockfile does not.
type rootManifest struct {
	file string
	read func(raw []byte) ([]string, error)
	// strict: a manifest asking for nothing (pyproject.toml's dependencies can be dynamic) says nothing, so the
	// lockfile's own reading stands; and in a linked graph, what the manifest does not ask for and nothing depends
	// on is unknown, not transitive
	strict bool
}

var rootManifests = map[string]rootManifest{
	"package-lock.json":   {"package.json", packageJSONRoots, false},
	"npm-shrinkwrap.json": {"package.json", packageJSONRoots, false},
	"yarn.lock":           {"package.json", packageJSONRoots, false},
	"poetry.lock":         {"pyproject.toml", pyprojectRoots, true},
	"Pipfile.lock":        {"Pipfile", pipfileRoots, true},
	"composer.lock":       {"composer.json", composerRoots, true},
}

// applyRoots reads the files beside a lockfile: what its graph needs finished (finish), and the manifest, when its
// format needs one to tell direct from transitive.
func applyRoots(path, name string, r *lockResult) {
	if r.graph != nil && r.graph.finish != nil {
		r.graph.finish(filepath.Dir(path), r)
	}
	m, ok := rootManifests[name]
	if !ok || r.graph == nil || r.graph.scoped {
		return
	}
	raw, err := readConfig(filepath.Join(filepath.Dir(path), m.file))
	var keys []string
	if err == nil {
		keys, err = m.read(raw)
	}
	if err == nil && m.file == "package.json" { // and what its workspace members ask for
		keys = append(keys, workspaceRoots(filepath.Dir(path), raw)...)
	}
	if err != nil {
		r.graph.note = "no readable " + m.file + " beside it, so a package another depends on may be direct or transitive"
		return
	}
	if m.strict && len(keys) == 0 {
		r.graph.note = m.file + " beside it names no dependencies (they may be dynamic), so a package another depends on may be direct or transitive"
		return
	}
	r.graph.markRoots(keys)
	if m.strict && r.graph.linked {
		r.graph.orphanNote = m.file + " does not ask for it and no package in the lockfile depends on it"
	}
}

// packageJSONRoots is what a package.json asks for: each dependency as name@range and as name.
func packageJSONRoots(raw []byte) ([]string, error) {
	var pj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &pj); err != nil {
		return nil, err
	}
	var keys []string
	for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		var deps map[string]string
		if pj[field] == nil || json.Unmarshal(pj[field], &deps) != nil {
			continue
		}
		for _, name := range sortedKeys(deps) {
			keys = append(keys, name+"@"+deps[name], name)
		}
	}
	return keys, nil
}

// composerRoots is what a composer.json requires, platform packages (php, ext-*) left out.
func composerRoots(raw []byte) ([]string, error) {
	var cj struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if err := json.Unmarshal(raw, &cj); err != nil {
		return nil, err
	}
	var keys []string
	for _, m := range []map[string]string{cj.Require, cj.RequireDev} {
		for _, name := range sortedKeys(m) {
			keys = append(keys, strings.ToLower(name))
		}
	}
	return keys, nil
}

// pypiName is a Python distribution's normalized name (PEP 503).
func pypiName(name string) string {
	return pypiNameSep.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

var (
	manifestTable = regexp.MustCompile(`^\s*\[+\s*([^\]]+?)\s*\]+\s*(?:#.*)?$`)
	tomlAnyKey    = regexp.MustCompile(`^\s*["']?([A-Za-z0-9_.-]+)["']?\s*=\s*(.*)$`) // bare, "basic" or 'literal'
	tomlStringLit = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'([^']*)'`)
)

// tomlSections reads a TOML manifest's keys by table: table -> key -> raw value, a multi-line array joined onto
// one line. Only what pyproject.toml and Pipfile need: no inline-table nesting, no dotted keys.
func tomlSections(raw []byte) map[string]map[string]string {
	out := map[string]map[string]string{}
	table, key := "", ""
	depth := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line, open := tomlCode(strings.TrimRight(line, "\r"))
		if depth > 0 {
			out[table][key] += " " + strings.TrimSpace(line)
			depth += open
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := manifestTable.FindStringSubmatch(line); m != nil && !strings.Contains(trimmed, "=") {
			table = strings.ReplaceAll(m[1], `"`, "")
			continue
		}
		m := tomlAnyKey.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key = m[1]
		if out[table] == nil {
			out[table] = map[string]string{}
		}
		out[table][key] = strings.TrimSpace(m[2])
		if strings.HasPrefix(strings.TrimSpace(m[2]), "[") {
			_, depth = tomlCode(m[2])
		}
	}
	return out
}

// tomlCode is a TOML line without its comment, and how many brackets it leaves open: a bracket or a # in a string
// is text.
func tomlCode(line string) (string, int) {
	open, quote := 0, byte(0)
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return line[:i], open
		case c == '[':
			open++
		case c == ']':
			open--
		}
	}
	return line, open
}

// tomlStrings is every string literal in a raw TOML value outside its inline tables: a dependency group's
// {include-group = "lint"} names another group (read anyway), not a package.
func tomlStrings(value string) []string {
	var out []string
	depth, last := 0, 0
	for _, m := range tomlStringLit.FindAllStringSubmatchIndex(value, -1) {
		between := value[last:m[0]]
		depth += strings.Count(between, "{") - strings.Count(between, "}")
		last = m[1]
		if depth > 0 {
			continue
		}
		if m[2] >= 0 {
			out = append(out, value[m[2]:m[3]])
		} else {
			out = append(out, value[m[4]:m[5]])
		}
	}
	return out
}

// pyprojectRoots is what a pyproject.toml asks for: Poetry's dependency tables (any group), PEP 621's dependencies
// and optional dependencies, and PEP 735's dependency groups; python itself is left out.
func pyprojectRoots(raw []byte) ([]string, error) {
	var keys []string
	add := func(name string) {
		if n := pypiName(name); n != "" && n != "python" && !slices.Contains(keys, n) {
			keys = append(keys, n)
		}
	}
	for table, kv := range tomlSections(raw) {
		switch {
		case table == "tool.poetry.dependencies" || table == "tool.poetry.dev-dependencies" ||
			strings.HasPrefix(table, "tool.poetry.group.") && strings.HasSuffix(table, ".dependencies"):
			for k := range kv {
				add(k)
			}
		case table == "project":
			for _, s := range tomlStrings(kv["dependencies"]) {
				add(requirementName.FindString(s))
			}
		case table == "project.optional-dependencies" || table == "dependency-groups":
			for _, v := range kv {
				for _, s := range tomlStrings(v) {
					add(requirementName.FindString(s))
				}
			}
		}
	}
	slices.Sort(keys)
	return keys, nil
}

// pipfileRoots is what a Pipfile's [packages] and [dev-packages] ask for.
func pipfileRoots(raw []byte) ([]string, error) {
	var keys []string
	for table, kv := range tomlSections(raw) {
		if table != "packages" && table != "dev-packages" {
			continue
		}
		for k := range kv {
			keys = append(keys, pypiName(k))
		}
	}
	slices.Sort(keys)
	return keys, nil
}
