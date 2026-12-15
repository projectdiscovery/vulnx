package scan

// The JavaScript lockfiles a folder scan reads: package-lock.json and npm-shrinkwrap.json, yarn.lock (classic and
// yarn 2+), and pnpm-lock.yaml.

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// npmVersionSource is why an npm dependency's version is not a registry release ("" when it is one).
func npmVersionSource(spec string) string {
	switch {
	case strings.HasPrefix(spec, "file:"), strings.HasPrefix(spec, "link:"), strings.HasPrefix(spec, "portal:"),
		strings.HasPrefix(spec, "workspace:"):
		return "a local path"
	case strings.HasPrefix(spec, "git"), strings.HasPrefix(spec, "github:"), strings.HasPrefix(spec, "gitlab:"),
		strings.HasPrefix(spec, "bitbucket:"), strings.Contains(spec, "codeload.github.com"), strings.Contains(spec, ".git#"),
		strings.HasSuffix(spec, ".git"):
		return "a git dependency"
	case strings.HasPrefix(spec, "http:"), strings.HasPrefix(spec, "https:"):
		return "a tarball URL"
	}
	return ""
}

// npmRange is whether an npm: spec with no @ is a range or tag (npm:^1.0.0) rather than a package name
// (npm:other, an alias to its latest release).
func npmRange(spec string) bool {
	return spec == "" || spec == "latest" || strings.ContainsAny(spec[:1], "0123456789^~<>=*") ||
		strings.ContainsAny(spec, " |") || spec == "x" || spec == "X" || strings.HasPrefix(spec, "x.") ||
		strings.HasPrefix(spec, "X.")
}

// npmPackage is one entry of package-lock.json's "packages".
type npmPackage struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	Link                 bool              `json:"link"`
	Workspaces           json.RawMessage   `json:"workspaces"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// installed is the dependencies npm installs for a package: a dev dependency only for the project and its
// workspace members.
func (p npmPackage) installed(own bool) []string {
	var names []string
	maps := []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies}
	if own {
		maps = append(maps, p.DevDependencies)
	}
	for _, m := range maps {
		for _, n := range sortedKeys(m) {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	return names
}

// npmTarballURL is whether a package-lock.json "resolved" is a tarball URL that is no registry's: a registry's
// has /-/ before the file name (npm, Artifactory, Nexus), or names no .tgz (GitHub Packages).
func npmTarballURL(resolved string) bool {
	u, _, _ := strings.Cut(resolved, "?")
	return npmVersionSource(u) == "a tarball URL" && !strings.Contains(u, "/-/") &&
		(strings.HasSuffix(u, ".tgz") || strings.HasSuffix(u, ".tar.gz") || strings.HasSuffix(u, ".tar"))
}

// npmModulePath is whether a package-lock.json key is a package in a node_modules directory: node_modules/name or
// node_modules/@scope/name, after any path.
func npmModulePath(key string) bool {
	i := strings.LastIndex(key, "node_modules/")
	if i < 0 {
		return false
	}
	name := key[i+len("node_modules/"):]
	if strings.HasPrefix(name, "@") {
		_, name, _ = strings.Cut(name, "/")
	}
	return name != "" && !strings.Contains(name, "/")
}

// npmWorkspaces is a package.json's workspaces: an array of globs, or yarn's {"packages": [...]}; declared is
// whether it has the field.
func npmWorkspaces(raw json.RawMessage) (patterns []string, declared bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	if json.Unmarshal(raw, &patterns) != nil {
		var obj struct {
			Packages []string `json:"packages"`
		}
		_ = json.Unmarshal(raw, &obj)
		patterns = obj.Packages
	}
	return patterns, true
}

// workspaceMatch is whether a workspaces glob names the directory rel (slash-separated, relative to the project):
// * within a path segment, ** across any number of them. A negated glob (!pattern) names nothing.
func workspaceMatch(pattern, rel string) bool {
	if strings.HasPrefix(pattern, "!") || strings.Count(pattern, "**") > 4 {
		return false
	}
	pattern, rel = path.Clean(strings.TrimPrefix(pattern, "./")), path.Clean(strings.TrimPrefix(rel, "./"))
	var match func(p, s []string) bool
	match = func(p, s []string) bool {
		for len(p) > 0 {
			if p[0] == "**" {
				for i := 0; i <= len(s); i++ {
					if match(p[1:], s[i:]) {
						return true
					}
				}
				return false
			}
			if len(s) == 0 {
				return false
			}
			if ok, _ := path.Match(p[0], s[0]); !ok {
				return false
			}
			p, s = p[1:], s[1:]
		}
		return len(s) == 0
	}
	return match(strings.Split(pattern, "/"), strings.Split(rel, "/"))
}

// npmResolve finds where node resolves name from the package at key: its own node_modules, then each enclosing
// package's, then the project's.
func npmResolve(pkgs map[string]npmPackage, key, name string) (string, bool) {
	dir := key
	for range 64 {
		cand := "node_modules/" + name
		if dir != "" {
			cand = dir + "/node_modules/" + name
		}
		if _, ok := pkgs[cand]; ok {
			return cand, true
		}
		switch i := strings.LastIndex(dir, "/node_modules/"); {
		case dir == "":
			return "", false
		case i >= 0:
			dir = dir[:i]
		default: // a top-level package or a workspace member: the project's node_modules is next
			dir = ""
		}
	}
	return "", false
}

// parseNPMLock reads package-lock.json and npm-shrinkwrap.json: lockfile v2 and v3 list every installed package
// under "packages", by its node_modules path; v1 nests "dependencies". Workspace members and linked packages are
// local code: kept for the SBOM, not checked.
func parseNPMLock(raw []byte) (lockResult, error) {
	var lock struct {
		Packages     map[string]npmPackage `json:"packages"`
		Dependencies map[string]npmV1Dep   `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "npm"}
	if len(lock.Packages) == 0 {
		return parseNPMLockV1(lock.Dependencies), nil
	}
	// the project's entry lists what it asks for; a lockfile whose entry lists nothing does not say
	root := lock.Packages[""]
	r.graph = newGraph(len(root.installed(true)) > 0, true, "")
	node := map[string]string{} // package key -> its node
	own := map[string]bool{}    // the project's workspace members
	keys := sortedKeys(lock.Packages)
	// the project's own packages first, so a member's reason does not depend on whether its link sorts before it:
	// a workspace member, or a local package a file: dependency links (which may lie outside the project)
	patterns, declared := npmWorkspaces(root.Workspaces) // npm 7 and later copy them into the project's entry
	linkName := map[string]string{}                      // a link's target -> the name it is installed under
	for _, key := range keys {
		i := strings.LastIndex(key, "node_modules/")
		if p := lock.Packages[key]; p.Link && p.Resolved != "" && i >= 0 { // npm writes a link only in a node_modules
			if _, ok := linkName[p.Resolved]; !ok {
				linkName[p.Resolved] = key[i+len("node_modules/"):]
			}
		}
	}
	for _, key := range keys {
		// a link's target is local unless it is a package in a node_modules (../m/node_modules/n/o is not)
		_, linked := linkName[key]
		if key == "" || (strings.Contains(key, "node_modules/") && (!linked || npmModulePath(key))) {
			continue
		}
		p := lock.Packages[key]
		name := cmp.Or(p.Name, linkName[key], path.Base(key))
		if !declared || !slices.ContainsFunc(patterns, func(p string) bool { return workspaceMatch(p, key) }) {
			node[key] = r.keep(name, p.Version, "a link to a local package")
			continue
		}
		own[key] = true
		node[key] = r.keep(name, p.Version, "a workspace member of this project")
		r.graph.setDirect(node[key])
	}
	// what a dependent asks for by a tarball URL is not a registry release, whatever its resolved URL
	tarball := map[string]bool{}
	for _, key := range keys {
		p := lock.Packages[key]
		for _, m := range []map[string]string{p.Dependencies, p.DevDependencies, p.OptionalDependencies, p.PeerDependencies} {
			for dep, spec := range m {
				if npmVersionSource(spec) == "a tarball URL" {
					if child, ok := npmResolve(lock.Packages, key, dep); ok {
						tarball[child] = true
					}
				}
			}
		}
	}
	for _, key := range keys {
		p := lock.Packages[key]
		i := strings.LastIndex(key, "node_modules/")
		if _, own := node[key]; i < 0 || own {
			continue // the project itself, or one of its own packages
		}
		name := key[i+len("node_modules/"):]
		if p.Name != "" {
			name = p.Name // an alias installs another package under its own name
		}
		if p.Link {
			continue // once every package has its node
		}
		if tarball[key] || npmTarballURL(p.Resolved) {
			node[key] = r.skip(name, p.Version, "a tarball URL")
			continue
		}
		// a registry tarball is a release; a git checkout or a local path is not
		if why := npmVersionSource(p.Resolved); why == "a git dependency" || why == "a local path" {
			node[key] = r.skip(name, p.Version, why)
			continue
		}
		if why := npmVersionSource(p.Version); why != "" {
			node[key] = r.skip(name, p.Version, why)
			continue
		}
		if p.Version != "" {
			node[key] = r.add(npmPurl(name, p.Version))
		}
	}
	// a link is the package it links to: one of the project's own, or one installed elsewhere in node_modules
	for _, key := range keys {
		if p := lock.Packages[key]; p.Link && strings.Contains(key, "node_modules/") {
			if n := node[p.Resolved]; n != "" {
				node[key] = n
			} else {
				name := key[strings.LastIndex(key, "node_modules/")+len("node_modules/"):]
				node[key] = r.keep(name, p.Version, "a link to a local package")
			}
		}
	}
	// what the project's package.json asks for by a name is the top-level package of that name (applyRoots)
	for _, key := range keys {
		if name, ok := strings.CutPrefix(key, "node_modules/"); ok && !strings.Contains(name, "/node_modules/") {
			r.graph.root(name, node[key])
		}
	}
	for _, key := range keys {
		p := lock.Packages[key]
		parent, isOwn := node[key], key == "" || own[key]
		if lock.Packages[key].Link {
			continue // its target's dependencies are read under the target's key
		}
		for _, dep := range p.installed(isOwn) {
			child, ok := npmResolve(lock.Packages, key, dep)
			if !ok {
				continue // an optional or peer dependency not installed
			}
			if isOwn {
				r.graph.setDirect(node[child])
			}
			if key != "" {
				r.graph.edge(parent, node[child])
			}
		}
	}
	return r, nil
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Requires     map[string]string   `json:"requires"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// parseNPMLockV1 reads lockfile v1's nested dependencies: a package requires a name, found in its own nested
// dependencies or an enclosing package's. What the project asks for is in package.json (applyRoots).
func parseNPMLockV1(deps map[string]npmV1Dep) lockResult {
	r := lockResult{eco: "npm", graph: newGraph(false, true, "")}
	type v1Node struct {
		node     string
		requires map[string]string
		children map[string]*v1Node
	}
	var build func(deps map[string]npmV1Dep, depth int) map[string]*v1Node
	build = func(deps map[string]npmV1Dep, depth int) map[string]*v1Node {
		out := map[string]*v1Node{}
		if depth > 64 {
			return out
		}
		for _, key := range sortedKeys(deps) {
			d := deps[key]
			name, version := key, d.Version
			if real, ok := strings.CutPrefix(version, "npm:"); ok { // an alias: npm:real@1.2.3
				if at := strings.LastIndex(real, "@"); at > 0 {
					name, version = real[:at], real[at+1:]
				}
			}
			n := &v1Node{requires: d.Requires}
			if why := npmVersionSource(version); why != "" {
				n.node = r.skip(name, version, why)
			} else if version != "" {
				n.node = r.add(npmPurl(name, version))
			}
			out[key] = n
			n.children = build(d.Dependencies, depth+1)
		}
		return out
	}
	top := build(deps, 0)
	for _, key := range sortedKeys(top) {
		r.graph.root(key, top[key].node)
	}
	// a requirement resolves in the package's own nested dependencies, then outwards
	var link func(chain []map[string]*v1Node)
	link = func(chain []map[string]*v1Node) {
		cur := chain[len(chain)-1]
		for _, key := range sortedKeys(cur) {
			n := cur[key]
			next := append(slices.Clone(chain), n.children)
			for _, req := range sortedKeys(n.requires) {
				for i := len(next) - 1; i >= 0; i-- {
					if c, ok := next[i][req]; ok {
						r.graph.edge(n.node, c.node)
						break
					}
				}
			}
			link(next)
		}
	}
	link([]map[string]*v1Node{top})
	return r
}

// splitDescriptor splits a name@range descriptor at the @ after the name (a scope's leading @ is the name's).
func splitDescriptor(d string) (name, rest string) {
	if i := strings.Index(d[min(1, len(d)):], "@"); i >= 0 {
		return d[:i+1], d[i+2:]
	}
	return d, ""
}

// parseYarnLock reads yarn.lock: the classic format (a block per resolved version, "version" under its
// descriptors) or the YAML of yarn 2 and later, whose "resolution" names what was installed (a patched package
// as the package it patches).
func parseYarnLock(raw []byte) (lockResult, error) {
	if bytes.Contains(raw, []byte("\n__metadata:")) || bytes.HasPrefix(raw, []byte("__metadata:")) {
		return parseYarnBerry(raw)
	}
	r := lockResult{eco: "npm", graph: newGraph(false, true, "")}
	type block struct {
		descriptors []string
		deps        [][2]string // name, range
		node        string
	}
	var blocks []*block
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var cur *block
	var name, spec, version, resolved, sub string
	flush := func() {
		if name == "" {
			return
		}
		switch {
		case npmVersionSource(spec) != "":
			cur.node = r.skip(name, version, npmVersionSource(spec))
		case npmVersionSource(resolved) == "a git dependency" || npmVersionSource(resolved) == "a local path":
			cur.node = r.skip(name, version, npmVersionSource(resolved))
		case version != "":
			cur.node = r.add(npmPurl(name, version))
		}
		name, spec, version, resolved = "", "", "", ""
	}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			flush()
			cur = &block{}
			blocks = append(blocks, cur)
			for _, d := range strings.Split(strings.TrimSuffix(line, ":"), ",") {
				cur.descriptors = append(cur.descriptors, strings.Trim(strings.TrimSpace(d), `"`))
			}
			name, spec = splitDescriptor(cur.descriptors[0])
			if real, ok := strings.CutPrefix(spec, "npm:"); ok {
				if n, rng := splitDescriptor(real); rng != "" || !npmRange(real) {
					name, spec = n, rng // an alias: alias@npm:real@^1
				} else {
					spec = real // the npm: protocol with a range, no other package: foo@npm:^1
				}
			}
			sub = ""
			continue
		}
		if cur == nil {
			continue // an indented line before any entry: nothing to attach it to
		}
		field := strings.TrimSpace(line)
		top := strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ")
		switch {
		case top && strings.HasSuffix(field, ":"):
			sub = strings.TrimSuffix(field, ":")
		case top:
			sub = ""
			if v, ok := strings.CutPrefix(field, "version "); ok {
				version = strings.Trim(v, `"`)
			} else if v, ok := strings.CutPrefix(field, "resolved "); ok {
				resolved = strings.Trim(v, `"`)
			}
		case sub == "dependencies" || sub == "optionalDependencies":
			dep, rng, _ := strings.Cut(field, " ")
			cur.deps = append(cur.deps, [2]string{strings.Trim(dep, `"`), strings.Trim(strings.TrimSpace(rng), `"`)})
		}
	}
	flush()
	byDescriptor := map[string]string{}
	for _, b := range blocks {
		for _, d := range b.descriptors {
			byDescriptor[d] = b.node
			r.graph.root(d, b.node)
		}
	}
	for _, b := range blocks {
		for _, d := range b.deps {
			r.graph.edge(b.node, byDescriptor[d[0]+"@"+d[1]])
		}
	}
	return r, sc.Err()
}

// berryEntry is one entry of a yarn 2+ lockfile.
type berryEntry struct {
	version, resolution string
	deps                map[string]string // dependencies and optionalDependencies: name -> range
}

// berryMissing is a dependency whose range names no entry: a catalog: range, or one a resolutions override
// replaced. The files beside the lockfile say which entry it is.
type berryMissing struct {
	parent, name, spec string
	parentName         string // the dependent's package name, for a resolutions key naming it (a/b)
	own                bool
}

// parseYarnBerry reads the YAML of yarn 2 and later. The lockfile records what each package depends on by the
// range it asks for; a range a resolutions override replaced, or a catalog: one, is found by the only entry of that
// name, or else by the root package.json's resolutions and .yarnrc.yml's catalogs (finish, from applyRoots).
func parseYarnBerry(raw []byte) (lockResult, error) {
	docs, err := yamlDocuments(raw)
	if err != nil {
		return lockResult{}, err
	}
	lock := map[string]*berryEntry{}
	for _, doc := range docs {
		if !yamlMapping(doc) {
			return lockResult{}, fmt.Errorf("yarn.lock holds a document that is not a mapping")
		}
		yamlEach(doc, func(key string, v *yaml.Node) {
			if key == "__metadata" {
				return
			}
			e := &berryEntry{deps: map[string]string{}}
			yamlEach(v, func(k string, v *yaml.Node) {
				switch k {
				case "version":
					e.version = yamlString(v)
				case "resolution":
					e.resolution = yamlString(v)
				case "dependencies", "optionalDependencies":
					yamlStrings(v, e.deps)
				}
			})
			lock[key] = e
		})
	}
	r := lockResult{eco: "npm", graph: newGraph(true, true, "")}
	node := map[string]string{}   // descriptor -> node
	byName := map[string]string{} // a name with a single entry -> its node
	several := map[string]bool{}  // names with several
	own := map[string]bool{}      // the lock keys of the project and its workspace members
	keys := sortedKeys(lock)
	for _, key := range keys {
		e := lock[key]
		name, how := splitDescriptor(e.resolution)
		if inner, ok := strings.CutPrefix(how, "patch:"); ok { // patch:name@npm%3A1.2.3#...: the package patched
			inner, _, _ = strings.Cut(inner, "#")
			if dec, err := url.PathUnescape(inner); err == nil {
				inner = dec
			}
			name, how = splitDescriptor(inner)
		}
		// a binding after :: (__archiveUrl= for a registry with its own tarball URLs, locator=, hash=) is not the
		// version
		how, _, _ = strings.Cut(how, "::")
		n := ""
		switch {
		case how == "workspace:.":
			own[key] = true // the project itself
		case strings.HasPrefix(how, "workspace:"):
			own[key] = true
			n = r.keep(name, e.version, "a workspace member of this project")
			r.graph.setDirect(n)
		case strings.HasPrefix(how, "npm:"):
			n = r.add(npmPurl(name, strings.TrimPrefix(how, "npm:")))
		case npmVersionSource(how) != "":
			n = r.skip(name, e.version, npmVersionSource(how))
		default:
			n = r.skip(name, e.version, "not from the npm registry")
		}
		for _, d := range strings.Split(key, ",") {
			d = strings.TrimSpace(d)
			node[d] = n
			if dn, _ := splitDescriptor(d); n != "" {
				if prev, ok := byName[dn]; ok && prev != n {
					several[dn] = true
				}
				byName[dn] = n
			}
		}
	}
	link := func(parent, child string, own bool) {
		if own {
			r.graph.setDirect(child)
		}
		r.graph.edge(parent, child)
	}
	var missing []berryMissing
	for _, key := range keys {
		e := lock[key]
		first := strings.TrimSpace(strings.Split(key, ",")[0])
		parent := node[first]
		parentName, _ := splitDescriptor(first)
		for _, dep := range sortedKeys(e.deps) {
			spec := e.deps[dep]
			child, ok := node[dep+"@"+spec]
			if !ok {
				child, ok = node[dep+"@npm:"+spec]
			}
			if !ok && !several[dep] {
				child, ok = byName[dep]
			}
			if !ok {
				missing = append(missing, berryMissing{parent, dep, spec, parentName, own[key]})
				continue
			}
			link(parent, child, own[key])
		}
	}
	if len(missing) > 0 {
		r.graph.finish = func(dir string, r *lockResult) {
			catalogs, resolutions := yarnCatalogs(dir), yarnResolutions(dir)
			for _, m := range missing {
				var specs []string
				if c, ok := strings.CutPrefix(m.spec, "catalog:"); ok {
					if rng, ok := catalogs[strings.TrimSpace(c)][m.name]; ok {
						specs = append(specs, rng)
					}
				}
				// an override for this dependent (a/b) before one for any (b, **/b)
				for _, general := range []bool{false, true} {
					for _, o := range resolutions[m.name] {
						if (o.parent == "") == general && (general || o.parent == m.parentName) &&
							(o.from == "" || strings.TrimPrefix(o.from, "npm:") == strings.TrimPrefix(m.spec, "npm:")) {
							specs = append(specs, o.to)
						}
					}
				}
				for _, s := range specs {
					child, ok := node[m.name+"@"+s]
					if !ok {
						child, ok = node[m.name+"@npm:"+s]
					}
					if ok {
						link(m.parent, child, m.own)
						break
					}
				}
			}
		}
	}
	return r, nil
}

// yarnCatalogs is the catalogs of the .yarnrc.yml in dir: catalog name ("" for the default) -> package -> range.
func yarnCatalogs(dir string) map[string]map[string]string {
	out := map[string]map[string]string{}
	raw, err := readConfig(filepath.Join(dir, ".yarnrc.yml"))
	if err != nil {
		return out
	}
	docs, err := yamlDocuments(raw)
	if err != nil || len(docs) == 0 {
		return out
	}
	yamlEach(docs[0], func(k string, v *yaml.Node) {
		switch k {
		case "catalog":
			out[""] = yamlStrings(v, out[""])
		case "catalogs":
			yamlEach(v, func(name string, v *yaml.Node) { out[name] = yamlStrings(v, out[name]) })
		}
	})
	if _, ok := out["default"]; !ok {
		out["default"] = out[""] // catalog:default is the default catalog
	}
	return out
}

// yarnOverride is one entry of package.json's resolutions: the range it replaces ("" for every one), what with, and
// the package whose dependency it overrides ("" for any).
type yarnOverride struct{ from, to, parent string }

// yarnResolutions is the resolutions of the package.json in dir, by the name of the package they override: a key
// "a/b" overrides b where a depends on it, "b" or "**/b" wherever, "b@npm:^1" only that range of b.
func yarnResolutions(dir string) map[string][]yarnOverride {
	out := map[string][]yarnOverride{}
	raw, err := readConfig(filepath.Join(dir, "package.json"))
	if err != nil {
		return out
	}
	var pj struct {
		Resolutions map[string]string `json:"resolutions"`
	}
	if json.Unmarshal(raw, &pj) != nil {
		return out
	}
	for _, key := range sortedKeys(pj.Resolutions) {
		// the path's packages, a scoped name's scope joined to it: a/@s/b is a, @s/b
		var path []string
		for _, seg := range strings.Split(key, "/") {
			if n := len(path); n > 0 && strings.HasPrefix(path[n-1], "@") && !strings.Contains(path[n-1], "/") {
				path[n-1] += "/" + seg
				continue
			}
			path = append(path, seg)
		}
		name, from := splitDescriptor(path[len(path)-1])
		parent := ""
		if len(path) > 1 && path[len(path)-2] != "**" {
			parent, _ = splitDescriptor(path[len(path)-2]) // a@1/b: a, at any version
		}
		out[name] = append(out[name], yarnOverride{from, pj.Resolutions[key], parent})
	}
	return out
}

// yamlDocuments decodes every document of a YAML file as nodes. Decoding a mapping into a Go value costs time
// quadratic in its size (yaml.v3 checks each key against every other), so a crafted lockfile of a few MiB would
// stall the scan for hours; walking the nodes stays linear.
func yamlDocuments(raw []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []*yaml.Node
	for {
		n := new(yaml.Node)
		err := dec.Decode(n)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, err
		}
		docs = append(docs, n)
	}
}

// yamlValue is the value a node holds: a document's content. An alias is not followed (no lockfile writes one, and
// following them can multiply the work without bound).
func yamlValue(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return nil
		}
		n = n.Content[0]
	}
	if n == nil || n.Kind == yaml.AliasNode {
		return nil
	}
	return n
}

// yamlMapping is whether a document holds a mapping (or nothing at all).
func yamlMapping(doc *yaml.Node) bool {
	n := yamlValue(doc)
	return n == nil || n.Kind == yaml.MappingNode || n.ShortTag() == "!!null"
}

// yamlEach calls f with each key of a mapping and its value, in order; any other node has none.
func yamlEach(n *yaml.Node, f func(key string, value *yaml.Node)) {
	if n = yamlValue(n); n == nil || n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		f(yamlString(n.Content[i]), n.Content[i+1])
	}
}

// yamlString is a scalar's text: "" for a null or anything not a scalar.
func yamlString(n *yaml.Node) string {
	if n = yamlValue(n); n == nil || n.Kind != yaml.ScalarNode || n.ShortTag() == "!!null" {
		return ""
	}
	return n.Value
}

// yamlStrings is a mapping of strings, into m (made when nil).
func yamlStrings(n *yaml.Node, m map[string]string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	yamlEach(n, func(k string, v *yaml.Node) { m[k] = yamlString(v) })
	return m
}

// pnpmPeers is a dependency path's peer suffix: (react@18.2.0) from lockfile v6 on, _react@18.2.0 before.
var pnpmPeers = regexp.MustCompile(`\(.*$`)

// pnpmKey is a package key or dependency path as the packages are indexed: peer suffix and leading / dropped.
func pnpmKey(k string) string {
	return strings.TrimPrefix(pnpmPeers.ReplaceAllString(k, ""), "/")
}

// pnpmRefs reads a pnpm dependency map into m: name -> a version or dependency path, or (importers from v6 on) an
// object whose version is one.
func pnpmRefs(n *yaml.Node, m map[string]string) {
	yamlEach(n, func(name string, v *yaml.Node) {
		if v = yamlValue(v); v != nil && v.Kind == yaml.MappingNode {
			ref := ""
			yamlEach(v, func(k string, f *yaml.Node) {
				if k == "version" {
					ref = yamlString(f)
				}
			})
			m[name] = ref
			return
		}
		m[name] = yamlString(v)
	})
}

// pnpmPackage is one entry of a pnpm lockfile's "packages": the name and version its key says, the name and
// version fields pnpm writes for a package not from the registry, how it was resolved, and what it depends on.
type pnpmPackage struct {
	keyName, keyVersion string
	name, version       string
	tarball, kind, repo string // its resolution's
	// what it depends on: one map per entry or snapshot of it (pnpm writes one per peer context, react@17 and
	// react@18, each with its own dependencies)
	deps []map[string]string
}

// pnpmImporter is what one project of the workspace asks for: its dependencies, and pnpm's own (the package
// manager and its configuration, which pnpm 11 and later lock in a document of their own).
type pnpmImporter struct{ deps, tooling map[string]string }

// pnpmDoc is one YAML document of pnpm-lock.yaml.
type pnpmDoc struct {
	major         int
	importers     map[string]pnpmImporter
	packages      map[string]*pnpmPackage // by pnpmKey
	keys          []string                // packages' keys, in order
	byNameVersion map[string]string       // name@version as keyed -> its key
}

// nameVersion reads a package key or a dependency path the way the key is written for this lockfile version.
func (d *pnpmDoc) nameVersion(k string) (string, string, bool) {
	k = pnpmKey(k)
	if d.major > 0 && d.major < 6 {
		i := strings.LastIndex(k, "/")
		if i < 0 {
			return "", "", false
		}
		version, _, _ := strings.Cut(k[i+1:], "_")
		return k[:i], version, true
	}
	name, version := splitDescriptor(k)
	return name, version, true
}

// readPNPMDoc reads one document: before lockfile v6 the project's dependencies are at the top level, after it under
// importers; each package's dependencies are under its entry, from v9 under its snapshots.
func readPNPMDoc(n *yaml.Node) *pnpmDoc {
	d := &pnpmDoc{importers: map[string]pnpmImporter{}, packages: map[string]*pnpmPackage{}, byNameVersion: map[string]string{}}
	top := pnpmImporter{deps: map[string]string{}}
	var packages, snapshots *yaml.Node
	yamlEach(n, func(k string, v *yaml.Node) {
		switch k {
		case "lockfileVersion":
			if f, err := strconv.ParseFloat(yamlString(v), 64); err == nil {
				d.major = int(f)
			}
		case "dependencies", "devDependencies", "optionalDependencies":
			pnpmRefs(v, top.deps)
		case "importers":
			yamlEach(v, func(id string, v *yaml.Node) {
				imp := pnpmImporter{deps: map[string]string{}, tooling: map[string]string{}}
				yamlEach(v, func(k string, v *yaml.Node) {
					switch k {
					case "dependencies", "devDependencies", "optionalDependencies":
						pnpmRefs(v, imp.deps)
					case "packageManagerDependencies", "configDependencies":
						pnpmRefs(v, imp.tooling)
					}
				})
				d.importers[id] = imp
			})
		case "packages":
			packages = v
		case "snapshots":
			snapshots = v
		}
	})
	if len(d.importers) == 0 && len(top.deps) > 0 {
		d.importers["."] = top
	}
	yamlEach(packages, func(key string, v *yaml.Node) {
		keyName, keyVersion, ok := d.nameVersion(key)
		if !ok {
			return
		}
		p := &pnpmPackage{keyName: keyName, keyVersion: keyVersion}
		deps := map[string]string{}
		yamlEach(v, func(k string, v *yaml.Node) {
			switch k {
			case "name":
				p.name = yamlString(v)
			case "version":
				p.version = yamlString(v)
			case "dependencies", "optionalDependencies":
				pnpmRefs(v, deps)
			case "resolution":
				yamlEach(v, func(k string, v *yaml.Node) {
					switch k {
					case "tarball":
						p.tarball = yamlString(v)
					case "type":
						p.kind = yamlString(v)
					case "repo":
						p.repo = yamlString(v)
					}
				})
			}
		})
		k := pnpmKey(key)
		if seen := d.packages[k]; seen != nil { // another peer context of it (before v9): its dependencies too
			p.deps = seen.deps
		} else {
			d.keys = append(d.keys, k)
		}
		p.deps = append(p.deps, deps)
		d.packages[k] = p
		d.byNameVersion[keyName+"@"+keyVersion] = k
	})
	slices.Sort(d.keys)
	yamlEach(snapshots, func(key string, v *yaml.Node) {
		p := d.packages[pnpmKey(key)]
		if p == nil {
			return
		}
		deps := map[string]string{} // this snapshot's, apart from its other peer contexts'
		yamlEach(v, func(k string, v *yaml.Node) {
			if k == "dependencies" || k == "optionalDependencies" {
				pnpmRefs(v, deps)
			}
		})
		p.deps = append(p.deps, deps)
	})
	return d
}

// resolve is the key of the package a dependency's version or dependency path names ("" for none, or a link:).
func (d *pnpmDoc) resolve(name, ref string) string {
	if ref == "" || strings.HasPrefix(ref, "link:") {
		return ""
	}
	if _, ok := d.packages[pnpmKey(ref)]; ok {
		return pnpmKey(ref) // a dependency path: an alias, or a v5 or v6 path
	}
	if d.major > 0 && d.major < 6 {
		if _, version, ok := d.nameVersion("/" + name + "/" + ref); ok {
			return d.byNameVersion[name+"@"+version]
		}
	}
	return d.byNameVersion[name+"@"+pnpmPeers.ReplaceAllString(ref, "")]
}

// reach is the keys of the packages the dependencies in roots lead to.
func (d *pnpmDoc) reach(roots []map[string]string) map[string]bool {
	seen := map[string]bool{}
	var queue []string
	push := func(m map[string]string) {
		for name, ref := range m {
			if k := d.resolve(name, ref); k != "" && !seen[k] {
				seen[k] = true
				queue = append(queue, k)
			}
		}
	}
	for _, m := range roots {
		push(m)
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for _, m := range d.packages[k].deps {
			push(m)
		}
	}
	return seen
}

// identity is the name and version a package is known by: its key's, or the name and version fields pnpm writes
// for a package not from the registry (whose key is a URL or a path).
func (p *pnpmPackage) identity() (string, string) {
	name, version := cmp.Or(p.name, p.keyName), p.keyVersion
	if p.version != "" && (p.name != "" || version == "" || npmVersionSource(version) != "") {
		version = p.version
	}
	return name, version
}

// node lists the package as checked, or as not checked with why, and returns its node.
func (p *pnpmPackage) node(r *lockResult) string {
	name, version := p.identity()
	keySource := npmVersionSource(p.keyVersion)
	if strings.HasPrefix(p.keyName, "file:") { // a v6 key: file:../lib
		keySource = "a local path"
	}
	// a v5 or v6 key of a hosted git package: github.com/owner/repo/commit (a registry name has a / only after a scope)
	hosted := !strings.HasPrefix(p.keyName, "@") && strings.Contains(p.keyName, "/")
	switch {
	case p.kind == "git" || p.repo != "" || npmVersionSource(p.tarball) == "a git dependency" ||
		keySource == "a git dependency":
		return r.skip(name, version, "a git dependency")
	case p.kind == "directory" || npmVersionSource(p.tarball) == "a local path" || keySource == "a local path" ||
		npmVersionSource(version) == "a local path":
		return r.skip(name, version, "a local path")
	case p.tarball != "" && !strings.Contains(p.tarball, "/-/"):
		return r.skip(name, version, "a tarball URL")
	case keySource != "":
		return r.skip(name, version, keySource)
	case npmVersionSource(version) != "" || hosted:
		return r.skip(name, version, "a git dependency")
	case name != "" && version != "":
		return r.add(npmPurl(name, version))
	}
	return ""
}

// pnpmTooling is why the packages pnpm locks for itself are not checked: they are the tool, not the project's
// dependencies.
const pnpmTooling = "the package manager itself (pnpm's packageManagerDependencies or configDependencies)"

// parsePNPMLock reads pnpm-lock.yaml: each "packages" key is a package at a version, /name/1.2.3 before lockfile
// v6, /name@1.2.3 in v6 and name@1.2.3 from v9, any with a peer suffix. The importers (or, before v6, the
// top-level dependencies) are what the project asks for; each package's dependencies (v9: its snapshot's) what it
// depends on. pnpm 11 and later write two YAML documents: the first locks pnpm itself (packageManagerDependencies,
// configDependencies), kept for the SBOM only; the second is the project's lockfile.
func parsePNPMLock(raw []byte) (lockResult, error) {
	nodes, err := yamlDocuments(raw)
	if err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "npm", graph: newGraph(false, true, "")}
	var docs []*pnpmDoc
	for _, n := range nodes {
		if !yamlMapping(n) {
			return lockResult{}, fmt.Errorf("pnpm-lock.yaml holds a document that is not a mapping")
		}
		docs = append(docs, readPNPMDoc(n))
	}
	// a package only pnpm's own dependencies lead to is the tool's; a document that names nothing the project asks
	// for is the tool's whole
	tooling := make([]map[string]bool, len(docs))
	for i, d := range docs {
		var deps, tools []map[string]string
		for _, imp := range d.importers {
			if len(imp.deps) > 0 {
				deps = append(deps, imp.deps)
			}
			if len(imp.tooling) > 0 {
				tools = append(tools, imp.tooling)
			}
		}
		if len(d.importers) > 0 {
			r.graph.scoped = true
		}
		project, tool := d.reach(deps), d.reach(tools)
		tooling[i] = map[string]bool{}
		for _, k := range d.keys {
			if (tool[k] && !project[k]) || (len(deps) == 0 && len(tools) > 0) {
				tooling[i][k] = true
			}
		}
	}
	// the project's packages first, so one pnpm also locks for itself is checked
	nodeOf := make([]map[string]string, len(docs))
	checked := map[string]string{} // name@version -> node, of the project's packages
	for i, d := range docs {
		nodeOf[i] = map[string]string{}
		for _, k := range d.keys {
			if p := d.packages[k]; !tooling[i][k] {
				nodeOf[i][k] = p.node(&r)
				name, version := p.identity()
				if nodeOf[i][k] != "" {
					checked[name+"@"+version] = nodeOf[i][k]
				}
			}
		}
	}
	for i, d := range docs {
		for _, k := range d.keys {
			if p := d.packages[k]; tooling[i][k] {
				name, version := p.identity()
				if n, ok := checked[name+"@"+version]; ok {
					nodeOf[i][k] = n
				} else {
					nodeOf[i][k] = r.keep(name, version, pnpmTooling)
				}
			}
		}
	}
	links := map[string]string{} // a link's package name -> its directory, relative to the lockfile's
	for i, d := range docs {
		// child is the node a dependency of the importer from names; a link: is one of the project's own packages,
		// whose version is in its package.json (finish)
		child := func(from, name, ref string) string {
			if target, ok := strings.CutPrefix(ref, "link:"); ok {
				if dir := path.Join(from, target); from != "" && !strings.HasPrefix(dir, "../") && dir != ".." && !path.IsAbs(target) {
					if _, ok := links[name]; !ok {
						links[name] = dir
					}
				}
				return r.keep(name, "", "a link to a local package ("+target+")")
			}
			return nodeOf[i][d.resolve(name, ref)]
		}
		for _, id := range sortedKeys(d.importers) {
			for _, m := range []map[string]string{d.importers[id].deps, d.importers[id].tooling} {
				for _, name := range sortedKeys(m) {
					r.graph.setDirect(child(id, name, m[name]))
				}
			}
		}
		for _, k := range d.keys {
			for _, deps := range d.packages[k].deps {
				for _, name := range sortedKeys(deps) {
					r.graph.edge(nodeOf[i][k], child("", name, deps[name]))
				}
			}
		}
	}
	if len(links) > 0 {
		r.graph.finish = func(dir string, r *lockResult) { linkVersions(dir, r, links) }
	}
	return r, nil
}

// linkVersions gives the project's linked packages (kept with no version: a pnpm link: records none) the version
// their package.json has, in the graph as well.
func linkVersions(dir string, r *lockResult, links map[string]string) {
	renames := map[string]string{}
	for i, k := range r.kept {
		at, ok := links[k.Name]
		if !ok || k.Version != "" {
			continue
		}
		// the package.json itself may be a symlink out of the project
		manifest, ok := realInside(dir, filepath.Join(dir, filepath.FromSlash(at), "package.json"))
		if !ok {
			continue
		}
		raw, err := readConfig(manifest)
		var pj struct {
			Version string `json:"version"`
		}
		if err != nil || json.Unmarshal(raw, &pj) != nil || pj.Version == "" {
			continue
		}
		renames[componentRef(r.eco, k.Name, "")] = componentRef(r.eco, k.Name, pj.Version)
		r.kept[i].Version = pj.Version
	}
	if len(renames) == 0 {
		return
	}
	g := r.graph
	for from, to := range renames {
		if g.direct[from] {
			delete(g.direct, from)
			g.direct[to] = true
		}
		if ps, ok := g.parents[from]; ok {
			delete(g.parents, from)
			g.parents[to] = append(g.parents[to], ps...)
		}
	}
	for _, ps := range g.parents {
		for i, p := range ps {
			if to, ok := renames[p]; ok {
				ps[i] = to
			}
		}
	}
	for k, n := range g.roots {
		if to, ok := renames[n]; ok {
			g.roots[k] = to
		}
	}
}

// realInside is p with its symlinks resolved, when that is within dir's (and not dir itself).
func realInside(dir, p string) (string, bool) {
	base, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", false
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil || real == base {
		return "", false
	}
	if rel, err := filepath.Rel(base, real); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return real, true
}

// maxWorkspaceMembers bounds the workspace members whose package.json is read for one lockfile.
const maxWorkspaceMembers = 5000

// workspaceRoots is what the workspace members of the package.json raw (in dir) ask for, as packageJSONRoots: a
// yarn classic or npm lockfile records no importers, so a dependency only a member asks for is direct by its
// package.json. A member or its package.json outside dir (by a symlink) is not read.
func workspaceRoots(dir string, raw []byte) []string {
	var pj struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if json.Unmarshal(raw, &pj) != nil {
		return nil
	}
	patterns, _ := npmWorkspaces(pj.Workspaces)
	var keys []string
	seen := map[string]bool{}
	for _, m := range workspaceDirs(dir, patterns) {
		real, ok := realInside(dir, m)
		if !ok || seen[real] {
			continue
		}
		seen[real] = true
		manifest, ok := realInside(dir, filepath.Join(real, "package.json")) // a symlink out of the project is not read
		if !ok {
			continue
		}
		if raw, err := readConfig(manifest); err == nil {
			if k, err := packageJSONRoots(raw); err == nil {
				keys = append(keys, k...)
			}
		}
	}
	return keys
}

// workspaceDirs is the directories under dir that workspaces globs name, at most maxWorkspaceMembers.
func workspaceDirs(dir string, patterns []string) []string {
	var dirs []string
	for _, p := range patterns {
		p = path.Clean(strings.TrimPrefix(p, "./"))
		if strings.HasPrefix(p, "!") || path.IsAbs(p) || p == ".." || strings.HasPrefix(p, "../") || len(dirs) >= maxWorkspaceMembers {
			continue
		}
		if !strings.Contains(p, "**") {
			matches, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(p)))
			dirs = append(dirs, matches...)
			continue
		}
		// ** spans directories: walk from the part before the first glob, past node_modules and hidden directories
		static := p[:strings.IndexAny(p, "*?[")]
		static = static[:strings.LastIndex(static, "/")+1]
		start := filepath.Join(dir, filepath.FromSlash(static))
		_ = filepath.WalkDir(start, func(at string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(dir, at)
			rel = filepath.ToSlash(rel)
			if at != start && (d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".") || strings.Count(rel, "/") > 8) {
				return fs.SkipDir
			}
			if len(dirs) >= maxWorkspaceMembers {
				return fs.SkipAll
			}
			if workspaceMatch(p, rel) {
				dirs = append(dirs, at)
			}
			return nil
		})
	}
	if len(dirs) > maxWorkspaceMembers {
		dirs = dirs[:maxWorkspaceMembers]
	}
	return dirs
}
