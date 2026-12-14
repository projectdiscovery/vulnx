package scan

// pylock.toml (PEP 751), the standard Python lockfile pip and uv write (pylock.toml, or pylock.<name>.toml): each
// [[packages]] table a package installed, from an index, a VCS, a directory or an archive.

import (
	"bufio"
	"bytes"
	"path"
	"regexp"
	"strings"
)

// pylockName is whether a file name is a PEP 751 lockfile's: pylock.toml or pylock.<name>.toml.
func pylockName(name string) bool {
	if name == "pylock.toml" {
		return true
	}
	mid, ok := strings.CutPrefix(name, "pylock.")
	mid, ok2 := strings.CutSuffix(mid, ".toml")
	return ok && ok2 && mid != "" && !strings.Contains(mid, ".") && path.Base(name) == name
}

// pylockVCSType is an inline vcs table's type: vcs = { type = "git", url = "..." }.
var pylockVCSType = regexp.MustCompile(`(?:^|[\s{,])type\s*=\s*"([^"]+)"`)

// pylockPackage is what parsePylock reads of a [[packages]] table.
type pylockPackage struct {
	name, version, index string
	source, vcsType      string // vcs, directory or archive: not a release
	deps                 string // the raw dependencies array
	hasDeps              bool
}

// parsePylock reads pylock.toml: a package with a version and no VCS, directory or archive source is a release
// (its index other than PyPI given as repository_url); the others are not checked. Each package's optional
// dependencies array names what it depends on; the file does not say what the project asks for.
func parsePylock(raw []byte) (lockResult, error) {
	var pkgs []*pylockPackage
	var cur *pylockPackage
	table := ""
	depth, collecting := 0, false // inside a multi-line array; whether it is a package's dependencies
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line, open := tomlCode(sc.Text())
		if depth > 0 {
			if collecting {
				cur.deps += " " + line
			}
			depth += open
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			table = strings.Join(strings.Fields(trimmed), "")
			switch {
			case table == "[[packages]]":
				cur = &pylockPackage{}
				pkgs = append(pkgs, cur)
			case cur != nil && (table == "[packages.vcs]" || table == "[packages.directory]" || table == "[packages.archive]"):
				cur.source = strings.TrimSuffix(strings.TrimPrefix(table, "[packages."), "]")
			}
			continue
		}
		m := tomlKey.FindStringSubmatch(trimmed)
		if m == nil || cur == nil {
			continue
		}
		key, value := m[1], strings.TrimSpace(m[2])
		if strings.HasPrefix(value, "[") {
			_, depth = tomlCode(value)
			collecting = table == "[[packages]]" && key == "dependencies"
			if collecting {
				cur.deps += " " + value
				cur.hasDeps = true
			}
			if depth <= 0 {
				depth, collecting = 0, false
			}
			continue
		}
		str := ""
		if s := tomlLockString.FindStringSubmatch(value); s != nil {
			str = s[1]
		}
		switch table {
		case "[[packages]]":
			switch key {
			case "name":
				cur.name = str
			case "version":
				cur.version = str
			case "index":
				cur.index = str
			case "vcs", "directory", "archive":
				cur.source = key
				if t := pylockVCSType.FindStringSubmatch(value); t != nil {
					cur.vcsType = t[1]
				}
			}
		case "[packages.vcs]":
			if key == "type" {
				cur.vcsType = str
			}
		}
	}
	r := lockResult{eco: "pypi", graph: newGraph(false, true, "")}
	linked := false
	byName := map[string][]int{}
	nodes := make([]string, len(pkgs))
	for i, p := range pkgs {
		switch {
		case p.name == "":
			continue
		case p.source == "vcs" && (p.vcsType == "git" || p.vcsType == ""):
			nodes[i] = r.skip(p.name, p.version, "a git dependency")
		case p.source == "vcs":
			nodes[i] = r.skip(p.name, p.version, "a "+p.vcsType+" checkout")
		case p.source != "":
			nodes[i] = r.skip(p.name, p.version, "a URL or local path")
		case p.version == "":
			nodes[i] = r.skip(p.name, "", "no version pinned")
		default:
			purl := pypiPurl(p.name, p.version)
			if !publicRegistry(p.index, "pypi.org", "files.pythonhosted.org") {
				purl += repositoryQualifier(p.index)
			}
			nodes[i] = r.add(purl)
		}
		byName[pypiName(p.name)] = append(byName[pypiName(p.name)], i)
		linked = linked || p.hasDeps
	}
	for i, p := range pkgs {
		for _, dep := range inlineTables(p.deps) {
			name := uvDepName.FindStringSubmatch(dep)
			if name == nil {
				continue
			}
			version := ""
			if v := uvDepVer.FindStringSubmatch(dep); v != nil {
				version = v[1]
			}
			for _, j := range byName[pypiName(name[1])] {
				if version == "" || pkgs[j].version == version {
					r.graph.edge(nodes[i], nodes[j])
				}
			}
		}
	}
	if !linked {
		r.graph = newGraph(false, false, "this pylock.toml records no dependency graph (its packages' dependencies are optional)")
	}
	return r, sc.Err()
}
