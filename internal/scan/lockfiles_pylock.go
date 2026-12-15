package scan

// pylock.toml (PEP 751), the standard Python lockfile pip and uv write (pylock.toml, or pylock.<name>.toml): each
// [[packages]] table a package installed, from an index, a VCS, a directory or an archive.

import (
	"bufio"
	"bytes"
	"cmp"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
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

var (
	// pylockVCSType is an inline vcs table's type: vcs = { type = "git", url = "..." }.
	pylockVCSType = regexp.MustCompile(`(?:^|[\s{,])type\s*=\s*"([^"]+)"`)
	// a TOML literal string: '...', no escapes
	pylockLiteral = regexp.MustCompile(`^'([^']*)'`)
)

// pylockString is a TOML string value's text: a basic string ("...", its escapes read) or a literal one ('...').
func pylockString(value string) string {
	if s := pylockLiteral.FindStringSubmatch(value); s != nil {
		return s[1]
	}
	s := tomlLockString.FindString(value)
	if u, err := strconv.Unquote(s); err == nil {
		return u
	}
	return strings.Trim(s, `"`)
}

// pylockDepFieldValue is a dependency's key = "basic" or 'literal' string, in its inline-table form. Its index
// tells apart the packages of one name and version from two indexes.
var pylockDepFieldValue = map[string]*regexp.Regexp{
	"name":    pylockDepKey("name"),
	"version": pylockDepKey("version"),
	"index":   pylockDepKey("index"),
	// a vcs, directory or archive selector's where and which: its url or path, and a vcs checkout's commit
	"url":       pylockDepKey("url"),
	"path":      pylockDepKey("path"),
	"commit-id": pylockDepKey("commit-id"),
}

// pylockDepSource is a dependency's source selector key (vcs = {...}), which names the entry by where it comes from.
var pylockDepSource = regexp.MustCompile(`(?:^|[\s{,])(vcs|directory|archive)\s*=`)

func pylockDepKey(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[\s{,])` + key + `\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')`)
}

// pylockDepField is a dependency's name, version or index, decoded from either string form; "" when absent.
func pylockDepField(dep, key string) string {
	if m := pylockDepFieldValue[key].FindStringSubmatch(dep); m != nil {
		return pylockString(m[1])
	}
	return ""
}

// pylockWhere is a directory's path or an archive's URL as an entry's name for it: a URL without its credentials,
// query or fragment.
func pylockWhere(where string) string {
	if u, err := url.Parse(where); err == nil && u.Host != "" {
		u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
		return u.String()
	}
	return where
}

// pylockPackage is what parsePylock reads of a [[packages]] table.
type pylockPackage struct {
	name, version, index string
	source, vcsType      string   // vcs, directory or archive: not a release
	where, commit        string   // that source's url or path, and a vcs checkout's commit
	deps                 string   // the raw dependencies array
	depTables            []string // each [[packages.dependencies]] table's keys, as an inline table's
	hasDeps              bool
}

// parsePylock reads pylock.toml: a package with a version and no VCS, directory or archive source is a release
// (its index other than PyPI given as repository_url); the others are not checked. Each package's optional
// dependencies (an array, or [[packages.dependencies]] tables) name what it depends on; the file does not say what
// the project asks for. A lock-version of a major version other than 1 is an error, as PEP 751 has a reader do.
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
			case cur != nil && table == "[[packages.dependencies]]":
				cur.depTables = append(cur.depTables, "")
				cur.hasDeps = true
			case cur != nil && (table == "[packages.vcs]" || table == "[packages.directory]" || table == "[packages.archive]"):
				cur.source = strings.TrimSuffix(strings.TrimPrefix(table, "[packages."), "]")
			}
			continue
		}
		m := tomlKey.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		key, value := m[1], strings.TrimSpace(m[2])
		if table == "" && key == "lock-version" {
			if v := pylockString(value); !strings.HasPrefix(v+".", "1.") {
				return lockResult{}, fmt.Errorf("lock-version %q: only PEP 751 lock-version 1 is read", v)
			}
		}
		if cur == nil {
			continue
		}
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
		if table == "[[packages.dependencies]]" {
			cur.depTables[len(cur.depTables)-1] += " " + key + " = " + value + ","
			continue
		}
		str := pylockString(value)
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
				cur.where = cmp.Or(pylockDepField(value, "url"), pylockDepField(value, "path"))
				cur.commit = pylockDepField(value, "commit-id")
			}
		case "[packages.vcs]", "[packages.directory]", "[packages.archive]":
			switch key {
			case "type":
				cur.vcsType = str
			case "url", "path":
				cur.where = cmp.Or(cur.where, str)
			case "commit-id":
				cur.commit = str
			}
		}
	}
	r := lockResult{eco: "pypi", graph: newGraph(false, true, "")}
	linked := false
	byName := map[string][]int{}
	nodes := make([]string, len(pkgs))
	// names that several entries from a source and without a version share: each is named by its commit, else its
	// path or URL, so they stay apart; a commit two repositories share is named with its URL too
	unversioned, commits := map[string]int{}, map[[2]string]int{}
	for _, p := range pkgs {
		if p.source != "" && p.version == "" {
			unversioned[pypiName(p.name)]++
			if p.commit != "" {
				commits[[2]string{pypiName(p.name), p.commit}]++
			}
		}
	}
	for i, p := range pkgs {
		version := p.version
		if version == "" && unversioned[pypiName(p.name)] > 1 {
			version = cmp.Or(p.commit, pylockWhere(p.where))
			if p.commit != "" && p.where != "" && commits[[2]string{pypiName(p.name), p.commit}] > 1 {
				version = pylockWhere(p.where) + "#" + p.commit
			}
		}
		switch {
		case p.name == "":
			continue
		case p.source == "vcs" && (p.vcsType == "git" || p.vcsType == ""):
			nodes[i] = r.skip(p.name, version, "a git dependency")
		case p.source == "vcs":
			nodes[i] = r.skip(p.name, version, "a "+p.vcsType+" checkout")
		case p.source != "":
			nodes[i] = r.skip(p.name, version, "a URL or local path")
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
		// each dependency's own keys, and the same dependency whole, its source selector's url or path in it
		own, whole := append(inlineTables(p.deps), p.depTables...), append(inlineTablesWhole(p.deps), p.depTables...)
		for k, dep := range own {
			name := pylockDepField(dep, "name")
			if name == "" {
				continue
			}
			version, index := pylockDepField(dep, "version"), pylockDepField(dep, "index")
			source, where, commit := "", "", ""
			if m := pylockDepSource.FindStringSubmatch(dep); m != nil {
				// vcs, directory or archive: only an entry from that source, at that url or path, at that commit
				source, where = m[1], cmp.Or(pylockDepField(whole[k], "url"), pylockDepField(whole[k], "path"))
				commit = pylockDepField(whole[k], "commit-id")
			}
			for _, j := range byName[pypiName(name)] {
				if (version == "" || pkgs[j].version == version) && (index == "" || pkgs[j].index == index) &&
					(source == "" || pkgs[j].source == source) && (where == "" || pkgs[j].where == where) &&
					(commit == "" || pkgs[j].commit == commit) {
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
