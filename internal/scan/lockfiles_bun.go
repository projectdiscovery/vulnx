package scan

// bun.lock, bun's text lockfile (bun 1.2 and later): JSON with trailing commas. "workspaces" holds what the project
// and each workspace member ask for; "packages" holds every installed package by its place in node_modules
// ("a", "a/b" for b nested under a, "@s/a/@s/b" with scopes), each an array whose first element is the
// descriptor installed (name@version, name@workspace:path, name@github:..., name@file:...).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// bunWorkspace is one entry of bun.lock's "workspaces": the project ("") or a member, by its path.
type bunWorkspace struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

func (w bunWorkspace) deps() []string {
	set := map[string]bool{}
	for _, m := range []map[string]string{w.Dependencies, w.DevDependencies, w.OptionalDependencies, w.PeerDependencies} {
		for k := range m {
			set[k] = true
		}
	}
	return sortedKeys(set)
}

// bunInfo is the object in a package's array: what it depends on.
type bunInfo struct {
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// bunLock is bun.lock's top level.
type bunLock struct {
	LockfileVersion *int                         `json:"lockfileVersion"`
	Workspaces      map[string]bunWorkspace      `json:"workspaces"`
	Packages        map[string][]json.RawMessage `json:"packages"`
}

// jsonTrailingCommas removes the commas JSON forbids before a closing } or ], outside strings, and // and /* */
// comments: what bun.lock (JSONC) may hold that encoding/json does not read.
func jsonTrailingCommas(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inString, escaped := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
		case c == '/' && i+1 < len(raw) && raw[i+1] == '/':
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
			i--
			continue
		case c == '/' && i+1 < len(raw) && raw[i+1] == '*':
			end := bytes.Index(raw[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 3
			continue
		case c == '}' || c == ']':
			// drop a comma left before this, with the space after it
			j := len(out) - 1
			for j >= 0 && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j--
			}
			if j >= 0 && out[j] == ',' {
				out = append(out[:j], out[j+1:]...)
			}
		}
		out = append(out, c)
	}
	return out
}

// bunSegments splits a package's key into the names on its node_modules path: "@s/a/b" is [@s/a b].
func bunSegments(key string) []string {
	parts := strings.Split(key, "/")
	var names []string
	for i := 0; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			names = append(names, parts[i]+"/"+parts[i+1])
			i++
			continue
		}
		names = append(names, parts[i])
	}
	return names
}

// bunMaxKeyDepth bounds the slashes in a package's key: node_modules nested deeper than any install makes, which
// would make finding each dependency quadratic in the key's length.
const bunMaxKeyDepth = 256

// bunLocalTarball is whether a descriptor's version is a tarball on disk, which bun 1.3 writes as the path given
// (./foo.tgz) without file:.
func bunLocalTarball(how string) bool {
	if strings.HasPrefix(how, "./") || strings.HasPrefix(how, "../") || strings.HasPrefix(how, "/") || strings.HasPrefix(how, "~") {
		return true
	}
	// a bare file name (foo.tgz), not a registry version that ends so (1.2.3-build.tgz)
	return (strings.HasSuffix(how, ".tgz") || strings.HasSuffix(how, ".tar.gz")) && !bunVersion.MatchString(how)
}

// bunVersion is a whole registry version: semver, with its prerelease and build parts (1.2.3-build.tgz is one;
// 1.0.0.tgz is a file).
var bunVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// parseBunLock reads bun.lock. Each package's dependency is found the way node finds it: in the package's own
// node_modules first, then in each enclosing one, then at the top.
func parseBunLock(raw []byte) (lockResult, error) {
	var lock bunLock
	if err := json.Unmarshal(jsonTrailingCommas(raw), &lock); err != nil {
		return lockResult{}, err
	}
	if lock.LockfileVersion == nil || lock.Packages == nil && lock.Workspaces == nil {
		return lockResult{}, fmt.Errorf("bun.lock has no lockfileVersion, workspaces or packages")
	}
	r := lockResult{eco: "npm", graph: newGraph(true, true, "")}
	node := map[string]string{}    // package key -> node
	deps := map[string][]string{}  // package key -> the names it depends on
	members := map[string]string{} // workspace path -> the member's package key
	for _, key := range sortedKeys(lock.Packages) {
		if strings.Count(key, "/") > bunMaxKeyDepth {
			return lockResult{}, fmt.Errorf("bun.lock: package %.80q... is nested too deep to be node_modules", key)
		}
		entry := lock.Packages[key]
		if len(entry) == 0 {
			continue
		}
		var desc string
		if json.Unmarshal(entry[0], &desc) != nil || desc == "" {
			continue
		}
		name, how := splitDescriptor(desc)
		if name == "" {
			name = bunSegments(key)[len(bunSegments(key))-1]
		}
		var info bunInfo
		for _, e := range entry[1:] {
			if len(e) > 0 && e[0] == '{' {
				_ = json.Unmarshal(e, &info)
				break
			}
		}
		set := map[string]bool{}
		for _, m := range []map[string]string{info.Dependencies, info.OptionalDependencies, info.PeerDependencies} {
			for k := range m {
				set[k] = true
			}
		}
		deps[key] = sortedKeys(set)
		switch {
		case strings.HasPrefix(how, "workspace:"):
			p := strings.TrimPrefix(how, "workspace:")
			members[p] = key
			n := r.keep(name, lock.Workspaces[p].Version, "a workspace member of this project")
			r.graph.setDirect(n)
			node[key] = n
		case bunLocalTarball(how):
			node[key] = r.skip(name, "", "a local path")
		case npmVersionSource(how) != "":
			node[key] = r.skip(name, "", npmVersionSource(how))
		case how == "":
			node[key] = r.skip(name, "", "no version in the lockfile")
		default:
			node[key] = r.add(npmPurl(name, strings.TrimPrefix(how, "npm:")))
		}
	}
	// find is the key a dependency of the package at key resolves to ("" for the project's top level)
	find := func(key, dep string) (string, bool) {
		path := bunSegments(key)
		if key == "" {
			path = nil
		}
		for i := len(path); i >= 0; i-- {
			k := strings.Join(append(append([]string{}, path[:i]...), dep), "/")
			if _, ok := node[k]; ok {
				return k, true
			}
		}
		return "", false
	}
	for _, key := range sortedKeys(deps) {
		for _, dep := range deps[key] {
			if child, ok := find(key, dep); ok {
				r.graph.edge(node[key], node[child])
			}
		}
	}
	for _, p := range sortedKeys(lock.Workspaces) {
		w := lock.Workspaces[p]
		key, own := members[p]
		if p == "" {
			own = true
		}
		if !own {
			continue
		}
		for _, dep := range w.deps() {
			if child, ok := find(key, dep); ok {
				r.graph.setDirect(node[child])
				r.graph.edge(node[key], node[child])
			}
		}
	}
	return r, nil
}
