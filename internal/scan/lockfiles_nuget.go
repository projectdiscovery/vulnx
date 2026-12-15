package scan

// NuGet's packages.lock.json, read for a folder scan: every package restored for each target framework (and
// runtime), direct and transitive, with what each depends on.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
)

type nugetPackage struct {
	Type         string            `json:"type"` // Direct, Transitive, CentralTransitive or Project
	Resolved     string            `json:"resolved"`
	Dependencies map[string]string `json:"dependencies"`
}

// nugetLockName is whether a file name is a NuGet lockfile's: packages.lock.json, or packages.<project>.lock.json
// (a project's own, where several share a directory).
func nugetLockName(name string) bool {
	if name == "packages.lock.json" {
		return true
	}
	mid, ok := strings.CutPrefix(name, "packages.")
	mid, ok2 := strings.CutSuffix(mid, ".lock.json")
	return ok && ok2 && mid != "" && path.Base(name) == name
}

// nugetPurl is a NuGet package's purl: its id as written (ids compare without case), at the version restored.
func nugetPurl(name, version string) string {
	return fmt.Sprintf("pkg:nuget/%s@%s", url.PathEscape(name), purlVersion(version))
}

// parseNuGetLock reads packages.lock.json: "dependencies" holds a table per target framework ("net8.0", or
// "net8.0/win-x64" for a runtime), each package with its type, the version restored and what it depends on. A
// Project is another project in this repository: kept for the SBOM, not checked.
func parseNuGetLock(raw []byte) (lockResult, error) {
	var lock struct {
		Version      int                                `json:"version"`
		Dependencies map[string]map[string]nugetPackage `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "nuget", graph: newGraph(true, true, "")}
	for _, target := range sortedKeys(lock.Dependencies) {
		pkgs := lock.Dependencies[target]
		node := map[string]string{} // lower-cased id -> node, for this target
		for _, name := range sortedKeys(pkgs) {
			p := pkgs[name]
			n := ""
			switch {
			case strings.EqualFold(p.Type, "Project"):
				n = r.keep(name, p.Resolved, "a project in this repository")
			case p.Resolved == "":
				n = r.skip(name, "", "no version restored")
			default:
				n = r.add(nugetPurl(name, p.Resolved))
			}
			node[strings.ToLower(name)] = n
			if strings.EqualFold(p.Type, "Direct") || strings.EqualFold(p.Type, "Project") {
				r.graph.setDirect(n)
			}
		}
		for _, name := range sortedKeys(pkgs) {
			for _, dep := range sortedKeys(pkgs[name].Dependencies) {
				r.graph.edge(node[strings.ToLower(name)], node[strings.ToLower(dep)])
			}
		}
	}
	return r, nil
}
