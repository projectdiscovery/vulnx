package scan

// What only a folder scan's CycloneDX SBOM carries: the dependency graph, the components that are not checked,
// the native libraries bundled inside its packages and the container images it names.
//
// Properties, beside those CycloneDX describes:
//
//	every component  vulnx:scope        direct, transitive or unknown (no lockfile naming it records the graph):
//	                                    the strongest across the manifests naming it
//	                 vulnx:direct       "true" (scope direct) or "false" (scope transitive); absent when unknown
//	                 vulnx:manifest     each lockfile or manifest naming it, relative to the folder (repeated)
//	                 vulnx:direct_in    each manifest that asks for it itself (repeated)
//	                 vulnx:transitive_in  each manifest that has it only through another package (repeated); a
//	                                    manifest in neither does not record which
//	                 vulnx:parent       each component depending on it, by bom-ref (repeated; also in "dependencies")
//	                 vulnx:graph_note   what a manifest does not record about it, "path: why" (repeated)
//	                 vulnx:resolved_by  with --resolve: maven or gradle, the build tool that resolved its graph
//	                 vulnx:resolve_error  with --resolve: "path: why" resolving a manifest naming it failed (repeated)
//	                 vulnx:resolve_warning  with --resolve: "path: what" went wrong after it was resolved
//	not checked      vulnx:skipped      "true": a git, path or link dependency, an unpinned one, one of the
//	                                    project's own packages, or a native library with no release version
//	                 vulnx:skip_reason  why
//	                 vulnx:found_in     an MCP server's: each configuration file starting it
//	native library   vulnx:native       "true"; its parent package is vulnx:parent, its file vulnx:found_in
//	                 vulnx:version_source  versions.json, version string or file name
//	image            vulnx:found_in     each Dockerfile or Compose file naming it; vulnx:unresolved "true" when a
//	                                    variable in it has no value
//
// The metadata component (bom-ref "host") is the folder: type application, named by the folder's base name. It
// depends on every direct component. The document's own metadata.properties say what the SBOM does not cover:
//
//	vulnx:not_read       each file, directory or limit the scan could not read, "path: why" (repeated): a
//	                     component there is missing, so an SBOM with one is incomplete
//	vulnx:skipped_paths  what git ignore rules and nested repositories left out, as JSON:
//	                     {"ignored": 3, "nested_repositories": 1} (absent with --no-ignore, or when none)
//	vulnx:resolve_run    with --resolve, each build tool run as JSON (repeated): {"tool": "maven", "path": ".",
//	                     "status": "resolved" or "failed", "manifests": 2, "error": "...", "warning": "..."}
//	vulnx:too_many_components  present when the SBOM has more than MaxSBOMComponents components: "N (limit 50000)"
//
// A host scan's metadata carries vulnx:not_read too: there it also names what no reader covers.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref"`
	Group      string        `json:"group,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	CPE        string        `json:"cpe,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// sourceNoGraph is the note on a component no lockfile names: what found it records no dependency graph.
func sourceNoGraph(source string) string {
	return cmp.Or(source, "this source") + ": what is installed or built records no dependency graph"
}

// depProperties is how the folder's lockfiles depend on one component, by its purl or ref.
func (inv Inventory) depProperties(ref, source string) []cdxProperty {
	d := inv.Deps[ref]
	if d == nil || len(d.Manifests) == 0 {
		out := []cdxProperty{{"vulnx:scope", ScopeUnknown}, {"vulnx:graph_note", sourceNoGraph(source)}}
		if d != nil {
			for _, f := range d.FoundIn {
				out = append(out, cdxProperty{"vulnx:found_in", f})
			}
		}
		return out
	}
	out := []cdxProperty{{"vulnx:scope", d.Scope}}
	switch d.Scope {
	case ScopeDirect:
		out = append(out, cdxProperty{"vulnx:direct", "true"})
	case ScopeTransitive:
		out = append(out, cdxProperty{"vulnx:direct", "false"})
	}
	for _, m := range d.Manifests {
		out = append(out, cdxProperty{"vulnx:manifest", m})
	}
	for _, m := range d.DirectIn {
		out = append(out, cdxProperty{"vulnx:direct_in", m})
	}
	for _, m := range d.TransitiveIn {
		out = append(out, cdxProperty{"vulnx:transitive_in", m})
	}
	for _, f := range d.FoundIn {
		out = append(out, cdxProperty{"vulnx:found_in", f})
	}
	for _, p := range d.Parents {
		out = append(out, cdxProperty{"vulnx:parent", p})
	}
	for _, n := range d.Notes {
		out = append(out, cdxProperty{"vulnx:graph_note", n})
	}
	for _, by := range d.ResolvedBy {
		out = append(out, cdxProperty{"vulnx:resolved_by", by})
	}
	for _, e := range d.ResolveErrors {
		out = append(out, cdxProperty{"vulnx:resolve_error", e})
	}
	for _, e := range d.ResolveWarnings {
		out = append(out, cdxProperty{"vulnx:resolve_warning", e})
	}
	return out
}

// noteFoundIn records a file naming a component that is not checked and that no lockfile names (an MCP server a
// configuration starts), for its vulnx:found_in: its source ("mcp servers") is no file.
func (inv *Inventory) noteFoundIn(c Component, file string) {
	if inv.Deps == nil {
		inv.Deps = map[string]*Dep{}
	}
	ref := c.Ref()
	d := inv.Deps[ref]
	if d == nil {
		d = &Dep{Scope: ScopeUnknown}
		inv.Deps[ref] = d
	}
	if !slices.Contains(d.FoundIn, file) {
		d.FoundIn = append(d.FoundIn, file)
	}
}

// folderSubject is a folder SBOM's metadata component name: the folder's base name.
func folderSubject(name string) string {
	return cmp.Or(name, "folder")
}

// MaxSBOMComponents is the most components some SBOM readers accept: a larger SBOM is refused whole. vulnx still writes every component, with a warning and vulnx:too_many_components.
const MaxSBOMComponents = 50000

// sbomResolveRun is a --resolve build tool run, as vulnx:resolve_run's JSON.
type sbomResolveRun struct {
	Tool      string `json:"tool"`
	Path      string `json:"path"`
	Status    string `json:"status"` // resolved, failed
	Manifests int    `json:"manifests"`
	Error     string `json:"error,omitempty"`
	Warning   string `json:"warning,omitempty"`
}

// coverageProperties are the SBOM's metadata.properties: what the scan did not read, what a folder scan left out
// and each --resolve run, so a reader can tell a complete inventory from a partial one.
func (inv Inventory) coverageProperties(components int) ([]cdxProperty, error) {
	var out []cdxProperty
	for _, why := range inv.NotRead {
		if inv.folder && why == FolderNotRead {
			continue // what a folder scan never covers, in every SBOM: no sign of a partial one
		}
		out = append(out, cdxProperty{"vulnx:not_read", maskHomes(why)})
	}
	if sk := inv.Skipped; sk != nil && (sk.Ignored > 0 || sk.Repositories > 0) {
		value, err := json.Marshal(struct {
			Ignored      int `json:"ignored"`
			Repositories int `json:"nested_repositories"`
		}{sk.Ignored, sk.Repositories})
		if err != nil {
			return nil, err
		}
		out = append(out, cdxProperty{"vulnx:skipped_paths", string(value)})
	}
	for _, run := range inv.Resolved {
		r := sbomResolveRun{Tool: run.Tool, Path: run.Path, Status: "resolved", Manifests: run.Manifests, Error: run.Err, Warning: run.Warning}
		if run.Err != "" {
			r.Status = "failed"
		}
		value, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		out = append(out, cdxProperty{"vulnx:resolve_run", string(value)})
	}
	if components > MaxSBOMComponents {
		out = append(out, cdxProperty{"vulnx:too_many_components", fmt.Sprintf("%d (limit %d)", components, MaxSBOMComponents)})
	}
	return out, nil
}

// purlName is a name a purl can carry without escaping surprises; anything else (a URL, a path) gets no purl.
var purlName = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._/:+~-]*$`)

// skippedPurl is the versionless purl of a dependency that is not checked, when its ecosystem and name allow one:
// what it is, not a version anyone should judge.
func skippedPurl(c Component) string {
	eco := manifestEcosystem(c.Source)
	if eco == "" || !purlName.MatchString(c.Name) {
		return ""
	}
	switch eco {
	case "npm":
		return strings.TrimSuffix(npmPurl(c.Name, "0"), "@0")
	case "maven":
		group, artifact, ok := strings.Cut(c.Name, ":")
		if !ok {
			return ""
		}
		return "pkg:maven/" + url.PathEscape(group) + "/" + url.PathEscape(artifact)
	case "pypi":
		return "pkg:pypi/" + pypiName(c.Name)
	case "composer":
		return "pkg:composer/" + strings.ToLower(c.Name)
	case "golang":
		return "pkg:golang/" + c.Name
	}
	return "pkg:" + eco + "/" + url.PathEscape(c.Name)
}

// nativeRef is a bundled native library's bom-ref: by its parent package (or its file, with none) and version.
func nativeRef(l NativeLib) string {
	return "vulnx:native/" + cmp.Or(l.Parent, l.Path) + "/" + l.Name + "@" + l.Version
}

// folderComponents adds a folder SBOM's other components to the checked ones (each already carrying its graph
// properties) and builds the dependency graph between all of them.
func (inv Inventory) folderComponents(components []cdxComponent) ([]cdxComponent, []cdxDependency) {
	index := map[string]int{}
	for i, c := range components {
		index[c.BOMRef] = i
	}
	// what was read but not checked: listed as such, or kept for the SBOM only
	for _, c := range append(slices.Clone(inv.NotAssessed), inv.Kept...) {
		ref := c.Ref()
		if i, ok := index[ref]; ok {
			if src := (cdxProperty{"vulnx:source", c.Source}); !slices.Contains(components[i].Properties, src) {
				components[i].Properties = append(components[i].Properties, src)
			}
			continue
		}
		reason := c.Reason
		if reason == "" {
			reason = "no exact identifier"
		}
		sc := cdxComponent{Type: "library", BOMRef: ref, Name: c.Name, Version: c.Version, PURL: skippedPurl(c),
			Properties: []cdxProperty{{"vulnx:source", c.Source}, {"vulnx:skipped", "true"}, {"vulnx:skip_reason", reason}}}
		if manifestEcosystem(c.Source) == "maven" {
			sc.Group, sc.Name, _ = strings.Cut(c.Name, ":")
		}
		sc.Properties = append(sc.Properties, inv.depProperties(ref, c.Source)...)
		index[ref] = len(components)
		components = append(components, sc)
	}
	children := map[string][]string{}
	for ref, d := range inv.Deps {
		if _, ok := index[ref]; !ok {
			continue
		}
		for _, p := range d.Parents {
			if _, ok := index[p]; ok {
				children[p] = append(children[p], ref)
			}
		}
		if d.Scope == ScopeDirect {
			children["host"] = append(children["host"], ref)
		}
	}
	for _, l := range inv.Bundled {
		ref := nativeRef(l)
		if _, ok := index[ref]; ok {
			continue
		}
		nc := cdxComponent{Type: "library", BOMRef: ref, Name: l.Name, Version: l.Version, Properties: []cdxProperty{
			{"vulnx:source", "bundled native libraries"}, {"vulnx:native", "true"}, {"vulnx:found_in", l.Path}}}
		if l.Version != "" && l.Reason == "" {
			nc.PURL = "pkg:generic/" + url.PathEscape(l.Name) + "@" + purlVersion(l.Version)
		}
		if l.How != "" {
			nc.Properties = append(nc.Properties, cdxProperty{"vulnx:version_source", l.How})
		}
		if l.Reason != "" {
			nc.Properties = append(nc.Properties, cdxProperty{"vulnx:skipped", "true"}, cdxProperty{"vulnx:skip_reason", l.Reason})
		}
		if _, ok := index[l.Parent]; ok {
			nc.Properties = append(nc.Properties, cdxProperty{"vulnx:scope", ScopeTransitive},
				cdxProperty{"vulnx:direct", "false"}, cdxProperty{"vulnx:parent", l.Parent})
			children[l.Parent] = append(children[l.Parent], ref)
		} else {
			nc.Properties = append(nc.Properties, cdxProperty{"vulnx:scope", ScopeUnknown},
				cdxProperty{"vulnx:graph_note", l.Path + ": no package in the folder claims this file"})
		}
		index[ref] = len(components)
		components = append(components, nc)
	}
	for _, im := range inv.Images {
		ic := cdxComponent{Type: "container", BOMRef: "vulnx:image/" + im.Ref, Name: im.Ref,
			Properties: []cdxProperty{{"vulnx:source", "images"}}}
		for _, f := range im.Files {
			ic.Properties = append(ic.Properties, cdxProperty{"vulnx:found_in", f})
		}
		if im.Unresolved {
			ic.Properties = append(ic.Properties, cdxProperty{"vulnx:unresolved", "true"})
		}
		if _, ok := index[ic.BOMRef]; !ok {
			index[ic.BOMRef] = len(components)
			components = append(components, ic)
		}
	}
	var deps []cdxDependency
	for _, ref := range sortedKeys(children) {
		on := children[ref]
		sort.Strings(on)
		deps = append(deps, cdxDependency{Ref: ref, DependsOn: slices.Compact(on)})
	}
	return components, deps
}
