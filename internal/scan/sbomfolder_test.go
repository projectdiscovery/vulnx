package scan

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

type sbomDoc struct {
	Components []struct {
		Type       string `json:"type"`
		BOMRef     string `json:"bom-ref"`
		Group      string `json:"group"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		PURL       string `json:"purl"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

func (d sbomDoc) props(ref string) map[string][]string {
	for _, c := range d.Components {
		if c.BOMRef == ref {
			out := map[string][]string{}
			for _, p := range c.Properties {
				out[p.Name] = append(out[p.Name], p.Value)
			}
			return out
		}
	}
	return nil
}

func (d sbomDoc) dependsOn(ref string) []string {
	for _, dep := range d.Dependencies {
		if dep.Ref == ref {
			return dep.DependsOn
		}
	}
	return nil
}

// TestFolderSBOM writes a folder's SBOM: every component's scope and manifests with the dependency graph, the
// dependencies not checked (a git one, an unpinned one, a workspace member) kept with why, the native libraries
// bundled in a package under it, and the images its Dockerfile names.
func TestFolderSBOM(t *testing.T) {
	fakeHome(t)
	libvips := "node_modules/@img/sharp-libvips-linux-x64/"
	root := writeTree(t, map[string]string{
		"package-lock.json": `{"lockfileVersion": 3, "packages": {
			"": {"dependencies": {"express": "^4", "fromgit": "github:o/r"}},
			"node_modules/express": {"version": "4.18.2", "dependencies": {"qs": "^6"}},
			"node_modules/qs": {"version": "6.11.0"},
			"node_modules/fromgit": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/r.git#abc"},
			"node_modules/@img/sharp-libvips-linux-x64": {"version": "1.0.4"},
			"node_modules/lib": {"resolved": "packages/lib", "link": true},
			"packages/lib": {"name": "lib", "version": "0.1.0"}}}`,
		libvips + "package.json":  `{"name": "@img/sharp-libvips-linux-x64", "version": "1.0.4"}`,
		libvips + "versions.json": `{"webp": "1.4.0"}`,
		"api/requirements.txt":    "django==3.2.0\nflask>=2\n",
		"Dockerfile":              "FROM python:3.12-slim\nFROM ${BASE}\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := inv.CycloneDX(time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	var doc sbomDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	express, qs, sharp := "pkg:npm/express@4.18.2", "pkg:npm/qs@6.11.0", "pkg:npm/%40img/sharp-libvips-linux-x64@1.0.4"
	if p := doc.props(express); !slices.Equal(p["vulnx:scope"], []string{"direct"}) || !slices.Equal(p["vulnx:manifest"], []string{"package-lock.json"}) {
		t.Errorf("express: %v", p)
	}
	if p := doc.props(qs); !slices.Equal(p["vulnx:scope"], []string{"transitive"}) || !slices.Equal(p["vulnx:parent"], []string{express}) {
		t.Errorf("qs: %v", p)
	}
	if p := doc.props("pkg:pypi/django@3.2.0"); !slices.Equal(p["vulnx:scope"], []string{"unknown"}) || len(p["vulnx:graph_note"]) != 1 {
		t.Errorf("django: %v", p)
	}
	for ref, reason := range map[string]string{
		"vulnx:npm/fromgit@1.0.0": "a git dependency",
		"vulnx:pypi/flask@":       "no version pinned",
		"vulnx:npm/lib@0.1.0":     "a link to a local package",
	} {
		p := doc.props(ref)
		if !slices.Equal(p["vulnx:skipped"], []string{"true"}) || !slices.Equal(p["vulnx:skip_reason"], []string{reason}) || len(p["vulnx:scope"]) != 1 {
			t.Errorf("%s: %v", ref, p)
		}
	}
	for _, c := range doc.Components {
		if c.BOMRef == "vulnx:pypi/flask@" && c.PURL != "pkg:pypi/flask" {
			t.Errorf("flask's purl %q", c.PURL)
		}
	}
	webp := "vulnx:native/" + sharp + "/libwebp@1.4.0"
	if p := doc.props(webp); !slices.Equal(p["vulnx:native"], []string{"true"}) || !slices.Equal(p["vulnx:parent"], []string{sharp}) ||
		!slices.Equal(p["vulnx:version_source"], []string{"versions.json"}) {
		t.Errorf("libwebp: %v", p)
	}
	if on := doc.dependsOn(sharp); !slices.Contains(on, webp) {
		t.Errorf("%s depends on %v", sharp, on)
	}
	if on := doc.dependsOn(express); !slices.Equal(on, []string{qs}) {
		t.Errorf("express depends on %v", on)
	}
	if on := doc.dependsOn("host"); !slices.Contains(on, express) || !slices.Contains(on, "vulnx:npm/fromgit@1.0.0") || slices.Contains(on, qs) {
		t.Errorf("the folder depends on %v", on)
	}
	if p := doc.props("vulnx:image/python:3.12-slim"); !slices.Equal(p["vulnx:found_in"], []string{"Dockerfile"}) {
		t.Errorf("image: %v", p)
	}
	if p := doc.props("vulnx:image/${BASE}"); !slices.Equal(p["vulnx:unresolved"], []string{"true"}) {
		t.Errorf("unresolved image: %v", p)
	}
	// every ref the graph names is a component
	refs := map[string]bool{"host": true}
	for _, c := range doc.Components {
		refs[c.BOMRef] = true
	}
	for _, dep := range doc.Dependencies {
		for _, r := range append([]string{dep.Ref}, dep.DependsOn...) {
			if !refs[r] {
				t.Errorf("dependency ref %s is no component", r)
			}
		}
	}
}

// TestHostSBOMUnchanged writes a host scan's SBOM as before: no graph, no scope, nothing it did not check.
func TestHostSBOMUnchanged(t *testing.T) {
	inv := Inventory{Entries: []string{"pkg:npm/lodash@4.17.20"}, EntrySource: map[string]string{"pkg:npm/lodash@4.17.20": "npm"},
		NotAssessed: []Component{{Name: "thing", Source: "homebrew"}}, Images: []Image{{Ref: "alpine:3", Files: []string{"Dockerfile"}}},
		Deps: map[string]*Dep{"pkg:npm/lodash@4.17.20": {Scope: ScopeDirect}}}
	raw, err := inv.CycloneDX(time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	var doc sbomDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || len(doc.Dependencies) != 0 || doc.props("pkg:npm/lodash@4.17.20")["vulnx:scope"] != nil {
		t.Errorf("%s", raw)
	}
}
