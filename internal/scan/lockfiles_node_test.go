package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// checkGraph scans files as a folder and checks each node's scope and parents (and note, when set).
func checkGraph(t *testing.T, files map[string]string, wants map[string]want) {
	t.Helper()
	fakeHome(t)
	inv, err := Folder(t.Context(), writeTree(t, files), FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for node, w := range wants {
		d := inv.Deps[node]
		if d == nil {
			t.Errorf("%s: not in the graph (have %v)", node, depKeys(inv))
			continue
		}
		if d.Scope != w.scope {
			t.Errorf("%s: scope %s, want %s", node, d.Scope, w.scope)
		}
		got, wantParents := slices.Clone(d.Parents), slices.Clone(w.parents)
		slices.Sort(got)
		slices.Sort(wantParents)
		if !slices.Equal(got, wantParents) {
			t.Errorf("%s: parents %q, want %q", node, d.Parents, w.parents)
		}
		if w.note != "" && !slices.ContainsFunc(d.Notes, func(n string) bool { return strings.Contains(n, w.note) }) {
			t.Errorf("%s: notes %q, want one with %q", node, d.Notes, w.note)
		}
	}
}

// parsed is what a lockfile parser returns, as sorted strings: the purls checked, and "name@version: reason" for
// what is not checked and what is kept.
func parsed(t *testing.T, file, body string) (entries, skipped, kept []string) {
	t.Helper()
	r, err := lockParserFor(file)([]byte(body))
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	entries = slices.Sorted(slices.Values(r.entries))
	for _, s := range r.skipped {
		skipped = append(skipped, s.Name+"@"+s.Version+": "+s.Reason)
	}
	for _, k := range r.kept {
		kept = append(kept, k.Name+"@"+k.Version+": "+k.Reason)
	}
	slices.Sort(skipped)
	slices.Sort(kept)
	return entries, skipped, kept
}

func checkParsed(t *testing.T, file, body string, entries, skipped, kept []string) {
	t.Helper()
	e, s, k := parsed(t, file, body)
	slices.Sort(entries)
	slices.Sort(skipped)
	slices.Sort(kept)
	if !slices.Equal(e, entries) {
		t.Errorf("entries\n got %q\nwant %q", e, entries)
	}
	if !slices.Equal(s, skipped) {
		t.Errorf("not checked\n got %q\nwant %q", s, skipped)
	}
	if kept != nil && !slices.Equal(k, kept) {
		t.Errorf("kept\n got %q\nwant %q", k, kept)
	}
}

// pnpmTwoDocuments is the shape pnpm 11 and later write: a first document locking pnpm itself, then the project's.
const pnpmTwoDocuments = `---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.25.1
        version: 12.25.1

packages:

  '@pnpm/exe.linux-x64@12.25.1':
    resolution: {integrity: sha512-a}

  pnpm@12.25.1:
    resolution: {integrity: sha512-b}

  semver@7.6.0:
    resolution: {integrity: sha512-c}

snapshots:

  '@pnpm/exe.linux-x64@12.25.1': {}

  pnpm@12.25.1:
    optionalDependencies:
      '@pnpm/exe.linux-x64': 12.25.1

  semver@7.6.0: {}

---
lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      rollup:
        specifier: ^4
        version: 4.20.0
      semver:
        specifier: ^7
        version: 7.6.0

  packages/a:
    dependencies:
      postcss:
        specifier: ^8
        version: 8.4.40

packages:

  postcss@8.4.40:
    resolution: {integrity: sha512-d}

  rollup@4.20.0:
    resolution: {integrity: sha512-e}

  semver@7.6.0:
    resolution: {integrity: sha512-c}

snapshots:

  postcss@8.4.40: {}

  rollup@4.20.0: {}

  semver@7.6.0: {}
`

// TestPNPMTwoDocuments reads both documents of a pnpm 11+ lockfile: the project's packages are checked, pnpm's own
// are kept for the SBOM, not checked, and are not orphans.
func TestPNPMTwoDocuments(t *testing.T) {
	checkParsed(t, "pnpm-lock.yaml", pnpmTwoDocuments,
		[]string{"pkg:npm/postcss@8.4.40", "pkg:npm/rollup@4.20.0", "pkg:npm/semver@7.6.0"}, nil,
		[]string{"@pnpm/exe.linux-x64@12.25.1: " + pnpmTooling, "pnpm@12.25.1: " + pnpmTooling})
	checkGraph(t, map[string]string{"pnpm-lock.yaml": pnpmTwoDocuments}, map[string]want{
		"pkg:npm/rollup@4.20.0":                 {scope: ScopeDirect},
		"pkg:npm/postcss@8.4.40":                {scope: ScopeDirect},
		"pkg:npm/semver@7.6.0":                  {scope: ScopeDirect},
		"vulnx:npm/pnpm@12.25.1":                {scope: ScopeDirect},
		"vulnx:npm/@pnpm/exe.linux-x64@12.25.1": {ScopeTransitive, []string{"vulnx:npm/pnpm@12.25.1"}, ""},
	})
}

// TestPNPMPackageIdentity reads a package keyed by a tarball URL, a path or a git host by the name and version
// fields pnpm writes for it.
func TestPNPMPackageIdentity(t *testing.T) {
	t.Run("v5 registry tarball", func(t *testing.T) {
		checkParsed(t, "pnpm-lock.yaml", `lockfileVersion: 5.4
specifiers:
  foo: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz
dependencies:
  foo: '@registry.npmjs.org/foo/-/foo-1.0.0.tgz'
packages:
  '@registry.npmjs.org/foo/-/foo-1.0.0.tgz':
    resolution: {tarball: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz}
    name: foo
    version: 1.0.0
    dev: false
  file:../localf:
    resolution: {directory: ../localf, type: directory}
    name: localf
    version: 2.0.0
  github.com/x/y/abc:
    resolution: {tarball: https://codeload.github.com/x/y/tar.gz/abc}
    name: gitdep
    version: 1.0.0
`, []string{"pkg:npm/foo@1.0.0"}, []string{"gitdep@1.0.0: a git dependency", "localf@2.0.0: a local path"}, nil)
	})
	t.Run("v6 tarballs, path and git host", func(t *testing.T) {
		checkParsed(t, "pnpm-lock.yaml", `lockfileVersion: '6.0'
dependencies:
  foo:
    specifier: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz
    version: '@registry.npmjs.org/foo/-/foo-1.0.0.tgz'
packages:
  '@registry.npmjs.org/foo/-/foo-1.0.0.tgz':
    resolution: {tarball: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz}
    name: foo
    version: 1.0.0
  '@example.com/bar-2.0.0.tgz':
    resolution: {tarball: https://example.com/bar-2.0.0.tgz}
    name: bar
    version: 2.0.0
  file:../localf:
    resolution: {directory: ../localf, type: directory}
    name: localf
    version: 2.0.0
  file:../f.tgz:
    resolution: {integrity: sha512-x, tarball: file:../f.tgz}
    name: ftar
    version: 3.0.0
  github.com/x/y/abc:
    resolution: {tarball: https://codeload.github.com/x/y/tar.gz/abc}
    name: gitdep
    version: 1.0.0
  /git-raw-commits@2.0.11:
    resolution: {integrity: sha512-y}
  /@jsonjoy.com/util@1.5.0:
    resolution: {integrity: sha512-z}
`, []string{"pkg:npm/foo@1.0.0", "pkg:npm/git-raw-commits@2.0.11", "pkg:npm/%40jsonjoy.com/util@1.5.0"},
			[]string{"bar@2.0.0: a tarball URL", "ftar@3.0.0: a local path", "gitdep@1.0.0: a git dependency", "localf@2.0.0: a local path"}, nil)
	})
	t.Run("v9 codeload", func(t *testing.T) {
		checkParsed(t, "pnpm-lock.yaml", `lockfileVersion: '9.0'
packages:
  gitdep@https://codeload.github.com/x/y/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/x/y/tar.gz/abc}
    version: 1.0.0
  tarb@https://example.com/tarb-1.0.0.tgz:
    resolution: {tarball: https://example.com/tarb-1.0.0.tgz}
    version: 1.0.0
`, nil, []string{"gitdep@1.0.0: a git dependency", "tarb@1.0.0: a tarball URL"}, nil)
	})
}

// TestYAMLLockfilesLinear reads a YAML lockfile with one huge mapping in linear time: yaml.v3 decoding it into a
// Go map checks every key against every other, which took minutes.
func TestYAMLLockfilesLinear(t *testing.T) {
	const n = 100_000
	var pnpm, berry strings.Builder
	pnpm.WriteString("lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: x}\n    dependencies:\n")
	berry.WriteString("__metadata:\n  version: 8\n\n\"a@npm:1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  dependencies:\n")
	for i := range n {
		fmt.Fprintf(&berry, "    p%d: \"npm:1\"\n", i)
		fmt.Fprintf(&pnpm, "      p%d: 1.0.0\n", i)
	}
	for file, body := range map[string]string{"pnpm-lock.yaml": pnpm.String(), "yarn.lock": berry.String()} {
		start := time.Now()
		entries, _, _ := parsed(t, file, body)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: %d dependencies read in %s", file, n, took)
		}
		if !slices.Equal(entries, []string{"pkg:npm/a@1.0.0"}) {
			t.Errorf("%s: entries %q", file, entries)
		}
	}
}

// TestYarnBerryResolution cuts a binding (::__archiveUrl=, which yarn writes for a registry whose tarball URLs are
// its own) off the version.
func TestYarnBerryResolution(t *testing.T) {
	checkParsed(t, "yarn.lock", `__metadata:
  version: 8

"axios@npm:^1.0.0":
  version: 1.6.0
  resolution: "axios@npm:1.6.0::__archiveUrl=https%3A%2F%2Fartifactory.example.com%2Fapi%2Fnpm%2Fnpm%2Faxios%2F-%2Faxios-1.6.0.tgz"

"@sc/priv@npm:^1.0.0":
  version: 1.2.3
  resolution: "@sc/priv@npm:1.2.3::__archiveUrl=https%3A%2F%2Fnpm.pkg.github.com%2Fpriv.tgz"

"resolve@patch:resolve@npm%3A^1.22.0#optional!builtin<compat/resolve>":
  version: 1.22.8
  resolution: "resolve@patch:resolve@npm%3A1.22.8%3A%3A__archiveUrl=https%253A%252F%252Fx#optional!builtin<compat/resolve>::version=1.22.8&hash=c3c19d"
`, []string{"pkg:npm/axios@1.6.0", "pkg:npm/%40sc/priv@1.2.3", "pkg:npm/resolve@1.22.8"}, nil, nil)
}

// berryCatalogs is a yarn 4 workspace whose dependencies name catalogs and a resolutions override.
const berryCatalogs = `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    eslint: "catalog:dev"
    jest: "catalog:"
    browserslist: "npm:^4.24.0"
    lodash: "npm:^4.17.0"
    ms: "catalog:"

"eslint@npm:^10.0.0":
  version: 10.17.0
  resolution: "eslint@npm:10.17.0"

"eslint@npm:9.0.0":
  version: 9.0.0
  resolution: "eslint@npm:9.0.0"

"jest@npm:^30.4.2":
  version: 30.5.2
  resolution: "jest@npm:30.5.2"
  dependencies:
    browserslist: "npm:^4.0.0"

"browserslist@npm:4.28.7":
  version: 4.28.7
  resolution: "browserslist@npm:4.28.7"

"browserslist@npm:3.0.0":
  version: 3.0.0
  resolution: "browserslist@npm:3.0.0"

"lodash@npm:4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"ms@npm:^2.1.0":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
`

// TestYarnBerryCatalogsAndResolutions keeps the edges of a catalog: dependency and of one a resolutions override
// replaced: by the only entry of its name, else by .yarnrc.yml's catalogs and package.json's resolutions.
func TestYarnBerryCatalogsAndResolutions(t *testing.T) {
	checkGraph(t, map[string]string{
		"yarn.lock":    berryCatalogs,
		".yarnrc.yml":  "catalog:\n  jest: ^30.4.2\n  ms: ^2.1.0\ncatalogs:\n  dev:\n    eslint: ^10.0.0\n  old:\n    eslint: 9.0.0\n",
		"package.json": `{"name": "app", "resolutions": {"browserslist": "4.28.7", "**/jest/browserslist": "4.28.7", "lodash@npm:^4.17.0": "4.17.21"}}`,
	}, map[string]want{
		"pkg:npm/eslint@10.17.0":      {scope: ScopeDirect},
		"pkg:npm/eslint@9.0.0":        {scope: ScopeTransitive},
		"pkg:npm/jest@30.5.2":         {scope: ScopeDirect},
		"pkg:npm/ms@2.1.3":            {scope: ScopeDirect}, // the only ms
		"pkg:npm/lodash@4.17.21":      {scope: ScopeDirect},
		"pkg:npm/browserslist@4.28.7": {ScopeDirect, []string{"pkg:npm/jest@30.5.2"}, ""},
		"pkg:npm/browserslist@3.0.0":  {scope: ScopeTransitive},
	})
}

// TestYarnClassicNPMProtocol reads foo@npm:^1.0.0 (the npm: protocol with a range, no alias) as foo, and an alias
// as the package it installs.
func TestYarnClassicNPMProtocol(t *testing.T) {
	checkParsed(t, "yarn.lock", `# yarn lockfile v1

foo@npm:^1.0.0:
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/foo/-/foo-1.2.3.tgz"

"@sc/bar@npm:^2.0.0":
  version "2.0.1"

baz@npm:1.x:
  version "1.4.0"

myal@npm:xml2js:
  version "0.6.2"

"other@npm:@sc/real@^3":
  version "3.1.0"

gitdep@https://github.com/x/y.git:
  version "1.0.0"
  resolved "https://github.com/x/y.git#abc"
`, []string{"pkg:npm/foo@1.2.3", "pkg:npm/%40sc/bar@2.0.1", "pkg:npm/baz@1.4.0", "pkg:npm/xml2js@0.6.2", "pkg:npm/%40sc/real@3.1.0"},
		[]string{"gitdep@1.0.0: a git dependency"}, nil)
}

// TestNPMLockPackages: a tarball URL no registry serves is not checked, as in lockfile v1, yarn and pnpm; a link
// to a package outside the project is a local package, not a workspace member; a workspace member is one whatever
// the order of its keys.
func TestNPMLockPackages(t *testing.T) {
	const lock = `{"lockfileVersion": 3, "packages": {
		"": {"name": "root", "workspaces": ["packages/*"], "dependencies": {"tar": "https://example.com/tar-1.0.0.tgz",
			"dl": "https://example.com/download?id=1", "gpr": "^1.0.0", "localf": "file:../localf"}},
		"node_modules/tar": {"version": "1.0.0", "resolved": "https://example.com/tar-1.0.0.tgz"},
		"node_modules/dl": {"version": "2.0.0", "resolved": "https://example.com/download?id=1"},
		"node_modules/gpr": {"version": "1.2.0", "resolved": "https://npm.pkg.github.com/download/@o/gpr/1.2.0/abc"},
		"node_modules/art": {"version": "3.0.0", "resolved": "https://art.example.com/api/npm/npm/art/-/art-3.0.0.tgz"},
		"node_modules/localf": {"resolved": "../localf", "link": true},
		"../localf": {"name": "localf", "version": "2.0.0", "dependencies": {"ms": "2.0.0"}},
		"node_modules/ms": {"version": "2.0.0"},
		"node_modules/zlib": {"resolved": "packages/zlib", "link": true},
		"packages/zlib": {"name": "zlib", "version": "0.1.0"},
		"node_modules/alib": {"resolved": "packages/alib", "link": true},
		"packages/alib": {"name": "alib", "version": "0.2.0"}}}`
	checkParsed(t, "package-lock.json", lock,
		[]string{"pkg:npm/gpr@1.2.0", "pkg:npm/art@3.0.0", "pkg:npm/ms@2.0.0"},
		[]string{"dl@2.0.0: a tarball URL", "tar@1.0.0: a tarball URL"},
		[]string{"alib@0.2.0: a workspace member of this project", "localf@2.0.0: a link to a local package",
			"zlib@0.1.0: a workspace member of this project"})
	checkGraph(t, map[string]string{"package-lock.json": lock}, map[string]want{
		"vulnx:npm/localf@2.0.0": {scope: ScopeDirect},
		"pkg:npm/ms@2.0.0":       {ScopeTransitive, []string{"vulnx:npm/localf@2.0.0"}, ""},
	})
}

// TestNPMLockRootsFromPackageJSON: a v2/v3 lockfile whose project entry lists no dependencies takes them from the
// package.json beside it.
func TestNPMLockRootsFromPackageJSON(t *testing.T) {
	checkGraph(t, map[string]string{
		"package-lock.json": `{"lockfileVersion": 3, "packages": {"": {"name": "x"},
			"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}}, "node_modules/b": {"version": "1.0.0"},
			"node_modules/a/node_modules/c": {"version": "1.0.0"}, "node_modules/c": {"version": "2.0.0"}}}`,
		"package.json": `{"dependencies": {"a": "1.0.0", "c": "^2"}}`,
	}, map[string]want{
		"pkg:npm/a@1.0.0": {scope: ScopeDirect},
		"pkg:npm/c@2.0.0": {scope: ScopeDirect},
		"pkg:npm/b@1.0.0": {ScopeTransitive, []string{"pkg:npm/a@1.0.0"}, ""},
		"pkg:npm/c@1.0.0": {scope: ScopeTransitive},
	})
}

// TestWorkspaceRoots: a yarn classic lockfile records no importers, so what a workspace member's package.json asks
// for is direct too: workspaces as an array or as {packages}, with * and ** globs.
func TestWorkspaceRoots(t *testing.T) {
	lock := "# yarn lockfile v1\n\nlodash@^4.17.0:\n  version \"4.17.21\"\n\nms@^2.1.0:\n  version \"2.1.3\"\n\n" +
		"debug@^4:\n  version \"4.3.4\"\n  dependencies:\n    ms \"^2.1.0\"\n\nreach@^0.1:\n  version \"0.1.0\"\n\n" +
		"deep@^1:\n  version \"1.0.0\"\n\norphan@^1:\n  version \"1.0.0\"\n"
	for name, ws := range map[string]string{"array": `["packages/*", "tools/**"]`, "object": `{"packages": ["packages/*", "tools/**"]}`} {
		t.Run(name, func(t *testing.T) {
			checkGraph(t, map[string]string{
				"yarn.lock":                           lock,
				"package.json":                        `{"private": true, "workspaces": ` + ws + `, "dependencies": {"lodash": "^4.17.0"}}`,
				"packages/a/package.json":             `{"name": "a", "dependencies": {"debug": "^4"}}`,
				"packages/b/package.json":             `{"name": "b", "devDependencies": {"reach": "^0.1"}}`,
				"tools/x/y/package.json":              `{"name": "y", "dependencies": {"deep": "^1"}}`,
				"tools/x/node_modules/z/package.json": `{"name": "z", "dependencies": {"orphan": "^1"}}`,
			}, map[string]want{
				"pkg:npm/lodash@4.17.21": {scope: ScopeDirect},
				"pkg:npm/debug@4.3.4":    {scope: ScopeDirect},
				"pkg:npm/reach@0.1.0":    {scope: ScopeDirect},
				"pkg:npm/deep@1.0.0":     {scope: ScopeDirect},
				"pkg:npm/ms@2.1.3":       {ScopeTransitive, []string{"pkg:npm/debug@4.3.4"}, ""},
				"pkg:npm/orphan@1.0.0":   {scope: ScopeTransitive},
			})
		})
	}
}

func TestWorkspaceMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, rel string
		want         bool
	}{
		{"packages/*", "packages/a", true},
		{"./packages/*", "packages/a", true},
		{"packages/*", "packages/a/b", false},
		{"packages/**", "packages/a/b", true},
		{"**/x", "a/b/x", true},
		{"packages/a", "packages/a", true},
		{"!packages/a", "packages/a", false},
		{"packages/*", "../localf", false},
	} {
		if got := workspaceMatch(c.pattern, c.rel); got != c.want {
			t.Errorf("workspaceMatch(%q, %q) = %v", c.pattern, c.rel, got)
		}
	}
}

// TestWorkspaceRootsStayInside does not read a workspace member a symlink takes out of the project.
func TestWorkspaceRootsStayInside(t *testing.T) {
	fakeHome(t)
	outside := writeTree(t, map[string]string{"package.json": `{"dependencies": {"orphan": "^1"}}`})
	root := writeTree(t, map[string]string{
		"yarn.lock":    "# yarn lockfile v1\n\norphan@^1:\n  version \"1.0.0\"\n\nlodash@^4:\n  version \"4.17.21\"\n",
		"package.json": `{"workspaces": ["packages/*"], "dependencies": {"lodash": "^4"}}`,
	})
	if err := os.MkdirAll(filepath.Join(root, "packages"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "packages", "evil")); err != nil {
		t.Skip(err)
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d := inv.Deps["pkg:npm/orphan@1.0.0"]; d == nil || d.Scope != ScopeTransitive {
		t.Errorf("orphan: %+v", d)
	}
}

// TestPNPMLinkVersion gives a pnpm link: (which records no version) its package.json's version.
func TestPNPMLinkVersion(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@me/b':
        specifier: workspace:*
        version: link:packages/b
      outside:
        specifier: link:../outside
        version: link:../outside
  packages/b:
    dependencies:
      '@me/c':
        specifier: workspace:*
        version: link:../c
packages: {}
`,
		"packages/b/package.json": `{"name": "@me/b", "version": "1.2.0"}`,
		"packages/c/package.json": `{"name": "@me/c", "version": "0.3.0"}`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"vulnx:npm/@me/b@1.2.0", "vulnx:npm/@me/c@0.3.0", "vulnx:npm/outside@"} {
		if d := inv.Deps[ref]; d == nil || d.Scope != ScopeDirect {
			t.Errorf("%s: %+v (have %v)", ref, d, depKeys(inv))
		}
	}
	for _, k := range inv.Kept {
		if k.Name == "@me/b" && k.Version != "1.2.0" {
			t.Errorf("kept %+v", k)
		}
	}
	if inv.Deps["vulnx:npm/@me/b@"] != nil {
		t.Errorf("the link is still listed with no version")
	}
}

// TestNPMLockLinks: a link is the package it links to: a workspace member (named by its link when its entry has
// no name), a local package outside the project (even in another project's node_modules), or a registry package
// installed elsewhere in node_modules (pnpm's layout).
func TestNPMLockLinks(t *testing.T) {
	checkParsed(t, "package-lock.json", `{"lockfileVersion": 2, "packages": {
		"": {"workspaces": ["a"], "dependencies": {"o": "file:../m/node_modules/n/o", "x": "^1"}},
		"a": {"dependencies": {"x": "^1"}},
		"node_modules/pkg-a": {"resolved": "a", "link": true},
		"../m/node_modules/n/o": {"version": "1.0.0"},
		"node_modules/o": {"resolved": "../m/node_modules/n/o", "link": true},
		"node_modules/x": {"resolved": "node_modules/.pnpm/x@1.0.0/node_modules/x", "link": true},
		"node_modules/.pnpm/x@1.0.0/node_modules/x": {"version": "1.0.0"}}}`,
		[]string{"pkg:npm/x@1.0.0"}, nil,
		[]string{"o@1.0.0: a link to a local package", "pkg-a@: a workspace member of this project"})
}

// TestNPMLockLinkOutsideNodeModules reads a link npm would not write (its key in no node_modules) without failing.
func TestNPMLockLinkOutsideNodeModules(t *testing.T) {
	checkParsed(t, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"": {"dependencies": {"x": "^1"}},
		"lnk": {"resolved": "a", "link": true},
		"node_modules/x": {"version": "1.0.0"}}}`,
		[]string{"pkg:npm/x@1.0.0"}, nil, []string{"lnk@: a link to a local package"})
}

// TestManifestSymlinkStaysInside reads no workspace member's or linked package's package.json that is a symlink out
// of the project.
func TestManifestSymlinkStaysInside(t *testing.T) {
	fakeHome(t)
	outside := writeTree(t, map[string]string{"package.json": `{"version": "9.9.9", "dependencies": {"orphan": "^1"}}`})
	root := writeTree(t, map[string]string{
		"yarn.lock":    "# yarn lockfile v1\n\norphan@^1:\n  version \"1.0.0\"\n\nlodash@^4:\n  version \"4.17.21\"\n",
		"package.json": `{"workspaces": ["packages/*"], "dependencies": {"lodash": "^4"}}`,
		"pnpm/pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      d:\n        specifier: workspace:*\n" +
			"        version: link:d\npackages: {}\n",
	})
	for _, d := range []string{"packages/m", "pnpm/d"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(root, d, "package.json")); err != nil {
			t.Skip(err)
		}
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d := inv.Deps["pkg:npm/orphan@1.0.0"]; d == nil || d.Scope != ScopeTransitive {
		t.Errorf("orphan: %+v", d)
	}
	if inv.Deps["vulnx:npm/d@9.9.9"] != nil || inv.Deps["vulnx:npm/d@"] == nil {
		t.Errorf("the link has the outside package.json's version (have %v)", depKeys(inv))
	}
}

// TestPNPMPeerContexts keeps the dependencies of each peer context of a package (a snapshot each from v9, a
// package entry each in v6): one does not replace another's.
func TestPNPMPeerContexts(t *testing.T) {
	fakeHome(t)
	for name, lock := range map[string]string{
		"v9": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1, version: 1.0.0(react@17.0.2)}
      b: {specifier: ^1, version: 1.0.0(react@18.2.0)}
packages:
  a@1.0.0: {resolution: {integrity: sha512-a}}
  b@1.0.0: {resolution: {integrity: sha512-b}}
  ui@1.0.0: {resolution: {integrity: sha512-u}}
  react@17.0.2: {resolution: {integrity: sha512-r}}
  react@18.2.0: {resolution: {integrity: sha512-s}}
snapshots:
  a@1.0.0(react@17.0.2):
    dependencies: {ui: 1.0.0(react@17.0.2)}
  b@1.0.0(react@18.2.0):
    dependencies: {ui: 1.0.0(react@18.2.0)}
  ui@1.0.0(react@17.0.2):
    dependencies: {react: 17.0.2}
  ui@1.0.0(react@18.2.0):
    dependencies: {react: 18.2.0}
  react@17.0.2: {}
  react@18.2.0: {}
`,
		"v6": `lockfileVersion: '6.0'
dependencies:
  a: {specifier: ^1, version: 1.0.0(react@17.0.2)}
  b: {specifier: ^1, version: 1.0.0(react@18.2.0)}
packages:
  /a@1.0.0(react@17.0.2):
    resolution: {integrity: sha512-a}
    dependencies: {ui: 1.0.0(react@17.0.2)}
  /b@1.0.0(react@18.2.0):
    resolution: {integrity: sha512-b}
    dependencies: {ui: 1.0.0(react@18.2.0)}
  /ui@1.0.0(react@17.0.2):
    resolution: {integrity: sha512-u}
    dependencies: {react: 17.0.2}
  /ui@1.0.0(react@18.2.0):
    resolution: {integrity: sha512-u}
    dependencies: {react: 18.2.0}
  /react@17.0.2: {resolution: {integrity: sha512-r}}
  /react@18.2.0: {resolution: {integrity: sha512-s}}
`,
	} {
		t.Run(name, func(t *testing.T) {
			checkGraph(t, map[string]string{"pnpm-lock.yaml": lock}, map[string]want{
				"pkg:npm/ui@1.0.0":     {ScopeTransitive, []string{"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"}, ""},
				"pkg:npm/react@17.0.2": {ScopeTransitive, []string{"pkg:npm/ui@1.0.0"}, ""},
				"pkg:npm/react@18.2.0": {ScopeTransitive, []string{"pkg:npm/ui@1.0.0"}, ""},
			})
		})
	}
}

// TestYarnBerryParentResolutions links a dependency a resolutions key a/b overrode to what that key names only
// under a (a scoped a too); b or **/b overrides it under any other.
func TestYarnBerryParentResolutions(t *testing.T) {
	lock := `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    x: "npm:1.0.0"
    y: "npm:1.0.0"
    "@s/z": "npm:1.0.0"
    w: "npm:1.0.0"

"x@npm:1.0.0":
  version: 1.0.0
  resolution: "x@npm:1.0.0"
  dependencies:
    b: "npm:^1"

"y@npm:1.0.0":
  version: 1.0.0
  resolution: "y@npm:1.0.0"
  dependencies:
    b: "npm:^1"

"@s/z@npm:1.0.0":
  version: 1.0.0
  resolution: "@s/z@npm:1.0.0"
  dependencies:
    b: "npm:^1"

"w@npm:1.0.0":
  version: 1.0.0
  resolution: "w@npm:1.0.0"
  dependencies:
    b: "npm:^1"

"b@npm:2.0.0":
  version: 2.0.0
  resolution: "b@npm:2.0.0"

"b@npm:3.0.0":
  version: 3.0.0
  resolution: "b@npm:3.0.0"

"b@npm:4.0.0":
  version: 4.0.0
  resolution: "b@npm:4.0.0"
`
	checkGraph(t, map[string]string{
		"yarn.lock":    lock,
		"package.json": `{"name": "app", "resolutions": {"**/b": "4.0.0", "x/b": "2.0.0", "y/b": "3.0.0", "@s/z/b": "3.0.0"}}`,
	}, map[string]want{
		"pkg:npm/b@2.0.0": {ScopeTransitive, []string{"pkg:npm/x@1.0.0"}, ""},
		"pkg:npm/b@3.0.0": {ScopeTransitive, []string{"pkg:npm/y@1.0.0", "pkg:npm/%40s/z@1.0.0"}, ""},
		"pkg:npm/b@4.0.0": {ScopeTransitive, []string{"pkg:npm/w@1.0.0"}, ""},
	})
}
