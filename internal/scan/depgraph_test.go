package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeTree writes files (relative path -> body) under a new folder and returns it.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// want is a node's expected scope and parents ("" parents: none recorded); note, when set, is a substring one of
// its graph notes holds.
type want struct {
	scope   string
	parents []string
	note    string
}

// TestDependencyGraph reads each lockfile format's graph through a folder scan (so a manifest beside it is read
// too): each package direct or transitive, with the packages depending on it, and a note where the format does
// not say.
func TestDependencyGraph(t *testing.T) {
	fakeHome(t)
	for _, c := range []struct {
		name  string
		files map[string]string
		want  map[string]want
	}{
		{"npm v3 with a workspace", map[string]string{"package-lock.json": `{"lockfileVersion": 3, "packages": {
			"": {"name": "app", "dependencies": {"express": "^4"}, "devDependencies": {"jest": "^29"}, "workspaces": ["packages/*"]},
			"node_modules/express": {"version": "4.18.2", "dependencies": {"qs": "^6"}},
			"node_modules/express/node_modules/qs": {"version": "6.5.0"},
			"node_modules/jest": {"version": "29.0.0", "dependencies": {"qs": "^6.5", "missing-peer": "^1"}},
			"node_modules/qs": {"version": "6.11.0"},
			"node_modules/lib": {"resolved": "packages/lib", "link": true},
			"packages/lib": {"name": "lib", "version": "0.1.0", "dependencies": {"left-pad": "^1"}},
			"node_modules/left-pad": {"version": "1.3.0"}}}`},
			map[string]want{
				"pkg:npm/express@4.18.2": {scope: ScopeDirect},
				"pkg:npm/jest@29.0.0":    {scope: ScopeDirect},
				"pkg:npm/qs@6.5.0":       {ScopeTransitive, []string{"pkg:npm/express@4.18.2"}, ""},
				"pkg:npm/qs@6.11.0":      {ScopeTransitive, []string{"pkg:npm/jest@29.0.0"}, ""},
				"pkg:npm/left-pad@1.3.0": {ScopeDirect, []string{"vulnx:npm/lib@0.1.0"}, ""},
				"vulnx:npm/lib@0.1.0":    {scope: ScopeDirect},
			}},
		{"npm v1 with package.json", map[string]string{
			"package-lock.json": `{"lockfileVersion": 1, "dependencies": {
				"express": {"version": "4.17.1", "requires": {"qs": "6.7.0"}, "dependencies": {"qs": {"version": "6.7.0"}}},
				"qs": {"version": "6.11.0"}}}`,
			"package.json": `{"dependencies": {"express": "^4.17.0", "qs": "^6.11.0"}}`},
			map[string]want{
				"pkg:npm/express@4.17.1": {scope: ScopeDirect},
				"pkg:npm/qs@6.11.0":      {scope: ScopeDirect},
				"pkg:npm/qs@6.7.0":       {ScopeTransitive, []string{"pkg:npm/express@4.17.1"}, ""},
			}},
		{"npm v1 without package.json", map[string]string{
			"package-lock.json": `{"lockfileVersion": 1, "dependencies": {
				"express": {"version": "4.17.1", "requires": {"qs": "6.7.0"}, "dependencies": {"qs": {"version": "6.7.0"}}}}}`},
			map[string]want{
				"pkg:npm/express@4.17.1": {scope: ScopeDirect}, // nothing depends on it: something asks for it
				"pkg:npm/qs@6.7.0":       {ScopeUnknown, []string{"pkg:npm/express@4.17.1"}, "no readable package.json"},
			}},
		{"yarn classic", map[string]string{
			"package.json": `{"dependencies": {"@scope/pkg": "^1.1.0", "lodash": "^4.17.0"}}`,
			"yarn.lock": "# yarn lockfile v1\n\n\"@scope/pkg@^1.0.0\", \"@scope/pkg@^1.1.0\":\n  version \"1.2.0\"\n  dependencies:\n    lodash \"^4.17.0\"\n" +
				"    gitdep \"git+https://github.com/o/r.git\"\n\nlodash@^4.17.0:\n  version \"4.17.20\"\n\n" +
				"\"gitdep@git+https://github.com/o/r.git\":\n  version \"0.0.1\"\n  resolved \"git+https://github.com/o/r.git#abc\"\n"},
			map[string]want{
				"pkg:npm/%40scope/pkg@1.2.0": {scope: ScopeDirect},
				"pkg:npm/lodash@4.17.20":     {ScopeDirect, []string{"pkg:npm/%40scope/pkg@1.2.0"}, ""},
				"vulnx:npm/gitdep@0.0.1":     {ScopeTransitive, []string{"pkg:npm/%40scope/pkg@1.2.0"}, ""},
			}},
		{"yarn berry", map[string]string{"yarn.lock": `__metadata:
  version: 6

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    lodash: "npm:^4.17.0"

"lodash@npm:^4.17.0":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  dependencies:
    ms: "npm:^2"

"ms@npm:^2":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
`}, map[string]want{
			"pkg:npm/lodash@4.17.21": {scope: ScopeDirect},
			"pkg:npm/ms@2.1.3":       {ScopeTransitive, []string{"pkg:npm/lodash@4.17.21"}, ""},
		}},
		{"pnpm v9", map[string]string{"pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: ^4
        version: 4.18.2(supports-color@8.0.0)
      local:
        specifier: link:../local
        version: link:../local
packages:
  express@4.18.2:
    resolution: {integrity: x}
  qs@6.11.0:
    resolution: {integrity: y}
snapshots:
  express@4.18.2(supports-color@8.0.0):
    dependencies:
      qs: 6.11.0
  qs@6.11.0: {}
`}, map[string]want{
			"pkg:npm/express@4.18.2": {scope: ScopeDirect},
			"pkg:npm/qs@6.11.0":      {ScopeTransitive, []string{"pkg:npm/express@4.18.2"}, ""},
			"vulnx:npm/local@":       {scope: ScopeDirect},
		}},
		{"pnpm v6", map[string]string{"pnpm-lock.yaml": `lockfileVersion: '6.0'
dependencies:
  express:
    specifier: ^4
    version: 4.18.2
packages:
  /express@4.18.2:
    resolution: {integrity: x}
    dependencies:
      qs: 6.11.0
  /qs@6.11.0:
    resolution: {integrity: y}
`}, map[string]want{
			"pkg:npm/express@4.18.2": {scope: ScopeDirect},
			"pkg:npm/qs@6.11.0":      {ScopeTransitive, []string{"pkg:npm/express@4.18.2"}, ""},
		}},
		{"pnpm v5", map[string]string{"pnpm-lock.yaml": `lockfileVersion: 5.4
specifiers:
  express: ^4
dependencies:
  express: 4.18.2_react@18.2.0
packages:
  /express/4.18.2_react@18.2.0:
    resolution: {integrity: x}
    dependencies:
      qs: 6.11.0
  /qs/6.11.0:
    resolution: {integrity: y}
`}, map[string]want{
			"pkg:npm/express@4.18.2": {scope: ScopeDirect},
			"pkg:npm/qs@6.11.0":      {ScopeTransitive, []string{"pkg:npm/express@4.18.2"}, ""},
		}},
		{"poetry with pyproject.toml", map[string]string{
			"pyproject.toml": "[tool.poetry.dependencies]\npython = \"^3.10\"\nrequests = \"^2.31\"\n\n[tool.poetry.group.dev.dependencies]\npytest = \"^8\"\n",
			"poetry.lock": "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n\n[package.dependencies]\nurllib3 = \">=1.21.1,<3\"\n\"charset-normalizer\" = \">=2\"\n\n" +
				"[[package]]\nname = \"urllib3\"\nversion = \"2.0.7\"\n\n[[package]]\nname = \"charset_normalizer\"\nversion = \"3.3.2\"\n\n" +
				"[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\n\n[package.dependencies]\nurllib3 = [\n    {version = \">=1\", markers = \"x\"},\n]\n"},
			map[string]want{
				"pkg:pypi/requests@2.31.0":          {scope: ScopeDirect},
				"pkg:pypi/pytest@8.0.0":             {scope: ScopeDirect},
				"pkg:pypi/urllib3@2.0.7":            {ScopeTransitive, []string{"pkg:pypi/requests@2.31.0", "pkg:pypi/pytest@8.0.0"}, ""},
				"pkg:pypi/charset-normalizer@3.3.2": {ScopeTransitive, []string{"pkg:pypi/requests@2.31.0"}, ""},
			}},
		{"uv", map[string]string{"uv.lock": `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "requests" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3", marker = "python_version >= '3.8'" }]

[[package]]
name = "urllib3"
version = "2.0.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
`}, map[string]want{
			"pkg:pypi/requests@2.31.0": {scope: ScopeDirect},
			"pkg:pypi/pytest@8.0.0":    {scope: ScopeDirect},
			"pkg:pypi/urllib3@2.0.7":   {ScopeTransitive, []string{"pkg:pypi/requests@2.31.0"}, ""},
		}},
		{"uv with two versions of a name", map[string]string{"uv.lock": `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "numpy", version = "1.24.4", source = { registry = "https://pypi.org/simple" }, marker = "python_full_version < '3.9'" },
    { name = "numpy", version = "2.0.2", source = { registry = "https://pypi.org/simple" }, marker = "python_full_version >= '3.9'" },
]

[[package]]
name = "numpy"
version = "1.24.4"
source = { registry = "https://artifactory.example.com/artifactory/api/pypi/pypi-virtual/simple" }

[[package]]
name = "numpy"
version = "2.0.2"
source = { registry = "https://artifactory.example.com/artifactory/api/pypi/pypi-virtual/simple" }
dependencies = [{ name = "tzdata", marker = "os_name == 'nt' and python_version >= '3.9'" }]

[[package]]
name = "tzdata"
version = "2024.1"
source = { registry = "https://artifactory.example.com/artifactory/api/pypi/pypi-virtual/simple" }
`}, map[string]want{
			"pkg:pypi/numpy@1.24.4":  {scope: ScopeDirect},
			"pkg:pypi/numpy@2.0.2":   {scope: ScopeDirect},
			"pkg:pypi/tzdata@2024.1": {ScopeTransitive, []string{"pkg:pypi/numpy@2.0.2"}, ""},
		}},
		{"cargo", map[string]string{"Cargo.lock": `version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "rand 0.8.5",
 "serde",
]

[[package]]
name = "rand"
version = "0.8.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "libc",
]

[[package]]
name = "rand"
version = "0.7.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "libc"
version = "0.2.150"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde"
version = "1.0.190"
source = "registry+https://github.com/rust-lang/crates.io-index"
`}, map[string]want{
			"vulnx:cargo/app@0.1.0":   {scope: ScopeDirect},
			"pkg:cargo/rand@0.8.5":    {ScopeDirect, []string{"vulnx:cargo/app@0.1.0"}, ""},
			"pkg:cargo/serde@1.0.190": {ScopeDirect, []string{"vulnx:cargo/app@0.1.0"}, ""},
			"pkg:cargo/libc@0.2.150":  {ScopeTransitive, []string{"pkg:cargo/rand@0.8.5"}, ""},
			"pkg:cargo/rand@0.7.0":    {scope: ScopeTransitive}, // an orphan in a scoped lockfile: nothing asks for it
		}},
		{"go.mod", map[string]string{"go.mod": "module example.com/app\n\ngo 1.22.1\n\nrequire (\n\tgithub.com/a/b v1.0.0\n\tgithub.com/c/d v1.2.0 // indirect\n)\n"},
			map[string]want{
				"pkg:golang/stdlib@1.22.1":         {scope: ScopeDirect},
				"pkg:golang/github.com/a/b@v1.0.0": {ScopeDirect, nil, "not which module requires them"},
				"pkg:golang/github.com/c/d@v1.2.0": {ScopeTransitive, nil, "not which module requires them"},
			}},
		{"Gemfile.lock", map[string]string{"Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    rails (7.0.0)\n      rack (>= 2.0)\n\n" +
			"PATH\n  remote: engines/local\n  specs:\n    local (0.1.0)\n      rack\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  local!\n  rails (~> 7.0)\n"},
			map[string]want{
				"pkg:gem/rails@7.0.0":   {scope: ScopeDirect},
				"vulnx:gem/local@0.1.0": {scope: ScopeDirect},
				"pkg:gem/rack@2.2.8":    {ScopeTransitive, []string{"pkg:gem/rails@7.0.0", "vulnx:gem/local@0.1.0"}, ""},
			}},
		{"composer", map[string]string{
			"composer.json": `{"require": {"php": ">=8.1", "monolog/monolog": "^3"}}`,
			"composer.lock": `{"packages": [{"name": "monolog/monolog", "version": "3.5.0", "require": {"php": ">=8.1", "psr/log": "^3"}},
				{"name": "psr/log", "version": "3.0.0"}]}`},
			map[string]want{
				"pkg:composer/monolog/monolog@3.5.0": {scope: ScopeDirect},
				"pkg:composer/psr/log@3.0.0":         {ScopeTransitive, []string{"pkg:composer/monolog/monolog@3.5.0"}, ""},
			}},
		{"pip-compile requirements", map[string]string{"requirements.txt": "flask==2.0.1\n    # via -r requirements.in\njinja2==3.0.1\n    # via flask\n" +
			"markupsafe==2.0.1\n    # via\n    #   flask\n    #   jinja2\nitsdangerous==2.0.1  # via flask\n"},
			map[string]want{
				"pkg:pypi/flask@2.0.1":        {scope: ScopeDirect},
				"pkg:pypi/jinja2@3.0.1":       {ScopeTransitive, []string{"pkg:pypi/flask@2.0.1"}, ""},
				"pkg:pypi/markupsafe@2.0.1":   {ScopeTransitive, []string{"pkg:pypi/flask@2.0.1", "pkg:pypi/jinja2@3.0.1"}, ""},
				"pkg:pypi/itsdangerous@2.0.1": {ScopeTransitive, []string{"pkg:pypi/flask@2.0.1"}, ""},
			}},
		{"pip-compile from pyproject.toml", map[string]string{"requirements.txt": "click==8.1.7\n    # via myapp (pyproject.toml)\n" +
			"colorama==0.4.6\n    # via click\nrequests==2.31.0\n    # via\n    #   -r requirements.in (line 3)\n" +
			"six==1.16.0\n    # via myapp (setup.py)\n"},
			map[string]want{
				"pkg:pypi/click@8.1.7":     {scope: ScopeDirect},
				"pkg:pypi/requests@2.31.0": {scope: ScopeDirect},
				"pkg:pypi/six@1.16.0":      {scope: ScopeDirect},
				"pkg:pypi/colorama@0.4.6":  {ScopeTransitive, []string{"pkg:pypi/click@8.1.7"}, ""},
			}},
		{"plain requirements", map[string]string{"requirements.txt": "django==3.2.0\nflask>=2\n"},
			map[string]want{
				"pkg:pypi/django@3.2.0": {ScopeUnknown, nil, "records no dependency graph"},
				"vulnx:pypi/flask@":     {ScopeUnknown, nil, "records no dependency graph"},
			}},
		{"Pipfile", map[string]string{
			"Pipfile":      "[[source]]\nurl = \"https://pypi.org/simple\"\n\n[packages]\nrequests = \"*\"\n\n[dev-packages]\n\"Flask-Login\" = \"*\"\n",
			"Pipfile.lock": `{"default": {"requests": {"version": "==2.31.0"}, "urllib3": {"version": "==2.0.7"}, "flask-login": {"version": "==0.6.3"}}}`},
			map[string]want{
				"pkg:pypi/requests@2.31.0":   {ScopeDirect, nil, "not which package requires which"},
				"pkg:pypi/flask-login@0.6.3": {scope: ScopeDirect},
				"pkg:pypi/urllib3@2.0.7":     {ScopeTransitive, nil, "not which package requires which"},
			}},
		{"gradle", map[string]string{"gradle.lockfile": "# This is a Gradle generated file\ncom.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n"},
			map[string]want{"pkg:maven/com.google.guava/guava@31.1-jre": {ScopeUnknown, nil, "records no dependency graph"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			inv, err := Folder(t.Context(), writeTree(t, c.files), FolderOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for node, w := range c.want {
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
				if len(d.Manifests) == 0 {
					t.Errorf("%s: no manifest", node)
				}
			}
		})
	}
}

func depKeys(inv Inventory) []string {
	keys := sortedKeys(inv.Deps)
	return keys
}

// TestGraphKeepsWhatIsChecked reads every lockfile under testdata/lockparity as before: the graph adds nothing to
// what is checked or listed as not checked.
func TestGraphKeepsWhatIsChecked(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "lockparity", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		r, err := lockParserFor(filepath.Base(f))(raw)
		if err != nil {
			t.Fatal(err)
		}
		if r.graph == nil {
			t.Errorf("%s: no graph", f)
		}
		// an entry is a purl, a kept component a name and version: compare them as name@version
		checked := map[string]bool{}
		for _, e := range r.entries {
			ns, name, version := purlParts(e)
			if ns != "" {
				name = ns + "/" + name
			}
			checked[name+"@"+version] = true
		}
		if len(checked) == 0 {
			t.Errorf("%s: nothing checked", f)
		}
		for _, k := range r.kept {
			if checked[k.Name+"@"+k.Version] {
				t.Errorf("%s: %s@%s both checked and kept", f, k.Name, k.Version)
			}
		}
	}
}

// TestPyprojectRootsKeys reads a literal-quoted key as a dependency, and a dependency group's include-group as
// the group it names, not a package.
func TestPyprojectRootsKeys(t *testing.T) {
	keys, err := pyprojectRoots([]byte(`[tool.poetry.dependencies]
python = "^3.11"
'literal-pkg' = "^1"
"basic-pkg" = "^2"

[dependency-groups]
lint = ["ruff>=0.4"]
dev = ["pytest", {include-group = "lint"}]

[project.optional-dependencies]
extra = ["rich", { include-group = 'nope' }]
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"basic-pkg", "literal-pkg", "pytest", "rich", "ruff"}; !slices.Equal(keys, want) {
		t.Errorf("roots %q, want %q", keys, want)
	}
}
