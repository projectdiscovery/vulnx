package scan

import (
	"slices"
	"strings"
	"testing"
)

// poetryLock is a poetry.lock: requests depends on urllib3; pytest, mylib and urllib3's own are named below.
const poetryLock = `[[package]]
name = "requests"
version = "2.31.0"

[package.dependencies]
urllib3 = ">=1.21.1"

[[package]]
name = "urllib3"
version = "2.0.7"

[[package]]
name = "pytest"
version = "7.4.0"

[[package]]
name = "mylib"
version = "1.0.0"
`

// TestManifestGraphs reads the manifests beside Python and composer lockfiles: a comment after a table header, a
// bracket in a comment or a string, dynamic dependencies, what no manifest names and nothing depends on, and the
// names composer packages replace or provide.
func TestManifestGraphs(t *testing.T) {
	fakeHome(t)
	for _, c := range []struct {
		name  string
		files map[string]string
		want  map[string]want
	}{
		{"Pipfile table header with a comment", map[string]string{
			"Pipfile":      "[packages]  # runtime\nrequests = \"*\"\n\n[dev-packages] # tools\npytest = \"*\"\n",
			"Pipfile.lock": `{"default": {"requests": {"version": "==2.31.0"}, "urllib3": {"version": "==2.0.7"}}, "develop": {"pytest": {"version": "==7.4.0"}}}`},
			map[string]want{
				"pkg:pypi/requests@2.31.0": {scope: ScopeDirect},
				"pkg:pypi/pytest@7.4.0":    {scope: ScopeDirect},
				"pkg:pypi/urllib3@2.0.7":   {scope: ScopeTransitive},
			}},
		{"pyproject with brackets in a comment and a string", map[string]string{
			"pyproject.toml": "[project]\nname = \"app\"\ndependencies = [\n  \"requests>=2\",  # pinned below 3 [see issue #12\n" +
				"  \"weird; extra == '[x'\",\n]\n\n[tool.poetry.group.test.dependencies] # test deps\npytest = \"*\"\n",
			"poetry.lock": poetryLock},
			map[string]want{
				"pkg:pypi/requests@2.31.0": {scope: ScopeDirect},
				"pkg:pypi/pytest@7.4.0":    {scope: ScopeDirect},
				"pkg:pypi/urllib3@2.0.7":   {ScopeTransitive, []string{"pkg:pypi/requests@2.31.0"}, ""},
				"pkg:pypi/mylib@1.0.0":     {ScopeUnknown, nil, "pyproject.toml does not ask for it"},
			}},
		{"pyproject with dynamic dependencies", map[string]string{
			"pyproject.toml": "[project]\nname = \"app\"\ndynamic = [\"version\", \"dependencies\"]\n",
			"poetry.lock":    poetryLock},
			map[string]want{
				"pkg:pypi/requests@2.31.0": {scope: ScopeDirect},
				"pkg:pypi/pytest@7.4.0":    {scope: ScopeDirect},
				"pkg:pypi/urllib3@2.0.7":   {ScopeUnknown, []string{"pkg:pypi/requests@2.31.0"}, "names no dependencies (they may be dynamic)"},
			}},
		{"composer replace and provide", map[string]string{
			"composer.json": `{"require": {"acme/app-lib": "^1", "psr/log-implementation": "^1"}}`,
			"composer.lock": `{"packages": [
				{"name": "acme/app-lib", "version": "1.0.0", "require": {"symfony/polyfill-php73": "^1"}},
				{"name": "symfony/polyfill-php80", "version": "v1.28.0", "replace": {"symfony/polyfill-php73": "*"}},
				{"name": "monolog/monolog", "version": "2.9.1", "provide": {"psr/log-implementation": "1.0.0"}}]}`},
			map[string]want{
				"pkg:composer/acme/app-lib@1.0.0":            {scope: ScopeDirect},
				"pkg:composer/symfony/polyfill-php80@1.28.0": {ScopeTransitive, []string{"pkg:composer/acme/app-lib@1.0.0"}, ""},
				"pkg:composer/monolog/monolog@2.9.1":         {scope: ScopeDirect},
			}},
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
				if !slices.Equal(d.Parents, w.parents) {
					t.Errorf("%s: parents %q, want %q", node, d.Parents, w.parents)
				}
				if w.note != "" && !slices.ContainsFunc(d.Notes, func(n string) bool { return strings.Contains(n, w.note) }) {
					t.Errorf("%s: notes %q, want one with %q", node, d.Notes, w.note)
				}
			}
		})
	}
}

// TestTOMLSections reads values whose comments and strings hold brackets, and table headers with comments.
func TestTOMLSections(t *testing.T) {
	s := tomlSections([]byte("[a]  # c [\nx = [\n  \"p[1\",  # ]] [\n  'q]',\n]\ny = \"z\" # [\n[b] # tail\nk = 1\n"))
	if got := tomlStrings(s["a"]["x"]); !slices.Equal(got, []string{"p[1", "q]"}) {
		t.Errorf("a.x = %q (%q)", got, s["a"]["x"])
	}
	if s["a"]["y"] != `"z"` || s["b"]["k"] != "1" {
		t.Errorf("sections = %q", s)
	}
}
