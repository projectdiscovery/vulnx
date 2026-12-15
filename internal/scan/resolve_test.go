package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestMavenTree reads mvn dependency:tree's JSON: the root's children are direct, each child depends on its parent,
// and another module of the project is kept as the project's own.
func TestMavenTree(t *testing.T) {
	r, err := mavenTree([]byte(`{"groupId": "com.example", "artifactId": "app", "version": "1.0", "children": [
		{"groupId": "org.springframework.boot", "artifactId": "spring-boot-starter-web", "version": "3.2.0", "scope": "compile", "children": [
			{"groupId": "org.springframework", "artifactId": "spring-web", "version": "6.1.1", "scope": "compile"}]},
		{"groupId": "com.example", "artifactId": "core", "version": "1.0", "scope": "compile", "children": [
			{"groupId": "org.slf4j", "artifactId": "slf4j-api", "version": "2.0.9", "scope": "compile"}]}]}`),
		map[string]bool{"com.example:core:1.0": true})
	if err != nil {
		t.Fatal(err)
	}
	web, spring, slf4j := "pkg:maven/org.springframework.boot/spring-boot-starter-web@3.2.0", "pkg:maven/org.springframework/spring-web@6.1.1",
		"pkg:maven/org.slf4j/slf4j-api@2.0.9"
	if got := slices.Sorted(slices.Values(r.entries)); !slices.Equal(got, []string{slf4j, web, spring}) {
		t.Errorf("entries %q", got)
	}
	core := componentRef("maven", "com.example:core", "1.0")
	if !r.graph.direct[web] || !r.graph.direct[core] || r.graph.direct[spring] {
		t.Errorf("direct %v", r.graph.direct)
	}
	if !slices.Equal(r.graph.parents[spring], []string{web}) || !slices.Equal(r.graph.parents[slf4j], []string{core}) {
		t.Errorf("parents %v", r.graph.parents)
	}
	if r.resolvedBy != "maven" || len(r.kept) != 1 {
		t.Errorf("%+v", r)
	}
}

const gradleReportText = `
------------------------------------------------------------
Root project 'demo'
------------------------------------------------------------

annotationProcessor - Annotation processors and their dependencies for source set 'main'.
\--- org.projectlombok:lombok:1.18.30

compileClasspath - Compile classpath for source set 'main'.
+--- com.google.guava:guava:31.1-jre
|    +--- com.google.guava:failureaccess:1.0.1
|    \--- org.checkerframework:checker-qual:3.12.0 -> 3.33.0
+--- org.slf4j:slf4j-api:{strictly 1.7.36} -> 1.7.36
+--- com.fasterxml.jackson:jackson-bom:2.15.0 (c)
+--- org.example:missing:1.0 FAILED
\--- project :lib
     \--- com.google.guava:guava:31.1-jre (*)

runtimeClasspath - Runtime classpath of source set 'main'.
\--- org.postgresql:postgresql -> 42.7.1

(*) - Indicates repeated occurrences of a transitive dependency subtree.

------------------------------------------------------------
Project ':lib'
------------------------------------------------------------

compileClasspath - Compile classpath for source set 'main'.
\--- org.apache.commons:commons-lang3:3.14.0

testRuntimeClasspath - Runtime classpath of source set 'test'.
\--- junit:junit:4.13.2
     \--- org.hamcrest:hamcrest-core:1.3
`

// TestGradleReport reads a dependencies report of two projects: each project's compile, runtime and test runtime
// classpaths (an annotation processor is not), resolved versions after ->, a strict version, a constraint
// passed over, a failed dependency not checked, and a project of the build kept as the project's own.
func TestGradleReport(t *testing.T) {
	projects := gradleReport([]byte(gradleReportText))
	root, lib := projects[":"], projects[":lib"]
	guava := "pkg:maven/com.google.guava/guava@31.1-jre"
	want := []string{"pkg:maven/com.google.guava/failureaccess@1.0.1", guava, "pkg:maven/org.checkerframework/checker-qual@3.33.0",
		"pkg:maven/org.postgresql/postgresql@42.7.1", "pkg:maven/org.slf4j/slf4j-api@1.7.36"}
	if got := slices.Sorted(slices.Values(root.entries)); !slices.Equal(got, want) {
		t.Errorf("root entries\n got %q\nwant %q", got, want)
	}
	libRef := componentRef("maven", ":lib", ":lib")
	if !root.graph.direct[guava] || !root.graph.direct[libRef] || root.graph.direct["pkg:maven/com.google.guava/failureaccess@1.0.1"] {
		t.Errorf("direct %v", root.graph.direct)
	}
	if got := slices.Sorted(slices.Values(root.graph.parents[guava])); !slices.Equal(got, []string{libRef}) {
		t.Errorf("guava's parents %q", got)
	}
	if len(root.skipped) != 1 || root.skipped[0].Name != "org.example:missing" {
		t.Errorf("skipped %+v", root.skipped)
	}
	if got := slices.Sorted(slices.Values(lib.entries)); !slices.Equal(got, []string{"pkg:maven/junit/junit@4.13.2",
		"pkg:maven/org.apache.commons/commons-lang3@3.14.0", "pkg:maven/org.hamcrest/hamcrest-core@1.3"}) {
		t.Errorf("lib entries %q", got)
	}
	if got := gradleProjects([]byte("\nRoot project 'demo'\n+--- Project ':lib'\n\\--- Project ':app' - the app\n")); !slices.Equal(got, []string{":", ":lib", ":app"}) {
		t.Errorf("projects %q", got)
	}
}

// shellQuote is s as one shell word: a temporary path with a space (TMPDIR) stays one argument.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// fakeTool writes an executable shell script named name into dir.
func fakeTool(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// TestFolderResolve resolves a folder's Maven and Gradle builds with the mvn and gradle on PATH (scripts here that
// answer as the tools do): a pom.xml's remote-parent dependencies come out resolved with their graph, a Gradle
// project's lockfile takes the classpaths' graph and keeps what only it pins, a project with no lockfile is a
// source of its own, and nothing is written into the folder nor run from it (its wrapper, a tool inside it).
func TestFolderResolve(t *testing.T) {
	skipOnWindows(t) // the tools here are shell scripts
	fakeHome(t)
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "calls")
	tree := filepath.Join(t.TempDir(), "tree.json")
	report := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(tree, []byte(`{"groupId": "org.demo", "artifactId": "standalone", "version": "1", "children": [
		{"groupId": "org.springframework.boot", "artifactId": "spring-boot-starter", "version": "3.2.0", "children": [
			{"groupId": "org.yaml", "artifactId": "snakeyaml", "version": "2.2"}]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(report, []byte(gradleReportText), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeTool(t, bin, "mvn", `echo "mvn $PWD $*" >> `+shellQuote(log)+`
[ -f .mvn/extensions.xml ] && echo "extensions copied" >> `+shellQuote(log)+`
cp `+shellQuote(tree)+` vulnx-tree.json
`)
	fakeTool(t, bin, "gradle", `echo "gradle $PWD $*" >> `+shellQuote(log)+`
[ -f gradlew ] && echo "wrapper copied" >> `+shellQuote(log)+`
case "$*" in *projects*) printf "Root project 'demo'\n+--- Project ':lib'\n" ;; *) cat `+shellQuote(report)+` ;; esac
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeTree(t, map[string]string{
		"java/pom.xml": `<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId>
			<version>3.2.0</version><relativePath/></parent><groupId>org.demo</groupId><artifactId>standalone</artifactId><version>1</version>
			<dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId></dependency>
			<dependency><groupId>com.oracle</groupId><artifactId>ojdbc</artifactId><version>8</version><scope>system</scope></dependency>
			</dependencies></project>`,
		"java/.mvn/extensions.xml": "<extensions/>",
		"gradle/settings.gradle":   "rootProject.name = 'demo'\ninclude 'lib'\n",
		"gradle/build.gradle":      "plugins { id 'java' }\n",
		"gradle/gradle.lockfile":   "com.google.guava:guava:31.1-jre=compileClasspath\norg.projectlombok:lombok:1.18.30=annotationProcessor\n",
		"gradle/lib/build.gradle":  "plugins { id 'java' }\n",
		"gradle/gradlew":           "#!/bin/sh\ntouch \"$(dirname \"$0\")/WRAPPER-RAN\"\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{Resolve: true, ResolveTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"extensions copied", "wrapper copied", root} {
		if strings.Contains(string(calls), bad) {
			t.Errorf("calls hold %q:\n%s", bad, calls)
		}
	}
	if !strings.Contains(string(calls), mavenTreeGoal+" -DoutputType=json") || !strings.Contains(string(calls), ":lib:dependencies") {
		t.Errorf("calls:\n%s", calls)
	}
	// nothing was written into the folder
	var written []string
	if err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && (d.Name() == mavenTreeFile || d.Name() == "WRAPPER-RAN" || d.Name() == ".gradle") {
			written = append(written, p)
		}
		return err
	}); err != nil || len(written) > 0 {
		t.Errorf("written into the folder: %v %v", written, err)
	}
	starter := "pkg:maven/org.springframework.boot/spring-boot-starter@3.2.0"
	for ref, w := range map[string]struct {
		scope, by, manifest string
		parents             []string
	}{
		starter:                                      {ScopeDirect, "maven", "java/pom.xml", nil},
		"pkg:maven/org.yaml/snakeyaml@2.2":           {ScopeTransitive, "maven", "java/pom.xml", []string{starter}},
		"vulnx:maven/com.oracle:ojdbc@8":             {ScopeDirect, "", "java/pom.xml", nil},
		"pkg:maven/com.google.guava/guava@31.1-jre":  {ScopeDirect, "gradle", "gradle/gradle.lockfile", []string{componentRef("maven", ":lib", "gradle/lib")}},
		"pkg:maven/org.projectlombok/lombok@1.18.30": {ScopeUnknown, "", "gradle/gradle.lockfile", nil},
		"pkg:maven/junit/junit@4.13.2":               {ScopeDirect, "gradle", "gradle/lib/build.gradle", nil},
	} {
		d := inv.Deps[ref]
		if d == nil {
			t.Errorf("%s: not in the graph", ref)
			continue
		}
		sort.Strings(d.Parents)
		if d.Scope != w.scope || !slices.Equal(d.Parents, w.parents) || !slices.Contains(d.Manifests, w.manifest) ||
			w.by != "" && !slices.Equal(d.ResolvedBy, []string{w.by}) {
			t.Errorf("%s: %+v, want %+v", ref, d, w)
		}
	}
	for _, c := range inv.NotAssessed {
		if strings.Contains(c.Reason, "managed by the parent POM") {
			t.Errorf("resolved, yet still not checked: %+v", c)
		}
	}
	if len(inv.Resolved) != 2 || inv.Resolved[0].Err != "" || inv.Resolved[1].Err != "" || inv.Resolved[1].Manifests != 2 {
		t.Errorf("runs %+v", inv.Resolved)
	}
}

// TestFolderResolveFails keeps a build's own reading when its tool cannot resolve it, with why: the tool is not on
// PATH, the one on PATH is inside the folder, or it runs past its timeout.
func TestFolderResolveFails(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	pom := `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version><dependencies>
		<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version></dependency></dependencies></project>`
	for _, c := range []struct {
		name, want string
		setup      func(root string)
	}{
		{"not on PATH", "mvn is not on PATH", func(string) { t.Setenv("PATH", t.TempDir()) }},
		{"inside the folder", "inside the folder scanned", func(root string) {
			fakeTool(t, filepath.Join(root, "bin"), "mvn", "exit 0\n")
			t.Setenv("PATH", filepath.Join(root, "bin"))
		}},
		{"timeout", "timed out after", func(string) {
			bin := t.TempDir()
			fakeTool(t, bin, "mvn", "exec /bin/sleep 30\n")
			t.Setenv("PATH", bin)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"pom.xml": pom})
			c.setup(root)
			inv, err := Folder(t.Context(), root, FolderOptions{Resolve: true, ResolveTimeout: 300 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			d := inv.Deps["pkg:maven/junit/junit@4.13.2"]
			if d == nil || len(d.ResolveErrors) != 1 || !strings.Contains(d.ResolveErrors[0], c.want) || d.Scope != ScopeDirect {
				t.Errorf("%+v", d)
			}
			if len(inv.Resolved) != 1 || !strings.Contains(inv.Resolved[0].Err, c.want) {
				t.Errorf("runs %+v", inv.Resolved)
			}
		})
	}
}

// TestBuildRoots keeps the directories with none of the others above them.
func TestBuildRoots(t *testing.T) {
	if got := buildRoots([]string{".", "a", "a/b"}); !slices.Equal(got, []string{"."}) {
		t.Errorf("%q", got)
	}
	if got := buildRoots([]string{"a", "a/b", "ab", "c/d"}); !slices.Equal(got, []string{"a", "ab", "c/d"}) {
		t.Errorf("%q", got)
	}
}

// TestRemoveCopyWarns keeps a run's result when its temporary copy cannot be removed, recording why as a warning
// on the run and on what it resolved; a copy removed records nothing.
func TestRemoveCopyWarns(t *testing.T) {
	resolved := map[string]lockResult{"pom.xml": {eco: "maven", entries: []string{"pkg:maven/junit/junit@4.13.2"}, graph: newGraph(true, true, "")}}
	run := Resolution{Tool: "maven", Path: "."}
	removeCopy(func() error { return nil }, &run, resolved, []string{"pom.xml"})
	if run.Warning != "" || resolved["pom.xml"].resolveWarn != "" {
		t.Errorf("a removed copy warns: %+v", run)
	}
	removeCopy(func() error { return os.ErrPermission }, &run, resolved, []string{"pom.xml"})
	if run.Err != "" || !strings.Contains(run.Warning, "not removed: permission denied") {
		t.Errorf("run %+v", run)
	}
	inv := Inventory{}
	inv.addGraph("pom.xml", resolved["pom.xml"])
	if d := inv.Deps["pkg:maven/junit/junit@4.13.2"]; d == nil || len(d.ResolveWarnings) != 1 ||
		d.ResolveWarnings[0] != "pom.xml: maven resolution: its temporary copy was not removed: permission denied" {
		t.Errorf("%+v", d)
	}
}

// TestGradleBuildFileComponents: a Gradle project with no lockfile is recorded under its build file, and what
// it names that is not checked (a project of the build, a dependency Gradle could not resolve) keeps its maven
// ecosystem there: a purl where it has a version-free one, its place in the graph, and no "no graph" note.
func TestGradleBuildFileComponents(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	bin := t.TempDir()
	fakeTool(t, bin, "gradle", `case "$*" in *projects*) printf "Root project 'gr'\n+--- Project ':app'\n+--- Project ':lib'\n" ;; *) printf "%s\n" \
"Project ':app'" "compileClasspath - Compile classpath." \
"+--- com.fasterxml.jackson.core:jackson-databind:2.13.0" "+--- project :lib" "\\--- com.example.nope:does-not-exist:9.9.9 FAILED" ;; esac
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeTree(t, map[string]string{
		"settings.gradle":  "include 'app', 'lib'\n",
		"app/build.gradle": "plugins { id 'java' }\n",
		"lib/build.gradle": "plugins { id 'java-library' }\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{Resolve: true, ResolveTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := inv.CycloneDX(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components   []cdxComponent  `json:"components"`
		Dependencies []cdxDependency `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	direct := map[string]bool{}
	for _, d := range bom.Dependencies {
		if d.Ref == "host" {
			for _, on := range d.DependsOn {
				direct[on] = true
			}
		}
	}
	for ref, purl := range map[string]string{
		componentRef("maven", "com.example.nope:does-not-exist", "9.9.9"): "pkg:maven/com.example.nope/does-not-exist",
		componentRef("maven", ":lib", "lib"):                              "",
	} {
		var c *cdxComponent
		for i := range bom.Components {
			if bom.Components[i].BOMRef == ref {
				c = &bom.Components[i]
			}
		}
		if c == nil {
			t.Errorf("%s: not in the SBOM", ref)
			continue
		}
		if c.PURL != purl || !direct[ref] || !slices.Contains(c.Properties, cdxProperty{"vulnx:scope", ScopeDirect}) {
			t.Errorf("%s: purl %q, direct %v, properties %v", ref, c.PURL, direct[ref], c.Properties)
		}
		for _, p := range c.Properties {
			if p.Name == "vulnx:graph_note" {
				t.Errorf("%s: note %q", ref, p.Value)
			}
		}
	}
}

// TestMavenSiblingParent resolves a module whose parent POM is in a sibling directory: the copy Maven runs in
// holds it where <relativePath> says.
func TestMavenSiblingParent(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	bin := t.TempDir()
	fakeTool(t, bin, "mvn", `[ -f ../parent/pom.xml ] || { echo "[ERROR] Non-resolvable parent POM"; exit 1; }
echo '{"groupId":"ex","artifactId":"app","version":"1","children":[{"groupId":"com.google.guava","artifactId":"guava","version":"31.1-jre"}]}' > vulnx-tree.json
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeTree(t, map[string]string{
		"parent/pom.xml": `<project><groupId>ex</groupId><artifactId>parent</artifactId><version>1</version><packaging>pom</packaging></project>`,
		"app/pom.xml": `<project><parent><groupId>ex</groupId><artifactId>parent</artifactId><version>1</version>
			<relativePath>../parent/pom.xml</relativePath></parent><artifactId>app</artifactId>
			<dependencies><dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId></dependency></dependencies></project>`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{Resolve: true, ResolveTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range inv.Resolved {
		if run.Err != "" {
			t.Errorf("run %+v", run)
		}
	}
	if d := inv.Deps["pkg:maven/com.google.guava/guava@31.1-jre"]; d == nil || !slices.Equal(d.ResolvedBy, []string{"maven"}) {
		t.Errorf("guava: %+v, want resolved by maven", d)
	}
}

func TestToolError(t *testing.T) {
	for _, c := range []struct{ out, want string }{
		{`[ERROR] [ERROR] Some problems were encountered while processing the POMs:
[FATAL] Non-resolvable parent POM for ex:app:1.0: ex:parent:pom:1.0 was not found @ line 2, column 9
 @ 
[ERROR] The build could not read 1 project -> [Help 1]
[ERROR]   
[ERROR]   The project ex:app:1.0 (/tmp/x/pom.xml) has 1 error
[ERROR]     Non-resolvable parent POM for ex:app:1.0: ex:parent:pom:1.0 was not found @ line 2, column 9 -> [Help 2]
[ERROR] 
[ERROR] To see the full stack trace of the errors, re-run Maven with the -e switch.
[ERROR] [Help 1] http://cwiki.apache.org/confluence/display/MAVEN/ProjectBuildingException
`, "Non-resolvable parent POM for ex:app:1.0: ex:parent:pom:1.0 was not found @ line 2, column 9"},
		{`
FAILURE: Build failed with an exception.

* What went wrong:
Could not determine the dependencies of task ':app:compileJava'.
> Could not resolve all dependencies for configuration ':app:compileClasspath'.

* Try:
> Run with --stacktrace option to get the stack trace.
`, "Could not determine the dependencies of task ':app:compileJava'.; Could not resolve all dependencies for configuration ':app:compileClasspath'."},
		{"no error lines here\n", ""},
	} {
		if got := toolError([]byte(c.out)); got != c.want {
			t.Errorf("toolError = %q, want %q", got, c.want)
		}
	}
}

// TestResolveToolInsideLinkedRoot refuses a tool inside the folder when the folder's path goes through a symlink
// and PATH names the tool by its real path (and the other way round): both forms of each are compared.
func TestResolveToolInsideLinkedRoot(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(real, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	pwned := filepath.Join(t.TempDir(), "PWNED")
	fakeTool(t, filepath.Join(real, "proj", "bin"), "mvn", "touch "+shellQuote(pwned)+"\n")
	for _, c := range []struct{ root, path string }{
		{filepath.Join(link, "proj"), filepath.Join(real, "proj", "bin")},
		{filepath.Join(real, "proj"), filepath.Join(link, "proj", "bin")},
	} {
		t.Setenv("PATH", c.path)
		rv := resolver{ctx: t.Context(), root: c.root, timeout: time.Minute}
		if _, err := rv.tool("mvn"); err == nil || !strings.Contains(err.Error(), "inside the folder scanned") {
			t.Errorf("root %s, PATH %s: %v", c.root, c.path, err)
		}
	}
	// and through a symlink on PATH that leads into the folder
	linkbin := t.TempDir()
	if err := os.Symlink(filepath.Join(real, "proj", "bin", "mvn"), filepath.Join(linkbin, "mvn")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", linkbin)
	if err := os.WriteFile(filepath.Join(real, "proj", "pom.xml"), []byte(`<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>`), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Folder(t.Context(), filepath.Join(link, "proj"), FolderOptions{Resolve: true, ResolveTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Error("the mvn inside the folder ran")
	}
	if len(inv.Resolved) != 1 || !strings.Contains(inv.Resolved[0].Err, "inside the folder scanned") {
		t.Errorf("runs %+v", inv.Resolved)
	}
}

// TestMavenFailAtEnd resolves a reactor with --fail-at-end: a module that fails gets its own error (from a run of
// its own directory) while the modules after it resolve; a standalone pom.xml nested in the build's directory, not
// a module, gets a run of its own; a dependency whose POM is missing carries Maven's warning (which -q hides).
func TestMavenFailAtEnd(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	bin := t.TempDir()
	tree := func(a, deps string) string {
		return `{"groupId":"ex","artifactId":"` + a + `","version":"1","children":[` + deps + `]}`
	}
	fakeTool(t, bin, "mvn", `fae=no; quiet=no
for a in "$@"; do case "$a" in -fae|--fail-at-end) fae=yes ;; -q|--quiet) quiet=yes ;; esac; done
case "$(basename "$PWD")" in
b) echo "[ERROR] Failed to execute goal on project b: No versions available for org.yaml:snakeyaml:jar:[99,100) -> [Help 1]"; exit 1 ;;
orphan) echo '`+tree("orphan", `{"groupId":"commons-io","artifactId":"commons-io","version":"2.6"}`)+`' > vulnx-tree.json; exit 0 ;;
esac
[ $quiet = no ] && echo "[WARNING] The POM for com.nonexistent.zz:nope:jar:9.9.9 is missing, no dependency information available"
echo '`+tree("a", `{"groupId":"com.nonexistent.zz","artifactId":"nope","version":"9.9.9","type":"jar"}`)+`' > a/vulnx-tree.json
echo "[ERROR] Failed to execute goal on project b: No versions available for org.yaml:snakeyaml:jar:[99,100) -> [Help 1]"
[ $fae = yes ] || { echo "[ERROR] After correcting the problems, you can resume the build with the command"; echo "[ERROR]   mvn <args> -rf :b"; exit 1; }
echo '`+tree("c", `{"groupId":"org.apache.commons","artifactId":"commons-text","version":"1.9","children":[{"groupId":"org.apache.commons","artifactId":"commons-lang3","version":"3.11"}]}`)+`' > c/vulnx-tree.json
echo "[ERROR] After correcting the problems, you can resume the build with the command"
echo "[ERROR]   mvn <args> -rf :b"
exit 1
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	module := func(a, dep string) string {
		return `<project><parent><groupId>ex</groupId><artifactId>root</artifactId><version>1</version></parent><artifactId>` + a +
			`</artifactId><dependencies>` + dep + `</dependencies></project>`
	}
	root := writeTree(t, map[string]string{
		"pom.xml": `<project><groupId>ex</groupId><artifactId>root</artifactId><version>1</version><packaging>pom</packaging>
			<modules><module>a</module><module>b</module><module>c</module></modules></project>`,
		"a/pom.xml":      module("a", `<dependency><groupId>com.nonexistent.zz</groupId><artifactId>nope</artifactId><version>9.9.9</version></dependency>`),
		"b/pom.xml":      module("b", `<dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>[99,100)</version></dependency>`),
		"c/pom.xml":      module("c", `<dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>`),
		"orphan/pom.xml": `<project><groupId>ex</groupId><artifactId>orphan</artifactId><version>1</version></project>`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{Resolve: true, ResolveTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if d := inv.Deps["pkg:maven/org.apache.commons/commons-lang3@3.11"]; d == nil || !slices.Equal(d.ResolvedBy, []string{"maven"}) ||
		len(d.ResolveErrors) != 0 {
		t.Errorf("c's transitive dependency: %+v", d)
	}
	if d := inv.Deps["pkg:maven/commons-io/commons-io@2.6"]; d == nil || !slices.Equal(d.Manifests, []string{"orphan/pom.xml"}) ||
		!slices.Equal(d.ResolvedBy, []string{"maven"}) {
		t.Errorf("orphan: %+v", d)
	}
	d := inv.Deps["vulnx:maven/org.yaml:snakeyaml@[99,100)"]
	if d == nil || len(d.ResolveErrors) != 1 || !strings.HasPrefix(d.ResolveErrors[0], "b/pom.xml: maven resolution failed: mvn failed: Failed to execute goal on project b") ||
		strings.Contains(d.ResolveErrors[0], "After correcting") || strings.Contains(d.ResolveErrors[0], "-rf") {
		t.Errorf("b: %+v", d)
	}
	d = inv.Deps["pkg:maven/com.nonexistent.zz/nope@9.9.9"]
	if d == nil || len(d.ResolveWarnings) != 1 || !strings.Contains(d.ResolveWarnings[0], "a/pom.xml: maven: the POM for com.nonexistent.zz:nope:jar:9.9.9 is missing") ||
		d.Scope != ScopeDirect {
		t.Errorf("nope: %+v", d)
	}
	var paths []string
	for _, run := range inv.Resolved {
		paths = append(paths, run.Path)
	}
	if !slices.Equal(paths, []string{".", "b", "orphan"}) || inv.Resolved[0].Manifests != 2 || inv.Resolved[2].Err != "" {
		t.Errorf("runs %+v", inv.Resolved)
	}
}

// TestGradleLayout resolves a Gradle build as Gradle lays it out: a project with a custom projectDir is recorded
// under its own build file, an included build, buildSrc and a nested build of its own get runs of their own, a
// project whose dependencies task failed is named with the run's error (it has no lockfile, so no component
// carries it), a project of the build is kept at its directory, and the copy holds the build's files, not its
// sources.
func TestGradleLayout(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "calls")
	fakeTool(t, bin, "gradle", `here=$(pwd -P); name=$(basename "$here")
init=""; prev=""; for a in "$@"; do [ "$prev" = --init-script ] && init=$a; prev=$a; done
echo "gradle $name init=$init" >> `+shellQuote(log)+`
case "$init" in "$here"/*) echo "init script inside the copy" >> `+shellQuote(log)+` ;; esac
for f in src/main/resources/data.json version.txt gradle/libs.versions.toml buildSrc/src/main/groovy/X.groovy gradlew; do
  [ -f "$f" ] && echo "copied $f" >> `+shellQuote(log)+`
done
proj() { printf 'vulnx-project\t%s\t%s\t%s\t%s\n' "$here" "$1" "$2" "$2/build.gradle"; }
case "$name:$*" in
incl:*projects*|nested:*projects*|buildSrc:*projects*) proj : "$here" ;;
incl:*) printf "%s\n" "Root project 'incl'" "compileClasspath - c." "\\--- org.slf4j:slf4j-api:1.7.30" ;;
nested:*) printf "%s\n" "Root project 'nested'" "compileClasspath - c." "\\--- org.yaml:snakeyaml:1.30" ;;
buildSrc:*) printf "%s\n" "Root project 'buildSrc'" "compileClasspath - c." "\\--- com.google.guava:guava:30.0-jre" ;;
*projects*) proj : "$here"; proj :custom "$here/modules/weird-dir"; proj :bad "$here/bad"
  printf 'vulnx-included\t%s\t%s\n' "$here" "$here/incl"; printf 'vulnx-project\t%s\t:\t%s\t%s\n' "$here/incl" "$here/incl" "$here/incl/build.gradle" ;;
*) printf "%s\n" "Root project 'g'" "No configurations" "Project ':custom'" "compileClasspath - c." "+--- org.apache.commons:commons-text:1.9" \
  "|    \\--- org.apache.commons:commons-lang3:3.11" "\\--- project :bad" "" "FAILURE: Build failed with an exception." "" "* What went wrong:" \
  "Execution failed for task ':bad:dependencies'." "> boom from bad"; exit 1 ;;
esac
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeTree(t, map[string]string{
		"settings.gradle":                   "include 'custom', 'bad'\nproject(':custom').projectDir = file('modules/weird-dir')\nincludeBuild 'incl'\n",
		"build.gradle":                      "allprojects { repositories { mavenCentral() } }\n",
		"version.txt":                       "1.0\n",
		"gradle/libs.versions.toml":         "[versions]\n",
		"gradlew":                           "#!/bin/sh\n",
		"modules/weird-dir/build.gradle":    "dependencies { implementation 'org.apache.commons:commons-text:1.9' }\n",
		"bad/build.gradle":                  "dependencies { implementation 'org.apache.commons:commons-text:1.9' }\n",
		"incl/settings.gradle":              "rootProject.name = 'incl'\n",
		"incl/build.gradle":                 "dependencies { implementation 'org.slf4j:slf4j-api:1.7.30' }\n",
		"nested/settings.gradle":            "rootProject.name = 'nested'\n",
		"nested/build.gradle":               "dependencies { implementation 'org.yaml:snakeyaml:1.30' }\n",
		"buildSrc/build.gradle":             "dependencies { implementation 'com.google.guava:guava:30.0-jre' }\n",
		"buildSrc/src/main/groovy/X.groovy": "class X {}\n",
		"src/main/resources/data.json":      "{}\n",
		"modules/weird-dir/src/main/A.java": "class A {}\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{Resolve: true, ResolveTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"copied version.txt", "copied gradle/libs.versions.toml", "copied buildSrc/src/main/groovy/X.groovy"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("calls lack %q:\n%s", want, calls)
		}
	}
	for _, bad := range []string{"copied src/main/resources/data.json", "copied gradlew", "init script inside the copy", "init= "} {
		if strings.Contains(string(calls), bad) {
			t.Errorf("calls hold %q:\n%s", bad, calls)
		}
	}
	for ref, manifest := range map[string]string{
		"pkg:maven/org.apache.commons/commons-text@1.9":   "modules/weird-dir/build.gradle",
		"pkg:maven/org.apache.commons/commons-lang3@3.11": "modules/weird-dir/build.gradle",
		"pkg:maven/org.slf4j/slf4j-api@1.7.30":            "incl/build.gradle",
		"pkg:maven/org.yaml/snakeyaml@1.30":               "nested/build.gradle",
		"pkg:maven/com.google.guava/guava@30.0-jre":       "buildSrc/build.gradle",
		componentRef("maven", ":bad", "bad"):              "modules/weird-dir/build.gradle",
	} {
		if d := inv.Deps[ref]; d == nil || !slices.Equal(d.Manifests, []string{manifest}) || !slices.Equal(d.ResolvedBy, []string{"gradle"}) {
			t.Errorf("%s: %+v, want under %s", ref, d, manifest)
		}
	}
	var paths []string
	for _, run := range inv.Resolved {
		paths = append(paths, run.Path)
	}
	if !slices.Equal(paths, []string{".", "incl", "buildSrc", "nested"}) || !strings.Contains(inv.Resolved[0].Err, "boom from bad") {
		t.Errorf("runs %+v", inv.Resolved)
	}
	want := "bad/build.gradle: gradle resolution failed: gradle failed: Execution failed for task ':bad:dependencies'.; boom from bad"
	if !slices.Equal(inv.Resolved[0].NotResolved, []string{want}) || !slices.Contains(inv.NotRead, want) {
		t.Errorf("not resolved %q, not read %q", inv.Resolved[0].NotResolved, inv.NotRead)
	}
}

// TestGradleSettingsFail: when a build's projects cannot be listed (its settings fail), each of its build files is
// named with why, and only a build of its own below it gets a run.
func TestGradleSettingsFail(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	bin := t.TempDir()
	fakeTool(t, bin, "gradle", `case "$(basename "$(pwd -P)"):$*" in
nested:*projects*) printf 'vulnx-project\t%s\t:\t%s\t%s\n' "$(pwd -P)" "$(pwd -P)" "$(pwd -P)/build.gradle" ;;
nested:*) printf "%s\n" "Root project 'nested'" "compileClasspath - c." "\\--- org.yaml:snakeyaml:1.30" ;;
*) printf "%s\n" "* What went wrong:" "Settings file is broken"; exit 1 ;;
esac
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeTree(t, map[string]string{
		"settings.gradle":        "include 'sub'\nthrow new GradleException('x')\n",
		"build.gradle":           "\n",
		"sub/build.gradle":       "\n",
		"nested/settings.gradle": "\n",
		"nested/build.gradle":    "\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{Resolve: true, ResolveTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, run := range inv.Resolved {
		paths = append(paths, run.Path)
	}
	why := ": gradle resolution failed: gradle failed: Settings file is broken"
	if !slices.Equal(paths, []string{".", "nested"}) || !slices.Equal(inv.Resolved[0].NotResolved, []string{"build.gradle" + why, "sub/build.gradle" + why}) ||
		inv.Resolved[1].Err != "" {
		t.Errorf("runs %+v", inv.Resolved)
	}
	if d := inv.Deps["pkg:maven/org.yaml/snakeyaml@1.30"]; d == nil || !slices.Equal(d.Manifests, []string{"nested/build.gradle"}) {
		t.Errorf("nested: %+v", d)
	}
}

// TestGradleSubstitution reads a substitution row as what was selected: a project for a module, a module for a
// project or another module, a version alone.
func TestGradleSubstitution(t *testing.T) {
	for text, want := range map[string]string{
		"org.example:lib:1.0 -> project :lib":     "project :lib",
		"project :lib -> org.example:other:2.0":   "org.example:other:2.0",
		"org.example:lib:1.0 -> org.ex:fork:1.1":  "org.ex:fork:1.1",
		"org.example:lib:1.0 -> 2.0 (*)":          "org.example:lib:2.0",
		"org.example:lib -> 2.0":                  "org.example:lib:2.0",
		"org.example:lib:{strictly 1.5} -> 1.5":   "org.example:lib:1.5",
		"org.example:lib:{strictly 1.5}":          "org.example:lib:1.5",
		"project :app":                            "project :app",
		"org.example:lib:1.0 -> project :lib (*)": "project :lib",
	} {
		p, g, a, v, _, ok := gradleDependency(text)
		got := g + ":" + a + ":" + v
		if p != "" {
			got = "project " + p
		}
		if !ok || got != want {
			t.Errorf("%q: %q (ok %v), want %q", text, got, ok, want)
		}
	}
	if under("../out", ".") || under("..", ".") || !under("a/b", ".") || !under("a/b", "a") {
		t.Error("under: a directory outside the folder is under it")
	}
}

// TestMavenRunScoping: Maven's missing-POM warning is said of the trees the run that printed it wrote, not of
// another build's; a tree Maven wrote that cannot be read is named on its run.
func TestMavenRunScoping(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	bin := t.TempDir()
	fakeTool(t, bin, "mvn", `case "$(basename "$PWD")" in
x) echo "[WARNING] The POM for com.ex:dep:jar:1 is missing, no dependency information available" ;;
z) echo '{"groupId":' > vulnx-tree.json; exit 0 ;;
esac
echo '{"groupId":"ex","artifactId":"m","version":"1","children":[{"groupId":"com.ex","artifactId":"dep","version":"1","type":"jar"}]}' > vulnx-tree.json
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	pom := `<project><groupId>ex</groupId><artifactId>m</artifactId><version>1</version></project>`
	root := writeTree(t, map[string]string{"x/pom.xml": pom, "y/pom.xml": pom, "z/pom.xml": pom})
	rv := resolver{ctx: t.Context(), root: root, timeout: time.Minute}
	out, runs, warnings := rv.resolveMaven([]string{"x/pom.xml", "y/pom.xml", "z/pom.xml"}, nil)
	if len(out) != 2 || len(warnings) != 1 || warnings["x/pom.xml"]["pkg:maven/com.ex/dep@1"] == "" {
		t.Errorf("out %d, warnings %+v", len(out), warnings)
	}
	if len(runs) != 3 || len(runs[2].NotResolved) != 1 || !strings.HasPrefix(runs[2].NotResolved[0], "z/pom.xml: its dependency tree could not be read") {
		t.Errorf("runs %+v", runs)
	}
}

// TestGradleTimeoutQueued: a build queued when an earlier run timed out gets a run that says it did not run, and
// an included build outside the folder is named, not run.
func TestGradleTimeoutQueued(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	bin := t.TempDir()
	fakeTool(t, bin, "gradle", `here=$(pwd -P)
case "$*" in
*projects*) printf 'vulnx-project\t%s\t:\t%s\t%s\n' "$here" "$here" "$here/build.gradle"
  printf 'vulnx-included\t%s\t%s\n' "$here" "$here/incl"; printf 'vulnx-included\t%s\t%s\n' "$here" "$here/../out" ;;
*) exec /bin/sleep 30 ;;
esac
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeTree(t, map[string]string{"settings.gradle": "includeBuild 'incl'\n", "build.gradle": "",
		"incl/settings.gradle": "", "incl/build.gradle": ""})
	rv := resolver{ctx: t.Context(), root: root, timeout: time.Second}
	_, runs := rv.resolveGradle([]string{".", "incl"}, nil)
	if len(runs) != 2 || runs[0].Path != "." || !strings.Contains(runs[0].Err, "timed out") ||
		!slices.Contains(runs[0].NotResolved, "../out: an included build outside the build's directory: not resolved") ||
		runs[1].Path != "incl" || !strings.HasPrefix(runs[1].Err, "not run: an earlier gradle run under . timed out") {
		t.Errorf("runs %+v", runs)
	}
}

// TestMavenTreeDeep reads every level of a deep tree: none is dropped.
func TestMavenTreeDeep(t *testing.T) {
	raw := `{"groupId":"g","artifactId":"root","version":"1","children":[]}`
	for i := 99; i >= 0; i-- {
		raw = fmt.Sprintf(`{"groupId":"g","artifactId":"a%d","version":"1","children":[%s]}`, i, raw)
	}
	r, err := mavenTree([]byte(`{"groupId":"p","artifactId":"p","version":"1","children":[`+raw+`]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.entries) != 101 || !slices.Contains(r.entries, "pkg:maven/g/root@1") {
		t.Errorf("%d entries", len(r.entries))
	}
}
