package scan

// Gradle resolution for --resolve: gradle projects (with an init script, from a temporary file outside the copy,
// that prints each project's path, directory and build file and the build's included builds, as Gradle itself
// has them), then every project's dependencies report in one run, in a copy of the build's files (gradleKeep).
// The compile, runtime and test runtime classpaths give each project's dependencies, direct and transitive, with
// what depends on each. Included builds, buildSrc and builds nested in the build's directory that are none of its
// projects get runs of their own.

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// gradleConfigs are the configurations a project's graph is read from.
var gradleConfigs = map[string]bool{"compileClasspath": true, "runtimeClasspath": true, "testRuntimeClasspath": true}

// gradleBuildFiles are the files that make a directory a Gradle build or project.
var gradleBuildFiles = []string{"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"}

var (
	gradleProjectRef  = regexp.MustCompile(`Project '(:[^']*)'`)
	gradleHeader      = regexp.MustCompile(`^(Root project|Project) '([^']*)'`)
	gradleConfigStart = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9]*)(?: \(n\))?(?: - .*)?$`)
	gradleTreeLine    = regexp.MustCompile(`^((?:[| ]    )*)[+\\]--- (.+)$`)
	gradleStrictly    = regexp.MustCompile(`^\{(?:strictly|require|prefer) ([^}\s;]+)`)
)

// gradleDependency reads one line of a dependencies report: an artifact (g:a:v, g:a:v -> v2, g:a -> v2,
// g:a:{strictly v}), a project of the build (project :x), or nothing to record (a constraint, one not resolved).
// A substitution (g:a:v -> project :x, project :x -> g:a:v, g:a:v -> g2:a2:v2) is what was selected.
func gradleDependency(text string) (project, group, artifact, version string, failed, ok bool) {
	text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), " (*)"))
	if strings.HasSuffix(text, " (c)") || strings.HasSuffix(text, " (n)") {
		return "", "", "", "", false, false
	}
	if t, cut := strings.CutSuffix(text, " FAILED"); cut {
		text, failed = t, true
	}
	coords, target, _ := strings.Cut(text, " -> ")
	if strings.HasPrefix(target, "project ") || strings.Count(target, ":") >= 2 {
		coords, target = target, "" // substituted: the project or the module selected
		if !strings.HasPrefix(coords, "project ") {
			coords, _, _ = strings.Cut(coords, " ")
		}
	}
	if p, isProject := strings.CutPrefix(coords, "project "); isProject {
		p, _, _ = strings.Cut(p, " ")
		return p, "", "", "", false, true
	}
	parts := strings.Split(coords, ":")
	if len(parts) < 2 {
		return "", "", "", "", false, false
	}
	group, artifact = parts[0], parts[1]
	if len(parts) >= 3 {
		version = parts[2]
	}
	if target != "" {
		version, _, _ = strings.Cut(target, " ")
	}
	if m := gradleStrictly.FindStringSubmatch(version); m != nil {
		version = m[1]
	}
	return "", group, artifact, version, failed, group != "" && artifact != ""
}

// gradleReport reads a dependencies report of several projects: project path -> its graph. Every project with a
// report is there, one with no dependencies too (a project missing had its task fail or not run). A dependency on
// another project of the build is kept as the project's own, its version the project path (gradleReportIn).
func gradleReport(raw []byte) map[string]lockResult {
	return gradleReportIn(raw, nil)
}

// gradleReportIn is gradleReport with the build's project directories (project path -> slashed directory relative
// to the folder): a project of the build is kept at its directory as its version, so two builds' ":lib" stay
// apart.
func gradleReportIn(raw []byte, projectDir map[string]string) map[string]lockResult {
	out := map[string]lockResult{}
	var r *lockResult
	project, config := "", ""
	var stack []string // the node at each depth of the current tree
	finish := func() {
		if r != nil {
			out[project] = *r
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if m := gradleHeader.FindStringSubmatch(line); m != nil {
			finish()
			project, config = m[2], ""
			if m[1] == "Root project" {
				project = ":"
			}
			r = &lockResult{eco: "maven", graph: newGraph(true, true, ""), resolvedBy: "gradle"}
			if prev, ok := out[project]; ok {
				r = &prev
			}
			continue
		}
		if r == nil {
			continue
		}
		if m := gradleConfigStart.FindStringSubmatch(line); m != nil {
			config, stack = m[1], nil
			continue
		}
		m := gradleTreeLine.FindStringSubmatch(line)
		if m == nil || !gradleConfigs[config] {
			continue
		}
		depth := len(m[1]) / 5
		p, group, artifact, version, failed, ok := gradleDependency(m[2])
		if !ok {
			continue
		}
		var ref string
		switch {
		case p != "":
			ref = r.keep(p, gradleProjectVersion(projectDir, p), "a project of this build")
		case failed || version == "":
			ref = r.skip(group+":"+artifact, version, "Gradle could not resolve it")
		default:
			ref = r.add(mavenPurl(group, artifact, version))
		}
		stack = append(stack[:min(depth, len(stack))], ref)
		if depth == 0 {
			r.graph.setDirect(ref)
		} else if depth <= len(stack)-1 {
			r.graph.edge(stack[depth-1], ref)
		}
	}
	finish()
	return out
}

// gradleProjectVersion is what stands for a project of the build's version: its directory in the folder, or its
// project path when that is not known.
func gradleProjectVersion(projectDir map[string]string, project string) string {
	if d, ok := projectDir[project]; ok {
		return d
	}
	return project
}

// gradleProjects reads gradle projects' report: the build's project paths, the root (":") first.
func gradleProjects(raw []byte) []string {
	projects := []string{":"}
	for _, m := range gradleProjectRef.FindAllSubmatch(raw, -1) {
		if p := string(m[1]); p != ":" && !slices.Contains(projects, p) {
			projects = append(projects, p)
		}
	}
	return projects
}

// gradleInitScript prints, once the build's settings are read, each of its projects (root directory, path,
// directory, build file) and its included builds (root directory, directory), tab-separated: what Gradle itself
// has for them, a custom projectDir included. Included builds get the script too; their lines are told apart by
// their root directory. A buildSrc directory run as a build of its own gets the groovy plugin Gradle gives it
// when it builds it for the build above (its build file declares dependencies with no plugin of its own).
const gradleInitScript = `gradle.rootProject { p ->
    if (p.rootDir.name == 'buildSrc') {
        p.apply plugin: 'groovy'
    }
}
gradle.projectsLoaded { g ->
    def root = g.rootProject.rootDir.absolutePath
    g.rootProject.allprojects { p ->
        println "vulnx-project\t" + root + "\t" + p.path + "\t" + p.projectDir.absolutePath + "\t" + p.buildFile.absolutePath
    }
    g.includedBuilds.each { b -> println "vulnx-included\t" + root + "\t" + b.projectDir.absolutePath }
}
`

// gradleProject is one project of a build, as the init script gives it: directories and files slashed and
// relative to the run's directory in the copy ("" for the directory itself, "../x" for one outside it).
type gradleProject struct {
	path, dir, buildFile string
}

// gradleLayout reads the init script's lines for the build rooted at dir (the copy's directory it ran in, absolute
// and with its links resolved): its projects, and its included builds' directories relative to dir.
func gradleLayout(raw []byte, dir string) (projects []gradleProject, included []string) {
	rel := func(p string) string {
		r, err := filepath.Rel(dir, evalOr(p))
		if err != nil {
			return ""
		}
		return filepath.ToSlash(r)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) < 3 || evalOr(f[1]) != dir {
			continue
		}
		switch {
		case f[0] == "vulnx-project" && len(f) == 5:
			projects = append(projects, gradleProject{path: f[2], dir: rel(f[3]), buildFile: rel(f[4])})
		case f[0] == "vulnx-included":
			included = append(included, rel(f[2]))
		}
	}
	return projects, included
}

// gradleManifest is the file a Gradle project's resolved graph is recorded under, relative to the folder: the
// gradle.lockfile in its directory when it has one, else its build file, else the settings file of its directory;
// "" when it has none in the folder. buildDir is the run's directory, relative to the folder; p's paths are
// relative to it.
func gradleManifest(root, buildDir string, p gradleProject, lockfiles map[string]bool) string {
	if p.dir == ".." || strings.HasPrefix(p.dir, "../") {
		return "" // outside the build's directory: not in the copy
	}
	dir := path.Join(buildDir, p.dir)
	if rel := path.Join(dir, "gradle.lockfile"); lockfiles[rel] {
		return rel
	}
	names := []string{"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}
	if p.buildFile != "" {
		names = append([]string{path.Base(p.buildFile)}, names...)
	}
	for _, name := range names {
		rel := path.Join(dir, name)
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err == nil {
			return rel
		}
	}
	return ""
}

// gradleIncludeBuild is an includeBuild in a settings script: includeBuild("dir"), includeBuild 'dir'.
var gradleIncludeBuild = regexp.MustCompile(`includeBuild\s*\(?\s*["']([^"'$]+)["']`)

// gradleIncludes are the directories a build's settings scripts include as builds, slashed and relative to the
// build's directory src: those inside it only.
func gradleIncludes(src string) []string {
	var out []string
	for _, name := range []string{"settings.gradle", "settings.gradle.kts"} {
		// bounded, and a regular file only (a FIFO would block): one not read includes nothing, and the build's own
		// run says what it then misses
		raw, err := fsread.ReadFile(filepath.Join(src, name), fsread.MaxConfigFile)
		if err != nil {
			continue
		}
		for _, m := range gradleIncludeBuild.FindAllSubmatch(raw, -1) {
			if d := path.Clean(filepath.ToSlash(string(m[1]))); d != "." && d != ".." && !strings.HasPrefix(d, "../") && !path.IsAbs(d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// gradleRootFileBytes bounds a file at the top of a build's directory copied whatever its name.
const gradleRootFileBytes = 1 << 20

// gradleKeep is what a Gradle build's copy holds, by path relative to the build's directory src: what the build
// reads to configure itself and resolve its dependencies, not its sources. That is its build scripts (*.gradle,
// *.gradle.kts, settings*), properties files, version catalogs and other TOML files, lockfiles, the gradle/
// directory, every file of buildSrc, build-logic and the builds settings include (includeBuild: plugin sources to
// compile), and the small files at the top of the directory (a version.txt a script reads). Left out: the wrapper
// (only the gradle on PATH runs), and everything else, sources, resources and data included. A plugin that
// reads such a file at configuration time (a JSON or YAML file deeper in the tree) may fail, and says so.
func gradleKeep(src string) func(rel string) bool {
	whole := append([]string{"buildSrc", "build-logic"}, gradleIncludes(src)...)
	return func(rel string) bool {
		if rel == "gradlew" || rel == "gradlew.bat" || strings.HasPrefix(rel, "gradle/wrapper/") || strings.Contains(rel, "/gradle/wrapper/") {
			return false
		}
		for _, w := range whole {
			if strings.HasPrefix(rel, w+"/") || strings.Contains(rel, "/"+w+"/") {
				return true
			}
		}
		base := path.Base(rel)
		switch {
		case strings.HasSuffix(base, ".gradle"), strings.HasSuffix(base, ".gradle.kts"), strings.HasPrefix(base, "settings"),
			strings.HasSuffix(base, ".properties"), strings.HasSuffix(base, ".toml"), strings.HasSuffix(base, ".lockfile"),
			strings.HasPrefix(rel, "gradle/") || strings.Contains(rel, "/gradle/"):
			return true
		case !strings.Contains(rel, "/"):
			st, err := os.Stat(filepath.Join(src, rel))
			return err == nil && st.Size() <= gradleRootFileBytes
		}
		return false
	}
}

// gradleRun is one gradle run in a build's copy: in dir (relative to the folder, below top, the build copied at
// copyDir), the projects it has, the included builds it names, and the graph of each project it resolved, into out.
type gradleRun struct {
	run      Resolution
	projects []gradleProject
	included []string // relative to the folder
	listed   bool     // its projects are known
	timedOut bool
}

// gradleBuildDir is whether a directory of the folder (relative, slashed) is a Gradle build of its own: it has a
// settings file, or it is a buildSrc.
func (rv resolver) gradleBuildDir(dir string) bool {
	if path.Base(dir) == "buildSrc" {
		return true
	}
	for _, name := range []string{"settings.gradle", "settings.gradle.kts"} {
		if _, err := os.Stat(filepath.Join(rv.root, filepath.FromSlash(dir), name)); err == nil {
			return true
		}
	}
	return false
}

// gradleResolveDir runs gradle in one directory of a build's copy: its projects with the init script, then their
// dependencies reports. Each project's graph goes into out under its manifest; a project the run gave no report
// (its task failed, or the run did) is in the run's NotResolved with why, when the run failed.
func (rv resolver) gradleResolveDir(gradle, initScript, copyDir, top, dir string, dirs []string, lockfiles map[string]bool,
	out map[string]lockResult) (gradleRun, []string) {
	res := gradleRun{run: Resolution{Tool: "gradle", Path: dir}}
	runDir := copyDir
	switch {
	case dir == top:
	case top == ".":
		runDir = filepath.Join(copyDir, filepath.FromSlash(dir))
	default:
		runDir = filepath.Join(copyDir, filepath.FromSlash(strings.TrimPrefix(dir, top+"/")))
	}
	// a directory with a build file but no settings file of its own would take the settings of a directory above
	// it in the copy: an empty one makes it the build of its own it is run as
	if dir != top {
		_, errG := os.Stat(filepath.Join(runDir, "settings.gradle"))
		_, errK := os.Stat(filepath.Join(runDir, "settings.gradle.kts"))
		if errG != nil && errK != nil {
			if err := os.WriteFile(filepath.Join(runDir, "settings.gradle"), nil, 0o600); err != nil {
				res.run.Err = err.Error()
				return res, nil
			}
		}
	}
	base := []string{"--no-daemon", "--console=plain", "-q", "--init-script", initScript}
	raw, err := rv.run(runDir, gradle, append(base, "projects")...)
	var manifests []string
	if err == nil {
		res.projects, res.included = gradleLayout(raw, evalOr(runDir))
		if len(res.projects) == 0 { // the init script printed nothing: the project paths from the report, as directories
			for _, p := range gradleProjects(raw) {
				d := strings.ReplaceAll(strings.TrimPrefix(p, ":"), ":", "/")
				res.projects = append(res.projects, gradleProject{path: p, dir: cmp.Or(d, ".")})
			}
		}
		projectDir := map[string]string{}
		tasks := append(slices.Clone(base), "--continue")
		for _, p := range res.projects {
			projectDir[p.path] = path.Join(dir, p.dir)
			tasks = append(tasks, strings.TrimSuffix(p.path, ":")+":dependencies")
		}
		raw, err = rv.run(runDir, gradle, tasks...)
		// --continue reports every project it could: a project that failed leaves the others' graphs
		report := gradleReportIn(raw, projectDir)
		for _, p := range res.projects {
			m := gradleManifest(rv.root, dir, p, lockfiles)
			r, reported := report[p.path]
			switch {
			case m == "":
			case len(r.entries)+len(r.skipped)+len(r.kept) > 0:
				out[m] = r
				manifests = append(manifests, m)
				res.run.Manifests++
			case !reported && err != nil:
				res.run.NotResolved = append(res.run.NotResolved, m+": gradle resolution failed: "+err.Error())
			}
		}
		for i, inc := range res.included {
			res.included[i] = path.Join(dir, inc)
		}
	} else {
		// no project is known: the build files of the directories this run covers (not a build of their own below
		// it) are what it did not resolve
		for _, d := range dirs {
			if under(d, dir) && (d == dir || !rv.gradleBuildDir(d)) {
				if m := gradleManifest(rv.root, d, gradleProject{dir: "."}, lockfiles); m != "" {
					res.run.NotResolved = append(res.run.NotResolved, m+": gradle resolution failed: "+err.Error())
				}
			}
		}
	}
	res.listed = len(res.projects) > 0
	if err != nil {
		res.run.Err = err.Error()
		var timeout timeoutError
		res.timedOut = errors.As(err, &timeout)
	}
	return res, manifests
}

// resolveGradle resolves the folder's Gradle builds: dirs are the directories holding a Gradle build file and
// lockfiles the gradle.lockfile paths (relative, slashed). It returns each resolved project's graph by the
// manifest it is recorded under, and a Resolution per gradle run: one per top-level build, then one per included
// build, buildSrc or nested build in its directory that is none of its projects (at most maxNestedRuns).
func (rv resolver) resolveGradle(dirs []string, lockfiles map[string]bool) (map[string]lockResult, []Resolution) {
	out := map[string]lockResult{}
	var runs []Resolution
	gradle, toolErr := rv.tool("gradle")
	var initScript string
	if toolErr == nil {
		f, err := os.CreateTemp("", "vulnx-gradle-init-*.gradle")
		if err == nil {
			initScript = f.Name()
			_, err = f.WriteString(gradleInitScript)
			err = errors.Join(err, f.Close())
			defer func() { _ = os.Remove(initScript) }()
		}
		if err != nil {
			toolErr = fmt.Errorf("the init script could not be written: %w", err)
		}
	}
	for _, top := range buildRoots(dirs) {
		run := Resolution{Tool: "gradle", Path: top}
		if toolErr != nil {
			run.Err = toolErr.Error()
			runs = append(runs, run)
			continue
		}
		src := filepath.Join(rv.root, filepath.FromSlash(top))
		copyDir, cleanup, err := copyBuild(src, gradleKeep(src))
		if err != nil {
			run.Err = err.Error()
			runs = append(runs, run)
			continue
		}
		build := len(runs)
		var manifests []string
		covered := map[string]bool{} // directories (relative to the folder) that are a project of a run
		queue, queued := []string{top}, map[string]bool{top: true}
		nested := 0
		timedOut, unlisted := false, false
		for len(queue) > 0 || !timedOut && rv.ctx.Err() == nil {
			if len(queue) == 0 {
				// the build's directories no run has covered: a nested build of their own (its own settings), buildSrc,
				// a build file none of the projects has
				for _, d := range dirs {
					// when the build's projects are not known, its directories are taken as its projects: only a
					// build of their own gets a run
					if under(d, top) && !covered[d] && !queued[d] && (!unlisted || rv.gradleBuildDir(d)) {
						queue, queued[d] = append(queue, d), true
					}
				}
				if len(queue) == 0 {
					break
				}
			}
			dir := queue[0]
			queue = queue[1:]
			if covered[dir] && dir != top {
				continue
			}
			if dir != top {
				if timedOut || rv.ctx.Err() != nil { // a queued build that does not run is listed, as one past the bound is
					runs = append(runs, Resolution{Tool: "gradle", Path: dir, Err: "not run: an earlier gradle run under " + top + " timed out or was cancelled"})
					continue
				}
				if nested++; nested > maxNestedRuns {
					runs = append(runs, Resolution{Tool: "gradle", Path: dir,
						Err: fmt.Sprintf("not run: more than %d further gradle runs under %s", maxNestedRuns, top)})
					continue
				}
			}
			res, ms := rv.gradleResolveDir(gradle, initScript, copyDir, top, dir, dirs, lockfiles, out)
			manifests = append(manifests, ms...)
			timedOut = timedOut || res.timedOut
			unlisted = unlisted || dir == top && !res.listed
			covered[dir] = true
			for _, p := range res.projects {
				covered[path.Join(dir, p.dir)] = true
			}
			for _, inc := range res.included {
				switch {
				case !under(inc, top):
					res.run.NotResolved = append(res.run.NotResolved, inc+": an included build outside the build's directory: not resolved")
				case !queued[inc]:
					queue, queued[inc] = append(queue, inc), true
				}
			}
			runs = append(runs, res.run)
		}
		removeCopy(cleanup, &runs[build], out, manifests)
	}
	return out, runs
}
