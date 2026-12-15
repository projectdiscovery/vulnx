package scan

// Maven resolution for --resolve: mvn dependency:tree, run once per top-level pom.xml (its modules in the same
// reactor) in a copy holding only the folder's pom.xml files (all of them, for parents in sibling directories),
// gives each module's full dependency tree.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// mavenTreeGoal is the dependency plugin release whose tree goal writes JSON (3.7.0 and later), named in full so
// the build's own plugin version does not decide the format.
const mavenTreeGoal = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree"

// mavenTreeFile is where each module's tree is written, in the copy.
const mavenTreeFile = "vulnx-tree.json"

type mavenNode struct {
	GroupID    string      `json:"groupId"`
	ArtifactID string      `json:"artifactId"`
	Version    string      `json:"version"`
	Classifier string      `json:"classifier"`
	Type       string      `json:"type"`
	Scope      string      `json:"scope"`
	Optional   string      `json:"optional"`
	Children   []mavenNode `json:"children"`
}

// mavenTree reads one module's dependency tree: every artifact (its classifier and type as purl qualifiers),
// direct the root's children, each with what it depends on; a dependency on a module of the project at its version
// (modules: group:artifact:version, pomCoordinates and the modules the reactor resolved) is kept as the project's own.
func mavenTree(raw []byte, modules map[string]bool) (lockResult, error) {
	var root mavenNode
	if err := json.Unmarshal(raw, &root); err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "maven", graph: newGraph(true, true, ""), resolvedBy: "maven"}
	// every level is read: the JSON decoder bounds the nesting, and a tree has no cycle
	var walk func(n mavenNode, parent string)
	walk = func(n mavenNode, parent string) {
		for _, c := range n.Children {
			key := c.GroupID + ":" + c.ArtifactID
			var ref string
			switch {
			case c.GroupID == "" || c.ArtifactID == "" || c.Version == "":
				continue
			case isModule(modules, c.GroupID, c.ArtifactID, c.Version):
				ref = r.keep(key, c.Version, "a module of this project")
			default:
				ref = r.add(mavenArtifactPurl(c.GroupID, c.ArtifactID, c.Version, c.Classifier, c.Type))
			}
			if parent == "" {
				r.graph.setDirect(ref)
			} else {
				r.graph.edge(parent, ref)
			}
			walk(c, ref)
		}
	}
	walk(root, "")
	return r, nil
}

// maxNestedRuns bounds the further mvn runs a build gets, one per pom.xml directory its first run gave no tree.
const maxNestedRuns = 16

// mavenMissingPOM is Maven's warning for a dependency whose POM the repository does not have (or has broken): it is
// resolved with no dependencies of its own, which -q hides.
var mavenMissingPOM = regexp.MustCompile(`(?m)^\[WARNING\] The POM for (\S+) is (missing|invalid)`)

// mavenWarnings reads mvn's output for the dependencies whose POM is missing or invalid: purl -> what to say of it.
func mavenWarnings(out []byte, into map[string]string) {
	for _, m := range mavenMissingPOM.FindAllSubmatch(out, -1) {
		coords := strings.Split(string(m[1]), ":") // group:artifact:type[:classifier]:version
		if len(coords) < 4 || len(coords) > 5 {
			continue
		}
		classifier := ""
		if len(coords) == 5 {
			classifier = coords[3]
		}
		purl := mavenArtifactPurl(coords[0], coords[1], coords[len(coords)-1], classifier, coords[2])
		into[purl] = "maven: the POM for " + string(m[1]) + " is " + string(m[2]) + ", so what it depends on is not known"
	}
}

// resolveMaven resolves the folder's pom.xml files: rels are their paths, relative and slashed. It returns each
// resolved pom's result by path, a Resolution per mvn run, and per resolved pom the dependencies Maven warned about
// (path -> purl -> warning).
//
// mvn runs once per top-level pom.xml, its modules in the same reactor, with --fail-at-end so a module that fails
// leaves the others resolved. Then each pom.xml directory below it that the reactor gave no tree (a standalone
// project nested in the build's directory, a module that failed) gets a run of its own, at most maxNestedRuns.
func (rv resolver) resolveMaven(rels []string, modules map[string]bool) (map[string]lockResult, []Resolution, map[string]map[string]string) {
	var dirs []string
	for _, rel := range rels {
		dirs = append(dirs, path.Dir(rel))
	}
	out := map[string]lockResult{}
	var runs []Resolution
	warnings := map[string]map[string]string{}
	mvn, toolErr := rv.tool("mvn")
	for _, top := range buildRoots(dirs) {
		run := Resolution{Tool: "maven", Path: top}
		if toolErr != nil {
			run.Err = toolErr.Error()
			runs = append(runs, run)
			continue
		}
		// every pom.xml in the folder is copied, not only this build's: a module's parent may be a sibling
		// directory's (<relativePath>../parent/pom.xml</relativePath>), and Maven reads it from there
		copyDir, cleanup, err := copyBuild(rv.root, func(rel string) bool { return path.Base(rel) == "pom.xml" })
		if err != nil {
			run.Err = err.Error()
			runs = append(runs, run)
			continue
		}
		var manifests []string
		mvnRun := func(dir string) (Resolution, bool) {
			run := Resolution{Tool: "maven", Path: dir}
			// -B: no prompt or colour; -fae: every module that can be resolved is; the tree goal only, so no build
			// phase runs. Not -q: its warnings name the dependencies whose POM is missing.
			raw, err := rv.run(filepath.Join(copyDir, filepath.FromSlash(dir)), mvn, "-B", "-fae", mavenTreeGoal,
				"-DoutputType=json", "-DoutputFile="+mavenTreeFile)
			ms := rv.mavenTrees(copyDir, dir, rels, modules, out, &run)
			// a run's warnings are said of the trees it wrote only: another build may name a repository that has the POM
			missing := map[string]string{}
			mavenWarnings(raw, missing)
			for _, rel := range ms {
				for _, e := range out[rel].entries {
					if w, ok := missing[e]; ok {
						if warnings[rel] == nil {
							warnings[rel] = map[string]string{}
						}
						warnings[rel][e] = w
					}
				}
			}
			manifests = append(manifests, ms...)
			if err != nil {
				run.Err = err.Error()
			}
			var timeout timeoutError
			return run, errors.As(err, &timeout)
		}
		build := len(runs)
		first, timedOut := mvnRun(top)
		runs = append(runs, first)
		nested := 0
		for _, rel := range rels {
			dir := path.Dir(rel)
			if _, done := out[rel]; done || dir == top || !under(dir, top) || timedOut || rv.ctx.Err() != nil {
				continue
			}
			if nested++; nested > maxNestedRuns {
				runs = append(runs, Resolution{Tool: "maven", Path: dir,
					Err: fmt.Sprintf("not run: more than %d further mvn runs under %s", maxNestedRuns, top)})
				continue
			}
			var again Resolution
			again, timedOut = mvnRun(dir)
			runs = append(runs, again)
		}
		removeCopy(cleanup, &runs[build], out, manifests)
	}
	return out, runs, warnings
}

// under is whether the slashed relative directory dir is top or below it: never one outside the folder ("../x").
func under(dir, top string) bool {
	if dir == ".." || strings.HasPrefix(dir, "../") {
		return false
	}
	return top == "." || dir == top || strings.HasPrefix(dir, top+"/")
}

// mavenTrees reads the trees one mvn run in dir wrote: for each pom.xml there or below that has none yet. The
// modules the run resolved (each tree's root) are modules of the project at their version, whatever the folder's
// own pom.xml files say.
func (rv resolver) mavenTrees(copyDir, dir string, rels []string, modules map[string]bool, out map[string]lockResult, run *Resolution) []string {
	raws := map[string][]byte{}
	reactor := maps.Clone(modules)
	if reactor == nil {
		reactor = map[string]bool{}
	}
	for _, rel := range rels {
		if _, done := out[rel]; done || !under(path.Dir(rel), dir) {
			continue
		}
		raw, err := fsread.ReadFile(filepath.Join(copyDir, filepath.FromSlash(path.Dir(rel)), mavenTreeFile), fsread.MaxPackageDB)
		if errors.Is(err, fs.ErrNotExist) {
			continue // a module the reactor did not build: its pom.xml is read as written
		}
		if err != nil {
			run.NotResolved = append(run.NotResolved, rel+": its dependency tree could not be read: "+err.Error())
			continue
		}
		raws[rel] = raw
		var root mavenNode
		if json.Unmarshal(raw, &root) == nil && root.ArtifactID != "" {
			reactor[root.GroupID+":"+root.ArtifactID+":"+root.Version] = true
		}
	}
	var manifests []string
	for _, rel := range sortedKeys(raws) {
		r, err := mavenTree(raws[rel], reactor)
		if err != nil {
			run.NotResolved = append(run.NotResolved, rel+": its dependency tree could not be read: "+err.Error())
			continue
		}
		out[rel] = r
		manifests = append(manifests, rel)
		run.Manifests++
	}
	return manifests
}

// mergeResolved is a manifest's resolved result with what its own reading named that resolution did not
// (a system-scope jar, a dependency of a module the build could not resolve): listed as before.
func mergeResolved(resolved, written lockResult) lockResult {
	covered := map[string]bool{}
	for _, e := range resolved.entries {
		group, name, _ := purlParts(e)
		covered[group+":"+name] = true
	}
	for _, k := range resolved.kept {
		covered[k.Name] = true
	}
	for _, s := range written.skipped {
		if !covered[s.Name] {
			resolved.graph.setDirect(resolved.skip(s.Name, s.Version, s.Reason))
		}
	}
	for _, k := range written.kept {
		if !covered[k.Name] {
			resolved.graph.setDirect(resolved.keep(k.Name, k.Version, k.Reason))
		}
	}
	return resolved
}
