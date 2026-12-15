package scan

// Java projects, read for a folder scan: a Maven pom.xml's direct dependencies, with the versions its properties,
// its dependency management and its parent POMs in the folder give them, and a Gradle lockfile's resolved
// dependencies. Nothing is fetched: what only a Maven resolution would know (a parent or BOM from a repository,
// the transitive dependencies) is said, not guessed.

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// mavenPurl is a Maven artifact's purl.
func mavenPurl(group, artifact, version string) string {
	return fmt.Sprintf("pkg:maven/%s/%s@%s", url.PathEscape(group), url.PathEscape(artifact), purlVersion(version))
}

// mavenArtifactPurl is a Maven artifact's purl with its classifier and its type as qualifiers, as purl-spec has
// them: the type only when it is not jar (the default).
func mavenArtifactPurl(group, artifact, version, classifier, typ string) string {
	q := url.Values{}
	if classifier = strings.TrimSpace(classifier); classifier != "" {
		q.Set("classifier", classifier)
	}
	if typ = strings.TrimSpace(typ); typ != "" && typ != "jar" {
		q.Set("type", typ)
	}
	if len(q) == 0 {
		return mavenPurl(group, artifact, version)
	}
	return mavenPurl(group, artifact, version) + "?" + q.Encode()
}

// gradleLockNote is what a Gradle lockfile does not record.
const gradleLockNote = "a Gradle lockfile records no dependency graph: what the build asks for is in its build scripts"

// parseGradleLock reads a Gradle lockfile (gradle.lockfile, buildscript-gradle.lockfile, or one configuration's
// under gradle/dependency-locks): a group:artifact:version line per resolved dependency, the configurations
// using it after "=".
func parseGradleLock(raw []byte) (lockResult, error) {
	r := lockResult{eco: "maven", graph: newGraph(false, false, gradleLockNote)}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		coords, _, _ := strings.Cut(line, "=")
		parts := strings.Split(coords, ":")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			continue
		}
		r.add(mavenPurl(parts[0], parts[1], parts[2]))
	}
	return r, sc.Err()
}

// gradleLegacyLock is whether a folder-relative path is a Gradle configuration's lockfile from before Gradle 6
// (gradle/dependency-locks/<configuration>.lockfile).
func gradleLegacyLock(rel string) bool {
	return strings.HasSuffix(rel, ".lockfile") && (strings.HasPrefix(rel, "gradle/dependency-locks/") ||
		strings.Contains(rel, "/gradle/dependency-locks/"))
}

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Type       string `xml:"type"`
	Classifier string `xml:"classifier"`
}

// key is a dependency's management key in Maven: group, artifact, type (jar unless given) and classifier.
func (d pomDependency) key(group, artifact string) string {
	return group + ":" + artifact + ":" + firstOf(d.Type, "jar") + ":" + strings.TrimSpace(d.Classifier)
}

type pomProperties struct {
	Entries []struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:",any"`
}

type pomProject struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Name       string `xml:"name"`
	Parent     struct {
		GroupID      string  `xml:"groupId"`
		ArtifactID   string  `xml:"artifactId"`
		Version      string  `xml:"version"`
		RelativePath *string `xml:"relativePath"`
	} `xml:"parent"`
	Properties   pomProperties   `xml:"properties"`
	Management   []pomDependency `xml:"dependencyManagement>dependencies>dependency"`
	Dependencies []pomDependency `xml:"dependencies>dependency"`
	Profiles     []struct {
		Activation struct {
			ActiveByDefault string `xml:"activeByDefault"`
		} `xml:"activation"`
		Properties   pomProperties   `xml:"properties"`
		Management   []pomDependency `xml:"dependencyManagement>dependencies>dependency"`
		Dependencies []pomDependency `xml:"dependencies>dependency"`
	} `xml:"profiles>profile"`
}

// maxPOMParents bounds a chain of parent POMs read from the folder.
const maxPOMParents = 10

func readPOM(path string) (pomProject, error) {
	raw, err := fsread.ReadFile(path, fsread.MaxConfigFile)
	if err != nil {
		return pomProject{}, err
	}
	return decodePOM(raw)
}

// decodePOM decodes a pom.xml in the encoding it declares (UTF-8, ISO-8859-1 or windows-1252; UTF-16 by its byte
// order mark; any other passed through as UTF-8). The dependencies, properties and dependency management of a
// profile active by default are read as the project's own, after them, as Maven applies it when no other profile
// is activated (which only the build knows).
func decodePOM(raw []byte) (pomProject, error) {
	utf16 := false
	if dec, ok := decodeUTF16(raw); ok {
		raw, utf16 = dec, true
	}
	var p pomProject
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.Strict = false
	d.Entity = xml.HTMLEntity
	d.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		table, ok := singleByteCharsets[strings.ToLower(strings.TrimSpace(label))]
		if !ok || utf16 {
			return in, nil
		}
		return decodeSingleByte(in, table)
	}
	if err := d.Decode(&p); err != nil {
		return pomProject{}, err
	}
	for _, prof := range p.Profiles {
		if strings.TrimSpace(prof.Activation.ActiveByDefault) == "true" {
			p.Properties.Entries = append(p.Properties.Entries, prof.Properties.Entries...)
			p.Management = append(p.Management, prof.Management...)
			p.Dependencies = append(p.Dependencies, prof.Dependencies...)
		}
	}
	return p, nil
}

// pomParents is the chain of parent POMs a pom.xml inherits from that are in the folder (its relativePath,
// ../pom.xml unless set), nearest first, and the coordinates of the first parent that is not ("" when none).
func pomParents(path, root string, p pomProject) (chain []pomProject, remote string) {
	for range maxPOMParents {
		if p.Parent.ArtifactID == "" {
			return chain, ""
		}
		coords := p.Parent.GroupID + ":" + p.Parent.ArtifactID + ":" + p.Parent.Version
		rel := "../pom.xml"
		if p.Parent.RelativePath != nil {
			rel = strings.TrimSpace(*p.Parent.RelativePath)
		}
		if rel == "" {
			return chain, coords
		}
		next := filepath.Join(filepath.Dir(path), filepath.FromSlash(rel))
		if st, err := os.Stat(next); err == nil && st.IsDir() {
			next = filepath.Join(next, "pom.xml")
		}
		real, inside := realInside(root, next) // its links followed: a link out of the folder is not read
		if !inside {
			return chain, coords // the folder's own files only
		}
		parent, err := readPOM(real)
		group := parent.GroupID
		if group == "" {
			group = parent.Parent.GroupID
		}
		if err != nil || parent.ArtifactID != p.Parent.ArtifactID || group != p.Parent.GroupID || !sameParentVersion(p, parent) {
			return chain, coords // another project's pom.xml (or another release of the parent): Maven fetches the parent
		}
		chain = append(chain, parent)
		path, p = next, parent
	}
	return chain, ""
}

// sameParentVersion is whether the pom.xml found where a parent is looked for is the version the child names (a
// version written with a property is taken as matching: which one it is only the build knows).
func sameParentVersion(child, parent pomProject) bool {
	want, have := strings.TrimSpace(child.Parent.Version), firstOf(parent.Version, parent.Parent.Version)
	return want == "" || want == have || strings.Contains(want+have, "${")
}

var pomProperty = regexp.MustCompile(`\$\{([^}]+)\}`)

// pomEntity is an XML entity reference left in a value: one a DTD declares, which the reading here does not expand.
var pomEntity = regexp.MustCompile(`&[A-Za-z_:][-A-Za-z0-9_.:]*;`)

// nestedReference is the first ${...} holding another (${${k}}) in s, whole; "" when there is none.
func nestedReference(s string) string {
	for i := strings.Index(s, "${"); i >= 0; {
		depth, nested := 0, false
		j := i
		for ; j < len(s); j++ {
			if strings.HasPrefix(s[j:], "${") {
				if depth++; depth > 1 {
					nested = true
				}
				j++
				continue
			}
			if s[j] == '}' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		if nested {
			return s[i:min(j+1, len(s))]
		}
		next := strings.Index(s[min(j+1, len(s)):], "${")
		if next < 0 {
			return ""
		}
		i = j + 1 + next
	}
	return ""
}

// pomModel is a pom.xml with its parents in the folder: the values its ${...} references take.
type pomModel struct {
	props map[string]string
}

// maxPOMValue bounds what a value expands to: properties each referring to another several times would otherwise
// grow it exponentially over the rounds.
const maxPOMValue = 4 << 10

// resolve expands the references in s; missing is the first one nothing in the folder defines. A value that does
// not resolve in 10 rounds (a cycle) or would grow past maxPOMValue is missing as a whole.
func (m pomModel) resolve(s string) (out, missing string) {
	s = strings.TrimSpace(s)
	written := s
	for range 10 {
		if !strings.Contains(s, "${") {
			return s, ""
		}
		if nested := nestedReference(s); nested != "" {
			return s, nested // Maven does not expand one either
		}
		missing = ""
		size, over := len(s), false
		s = pomProperty.ReplaceAllStringFunc(s, func(ref string) string {
			name := ref[2 : len(ref)-1]
			if v, ok := m.props[name]; ok && !over {
				if size += len(v) - len(ref); size <= maxPOMValue {
					return v
				}
				over = true
			}
			if missing == "" {
				missing = ref
			}
			return ref
		})
		if over {
			return written, written
		}
		if missing != "" {
			return s, missing
		}
	}
	if !strings.Contains(s, "${") {
		return s, "" // the last round resolved it
	}
	return s, s
}

// parsePOM reads a pom.xml's dependencies (its own and those its parents in the folder declare) as direct, each
// at the version written or managed by a dependencyManagement section in the chain, with ${...} expanded from the
// chain's properties. A dependency whose version only a Maven resolution would give (managed by a parent or a BOM
// from a repository), a range, or a property nothing defines is listed as not checked, with why. A system-scope jar
// is a local file. Transitive dependencies are not known: the SBOM says so.
func parsePOM(path, root string) (lockResult, error) {
	p, err := readPOM(path)
	if err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "maven", graph: newGraph(true, false, "pom.xml names direct dependencies only: the transitive ones need a Maven resolution")}
	parents, remote := pomParents(path, root, p)
	chain := make([]pomProject, 0, len(parents)+1) // outermost parent first, the pom.xml itself last
	for i := len(parents) - 1; i >= 0; i-- {
		chain = append(chain, parents[i])
	}
	chain = append(chain, p)
	m := pomChainModel(p, chain)
	managed := map[string]string{}
	imports := 0
	for _, c := range chain {
		for _, d := range c.Management {
			g, _ := m.resolve(d.GroupID)
			a, _ := m.resolve(d.ArtifactID)
			d.Type, _ = m.resolve(d.Type) // a type or classifier from a property is matched and named as it expands
			d.Classifier, _ = m.resolve(d.Classifier)
			if d.Scope == "import" {
				imports++ // a BOM: its versions need a Maven resolution
				continue
			}
			if v, _ := m.resolve(d.Version); v != "" {
				managed[d.key(g, a)] = d.Version
			}
		}
	}
	// a dependency is one per group, artifact, type and classifier (two classifiers of one artifact are two), the
	// nearest pom.xml's declaration winning
	var order []string
	deps := map[string]pomDependency{}
	names := map[string]string{}
	for _, c := range chain {
		for _, d := range c.Dependencies {
			g, _ := m.resolve(d.GroupID)
			a, _ := m.resolve(d.ArtifactID)
			d.Type, _ = m.resolve(d.Type)
			d.Classifier, _ = m.resolve(d.Classifier)
			dk := d.key(g, a)
			if _, seen := deps[dk]; !seen {
				order = append(order, dk)
			}
			deps[dk], names[dk] = d, g+":"+a
		}
	}
	for _, dk := range order {
		d, key := deps[dk], names[dk]
		g, a, _ := strings.Cut(key, ":")
		written := d.Version
		if written == "" {
			written = managed[dk]
		}
		v, missing := m.resolve(written)
		switch {
		case g == "" || a == "" || strings.Contains(key, "${"):
			r.graph.setDirect(r.skip(key, d.Version, "no group or artifact a Maven build would read"))
		case d.Scope == "system":
			r.graph.setDirect(r.skip(key, v, "a system-scope jar on a local path"))
		case written == "" && imports > 0:
			r.graph.setDirect(r.skip(key, "", "version managed by an imported BOM, which needs a Maven resolution"))
		case written == "" && remote != "":
			r.graph.setDirect(r.skip(key, "", "version managed by the parent POM "+remote+", not in the folder"))
		case written == "":
			r.graph.setDirect(r.skip(key, "", "no version given"))
		case missing != "" && strings.Count(missing, "${") > 1:
			r.graph.setDirect(r.skip(key, written, "version from "+missing+", a nested property reference Maven does not expand"))
		case missing != "":
			r.graph.setDirect(r.skip(key, written, "version from "+missing+", a property not defined in the folder"))
		case v == "":
			r.graph.setDirect(r.skip(key, "", "no version: "+written+" expands to nothing"))
		case pomEntity.MatchString(v):
			r.graph.setDirect(r.skip(key, v, "version from an XML entity the pom.xml's DTD declares, not expanded here"))
		case strings.HasPrefix(v, "[") || strings.HasPrefix(v, "("):
			r.graph.setDirect(r.skip(key, v, "a version range"))
		case v == "LATEST" || v == "RELEASE":
			r.graph.setDirect(r.skip(key, v, "not a fixed version"))
		default:
			r.graph.setDirect(r.add(mavenArtifactPurl(g, a, v, d.Classifier, d.Type)))
		}
	}
	return r, nil
}

// pomChainModel is the values a pom.xml's ${...} references take, its chain of parents in the folder outermost
// first and the pom.xml itself last. The prefixless groupId, artifactId and version are the project's unless its
// properties define them (model properties come first in Maven); project.*, pom.* and parent.* are always the
// project's.
func pomChainModel(p pomProject, chain []pomProject) pomModel {
	m := pomModel{props: map[string]string{}}
	group, version := firstOf(p.GroupID, p.Parent.GroupID), firstOf(p.Version, p.Parent.Version)
	m.props["groupId"], m.props["version"], m.props["artifactId"] = group, version, p.ArtifactID
	for _, c := range chain {
		for _, e := range c.Properties.Entries {
			m.props[e.XMLName.Local] = strings.TrimSpace(e.Value)
		}
	}
	for _, k := range []string{"project.groupId", "pom.groupId"} {
		m.props[k] = group
	}
	for _, k := range []string{"project.version", "pom.version"} {
		m.props[k] = version
	}
	m.props["project.artifactId"], m.props["pom.artifactId"] = p.ArtifactID, p.ArtifactID
	m.props["project.parent.version"], m.props["parent.version"] = p.Parent.Version, p.Parent.Version
	m.props["project.parent.groupId"], m.props["parent.groupId"] = p.Parent.GroupID, p.Parent.GroupID
	return m
}

func firstOf(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

// pomCoordinates is a pom.xml's own group:artifact:version ("" when unreadable), for telling a dependency on
// another module of the same project from a release of the same name (a vendored fork, a test fixture's pom.xml).
// The version is expanded with the pom.xml's own properties; one only its parents define stays as written, and
// matches any version (modules.has).
func pomCoordinates(path string) string {
	p, err := readPOM(path)
	if err != nil || p.ArtifactID == "" {
		return ""
	}
	version, _ := pomChainModel(p, []pomProject{p}).resolve(firstOf(p.Version, p.Parent.Version))
	return firstOf(p.GroupID, p.Parent.GroupID) + ":" + strings.TrimSpace(p.ArtifactID) + ":" + version
}

// isModule is whether group:artifact at version is a module of the project: modules holds each pom.xml's
// group:artifact:version (pomCoordinates); a module whose version the folder alone does not give is any version.
func isModule(modules map[string]bool, group, artifact, version string) bool {
	if modules[group+":"+artifact+":"+version] {
		return true
	}
	prefix := group + ":" + artifact + ":"
	for k := range modules {
		if v, ok := strings.CutPrefix(k, prefix); ok && (v == "" || strings.Contains(v, "${")) {
			return true
		}
	}
	return false
}

// keepModules moves what a pom.xml depends on that is a module of the project (a pom.xml in the folder at the
// version asked for) from its entries to what the SBOM keeps: local code, not a release.
func (r *lockResult) keepModules(modules map[string]bool) {
	kept := r.entries[:0]
	for _, e := range r.entries {
		group, name, version := purlParts(e)
		if !isModule(modules, group, name, version) {
			kept = append(kept, e)
			continue
		}
		delete(r.graph.direct, e)
		r.graph.setDirect(r.keep(group+":"+name, version, "a module of this project"))
	}
	r.entries = kept
}
