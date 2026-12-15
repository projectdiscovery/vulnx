package scan

// A .NET project file (.csproj, .fsproj, .vbproj) read for the packages it references, where no packages.lock.json
// beside it records what was restored (lockParserForPath): a PackageReference at one exact version is what NuGet
// restores for it (the lowest version a reference allows); a range, a floating version or one set elsewhere
// (an MSBuild property, central package management) is not checked.

import (
	"cmp"
	"encoding/xml"
	"path"
	"regexp"
	"slices"
	"strings"
)

// dotnetProject is whether a file name is a .NET project file's.
func dotnetProject(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".csproj", ".fsproj", ".vbproj":
		return true
	}
	return false
}

// nugetExactVersion is a NuGet version, alone or as an exact range ([1.2.3]): both brackets or neither.
var nugetExactVersion = regexp.MustCompile(`^(?:` + nugetVersion + `|\[\s*` + nugetVersion + `\s*\])$`)

const nugetVersion = `(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)`

// msbuildLiteral is whether an item's Include, Update or Remove names one item as written: no property, list,
// wildcard or item transform.
func msbuildLiteral(s string) bool {
	return s != "" && !strings.ContainsAny(s, "$;*?@%")
}

// parseProjectFile reads a .NET project file's PackageReference items: each is direct; what they depend on is not
// recorded. An unconditional Update sets the version of the references above it, and a Remove drops them (in the
// order MSBuild evaluates them); an Update with a Condition (its own or its ItemGroup's) leaves the version unknown,
// and such a Remove is not applied.
func parseProjectFile(raw []byte) (lockResult, error) {
	var project struct {
		ItemGroups []struct {
			Condition string `xml:"Condition,attr"`
			Refs      []struct {
				Include                string `xml:"Include,attr"`
				Update                 string `xml:"Update,attr"`
				Remove                 string `xml:"Remove,attr"`
				Condition              string `xml:"Condition,attr"`
				Version                string `xml:"Version,attr"`
				VersionOverride        string `xml:"VersionOverride,attr"`
				VersionElement         string `xml:"Version"`
				VersionOverrideElement string `xml:"VersionOverride"`
			} `xml:"PackageReference"`
		} `xml:"ItemGroup"`
	}
	if err := xml.Unmarshal(raw, &project); err != nil {
		return lockResult{}, err
	}
	type reference struct{ name, version string }
	var refs []reference
	for _, g := range project.ItemGroups {
		for _, ref := range g.Refs {
			version := strings.TrimSpace(cmp.Or(ref.VersionOverride, ref.VersionOverrideElement, ref.Version, ref.VersionElement))
			// a Condition on the item or on its ItemGroup: either may be false where MSBuild evaluates it
			conditional := strings.TrimSpace(ref.Condition) != "" || strings.TrimSpace(g.Condition) != ""
			switch include, update, remove := strings.TrimSpace(ref.Include), strings.TrimSpace(ref.Update), strings.TrimSpace(ref.Remove); {
			case include != "":
				if !strings.ContainsAny(include, "$;") {
					refs = append(refs, reference{include, version})
				}
			case msbuildLiteral(update):
				for i := range refs {
					if version != "" && strings.EqualFold(refs[i].name, update) {
						refs[i].version = version
						if conditional {
							refs[i].version = "" // set only where the condition holds
						}
					}
				}
			case msbuildLiteral(remove) && !conditional:
				refs = slices.DeleteFunc(refs, func(r reference) bool { return strings.EqualFold(r.name, remove) })
			}
		}
	}
	r := lockResult{eco: "nuget", graph: newGraph(true, false,
		"a .NET project file names the packages it references, not what they depend on (packages.lock.json does)")}
	for _, ref := range refs {
		n := ""
		if m := nugetExactVersion.FindStringSubmatch(ref.version); m != nil {
			n = r.add(nugetPurl(ref.name, cmp.Or(m[1], m[2])))
		} else {
			n = r.skip(ref.name, "", "no version pinned")
		}
		r.graph.setDirect(n)
	}
	return r, nil
}
