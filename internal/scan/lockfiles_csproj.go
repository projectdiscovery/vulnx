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

// nugetExactVersion is a NuGet version, alone or as an exact range ([1.2.3]).
var nugetExactVersion = regexp.MustCompile(`^\[?\s*(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*\]?$`)

// parseProjectFile reads a .NET project file's PackageReference items: each is direct; what they depend on is not
// recorded.
func parseProjectFile(raw []byte) (lockResult, error) {
	var project struct {
		ItemGroups []struct {
			Refs []struct {
				Include         string `xml:"Include,attr"`
				Version         string `xml:"Version,attr"`
				VersionOverride string `xml:"VersionOverride,attr"`
				VersionElement  string `xml:"Version"`
			} `xml:"PackageReference"`
		} `xml:"ItemGroup"`
	}
	if err := xml.Unmarshal(raw, &project); err != nil {
		return lockResult{}, err
	}
	r := lockResult{eco: "nuget", graph: newGraph(true, false,
		"a .NET project file names the packages it references, not what they depend on (packages.lock.json does)")}
	for _, g := range project.ItemGroups {
		for _, ref := range g.Refs {
			name := strings.TrimSpace(ref.Include)
			if name == "" || strings.ContainsAny(name, "$;") {
				continue
			}
			version := cmp.Or(strings.TrimSpace(ref.VersionOverride), strings.TrimSpace(ref.Version), strings.TrimSpace(ref.VersionElement))
			n := ""
			if m := nugetExactVersion.FindStringSubmatch(version); m != nil {
				n = r.add(nugetPurl(name, m[1]))
			} else {
				n = r.skip(name, "", "no version pinned")
			}
			r.graph.setDirect(n)
		}
	}
	return r, nil
}
