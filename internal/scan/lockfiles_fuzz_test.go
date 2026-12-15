package scan

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
)

// FuzzLockParsers feeds each lockfile parser, and the build tools' reports --resolve reads, arbitrary bytes: a
// malformed file must read as an error or as less, never crash the scan.
func FuzzLockParsers(f *testing.F) {
	names := make([]string, 0, len(lockParsers))
	for name := range lockParsers {
		names = append(names, name)
	}
	sort.Strings(names)
	names = append(names, "requirements.txt", "pylock.dev.toml")
	extra := []func([]byte){
		func(b []byte) { gradleReport(b) },
		func(b []byte) { _, _ = mavenTree(b, map[string]bool{}) },
		func(b []byte) { _, _ = parseProjectFile(b) },
		func(b []byte) { _, _ = parseGoModWith(b, map[string][2]string{"a": {"b", "v1"}, "c@v1": {"./d", ""}}) },
		func(b []byte) { _, _ = pyprojectRoots(b); _, _ = pipfileRoots(b); _ = cargoTables(b) },
		func(b []byte) {
			if f, err := readRequirements(b, requirementsContext{constraints: map[string]string{"a": "1"}}); err == nil {
				_ = mergeRequirements([]lockResult{f.r, f.r})
			}
		},
	}
	seeds, _ := filepath.Glob(filepath.Join("testdata", "lockparity", "*", "*"))
	for _, s := range seeds {
		raw, err := os.ReadFile(s)
		if err != nil {
			continue
		}
		for i, name := range names {
			if name == filepath.Base(s) {
				f.Add(uint8(i), raw)
			}
		}
	}
	f.Add(uint8(len(names)), []byte("Root project 'x'\ncompileClasspath\n+--- a:b:1\n|    \\--- c:d:2 -> 3\n"))
	f.Add(uint8(len(names)+1), []byte(`{"children":[{"groupId":"a","artifactId":"b","version":"1"}]}`))
	f.Add(uint8(slices.Index(names, "mix.lock")), []byte(`%{"a": {:hex, :a, "1.0.0", "ab", [:mix], [{:b, "~> 1", [hex: :b]}], "hexpm:o", "cd"},`+"\n"+`"b": {:git, "u", "c", []}}`))
	f.Add(uint8(slices.Index(names, "pylock.toml")), []byte("[[packages]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\n{ name = \"b\" }, # [\n]\nvcs = { type = \"git\" }\n"))
	f.Add(uint8(len(names)+2), []byte(`<Project><ItemGroup><PackageReference Include="A" Version="[1.0]"/></ItemGroup></Project>`))
	f.Add(uint8(len(names)+5), []byte("a \\\n==1 # c\n-c x.txt\nb>=1\t# t\n"))
	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		i := int(which) % (len(names) + len(extra))
		if i < len(names) {
			_, _ = lockParserFor(names[i])(raw)
			return
		}
		extra[i-len(names)](raw)
	})
}
