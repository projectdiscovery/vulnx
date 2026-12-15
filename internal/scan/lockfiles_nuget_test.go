package scan

import (
	"slices"
	"sort"
	"testing"
)

// TestNuGetLock reads packages.lock.json: every package per target framework, direct and transitive with what
// depends on each, and a project reference kept as the project's own.
func TestNuGetLock(t *testing.T) {
	r, err := parseNuGetLock([]byte(`{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Serilog.AspNetCore": {"type": "Direct", "requested": "[8.0.0, )", "resolved": "8.0.0", "contentHash": "x",
        "dependencies": {"Serilog": "3.1.1", "Microsoft.Extensions.Logging": "8.0.0"}},
      "serilog": {"type": "Transitive", "resolved": "3.1.1"},
      "Microsoft.Extensions.Logging": {"type": "CentralTransitive", "requested": "[8.0.0, )", "resolved": "8.0.0"},
      "Unresolved.Thing": {"type": "Transitive"},
      "MyApp.Core": {"type": "Project", "dependencies": {"Serilog": "[3.1.1, )"}}
    },
    "net8.0/win-x64": {
      "Serilog.AspNetCore": {"type": "Direct", "resolved": "8.0.0"},
      "System.Runtime.Native": {"type": "Transitive", "resolved": "4.3.0"}
    }
  }
}`))
	if err != nil {
		t.Fatal(err)
	}
	wantEntries := []string{"pkg:nuget/Microsoft.Extensions.Logging@8.0.0", "pkg:nuget/Serilog.AspNetCore@8.0.0", "pkg:nuget/System.Runtime.Native@4.3.0",
		"pkg:nuget/serilog@3.1.1"}
	got := slices.Clone(r.entries)
	sort.Strings(got)
	if !slices.Equal(got, wantEntries) {
		t.Errorf("entries\n got %q\nwant %q", got, wantEntries)
	}
	if len(r.skipped) != 1 || r.skipped[0].Name != "Unresolved.Thing" {
		t.Errorf("skipped %+v", r.skipped)
	}
	if len(r.kept) != 1 || r.kept[0].Name != "MyApp.Core" || r.kept[0].Reason != "a project in this repository" {
		t.Errorf("kept %+v", r.kept)
	}
	inv := Inventory{}
	inv.addGraph("src/packages.lock.json", r)
	for node, w := range map[string]want{
		"pkg:nuget/Serilog.AspNetCore@8.0.0":           {scope: ScopeDirect},
		"vulnx:nuget/MyApp.Core@":                      {scope: ScopeDirect},
		"pkg:nuget/serilog@3.1.1":                      {ScopeTransitive, []string{"pkg:nuget/Serilog.AspNetCore@8.0.0", "vulnx:nuget/MyApp.Core@"}, ""},
		"pkg:nuget/Microsoft.Extensions.Logging@8.0.0": {ScopeTransitive, []string{"pkg:nuget/Serilog.AspNetCore@8.0.0"}, ""},
		"pkg:nuget/System.Runtime.Native@4.3.0":        {scope: ScopeTransitive},
	} {
		d := inv.Deps[node]
		if d != nil {
			slices.Sort(d.Parents)
		}
		slices.Sort(w.parents)
		if d == nil || d.Scope != w.scope || !slices.Equal(d.Parents, w.parents) {
			t.Errorf("%s: %+v, want %+v", node, d, w)
		}
	}
}
