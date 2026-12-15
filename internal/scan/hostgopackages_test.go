package scan

import (
	"debug/buildinfo"
	"encoding/json"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestSymbolPackage reads the import path of the function table's names.
func TestSymbolPackage(t *testing.T) {
	for in, want := range map[string]string{
		"net/http.(*Client).Do":                        "net/http",
		"gopkg.in/yaml%2ev3.Unmarshal":                 "gopkg.in/yaml.v3",
		"slices.SortFunc[go.shape.string]":             "slices",
		"github.com/a/b.F[go.shape.*github.com/c/d.T]": "github.com/a/b",
		"type:.eq.[2]interface {}":                     "",
		"go:buildid":                                   "",
		"main.main":                                    "",
		"runtime.text":                                 "runtime",
	} {
		if got := symbolPackage(in); got != want {
			t.Errorf("symbolPackage(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestGoPackagesOfSelf reads this test binary's packages per entry: the standard library's under stdlib.
func TestGoPackagesOfSelf(t *testing.T) {
	skipOnWindows(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	got := goPackagesFile(self)
	std := got[goStdlib()]
	for _, p := range []string{"testing", "encoding/json", "net/url"} {
		if !slices.Contains(std, p) {
			t.Errorf("stdlib misses %s (%d packages)", p, len(std))
		}
	}
	for e, pkgs := range got {
		for _, p := range pkgs {
			if strings.Contains(p, "vulnx") {
				t.Errorf("main module package %s sent under %s", p, e)
			}
		}
	}
}

// TestGoPackagesUnknown sends no list for an entry one of whose executables could not be read.
func TestGoPackagesUnknown(t *testing.T) {
	inv := Inventory{Entries: []string{"pkg:golang/x.org/m@v1.0.0", "pkg:golang/x.org/n@v1.0.0"}}
	inv.addGoPackages([]string{"pkg:golang/x.org/m@v1.0.0", "pkg:golang/x.org/n@v1.0.0"},
		map[string][]string{"pkg:golang/x.org/m@v1.0.0": {"x.org/m/a"}, "pkg:golang/x.org/n@v1.0.0": {"x.org/n"}})
	inv.addGoPackages([]string{"pkg:golang/x.org/m@v1.0.0"}, nil)
	raw, err := inv.CycloneDX(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			BOMRef     string `json:"bom-ref"`
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lists := map[string]string{}
	for _, c := range doc.Components {
		for _, p := range c.Properties {
			if p.Name == "vulnx:go_packages" {
				lists[c.BOMRef] = p.Value
			}
		}
	}
	if len(lists) != 1 || lists["pkg:golang/x.org/n@v1.0.0"] != `["x.org/n"]` {
		t.Errorf("%v", lists)
	}
}

// TestGoPackagesVersionedMain sends a versioned main module's packages (go install path@version) with its entry,
// and an unversioned one's with none.
func TestGoPackagesVersionedMain(t *testing.T) {
	pkgs := map[string]bool{"x.org/tool/internal/run": true, "net/http": true}
	bi := &buildinfo.BuildInfo{GoVersion: "go1.24.1", Main: debug.Module{Path: "x.org/tool", Version: "v1.2.3"}}
	got := goPackagesByEntry(bi, pkgs)
	if !slices.Equal(got["pkg:golang/x.org/tool@v1.2.3"], []string{"x.org/tool/internal/run"}) {
		t.Errorf("versioned main: %v", got)
	}
	bi.Main.Version = "(devel)"
	if got := goPackagesByEntry(bi, pkgs); len(got) != 1 || len(got["pkg:golang/stdlib@1.24.1"]) != 1 {
		t.Errorf("devel main: %v", got)
	}
}
