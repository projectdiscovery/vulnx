package scan

import (
	"encoding/json"
	"os"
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
