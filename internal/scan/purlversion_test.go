package scan

import "testing"

func TestPurlVersionEscapesPlus(t *testing.T) {
	for in, want := range map[string]string{
		"12.4+deb12u5":        "12.4%2Bdeb12u5",
		"v2.0.0+incompatible": "v2.0.0%2Bincompatible",
		"1.0.0+21AF26D3":      "1.0.0%2B21AF26D3",
		"1:2.3~rc1-1":         "1:2.3~rc1-1",
		"1.0 beta":            "1.0%20beta",
	} {
		if got := purlVersion(in); got != want {
			t.Errorf("purlVersion(%q) = %q, want %q", in, got, want)
		}
	}
	if got := npmPurl("@scope/pkg", "1.0.0+build.5"); got != "pkg:npm/%40scope/pkg@1.0.0%2Bbuild.5" {
		t.Errorf("npmPurl = %q", got)
	}
}

func TestGoModIncompatibleVersionEscaped(t *testing.T) {
	r, err := parseGoMod([]byte("module x\n\ngo 1.22\n\nrequire github.com/docker/docker v24.0.7+incompatible\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range r.entries {
		if e == "pkg:golang/github.com/docker/docker@v24.0.7%2Bincompatible" {
			return
		}
	}
	t.Errorf("entries %v lack the escaped +incompatible version", r.entries)
}
