package vulnx

import (
	"slices"
	"testing"
)

func TestUVLockRegistryURLs(t *testing.T) {
	for _, registry := range []string{
		"https://gitlab.example.com/api/v4/projects/7/packages/pypi/simple",
		"https://artifactory.example.com/artifactory/api/pypi/virtual-pypi/simple",
		"https://mirror.example.com/path/simple",
		"https://pypi.example.com/curl/url/simple",
	} {
		raw := "version = 1\n\n[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\nsource = { registry = \"" + registry + "\" }\n"
		r, err := parseUVLock([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"pkg:pypi/httpx@0.27.0"}; !slices.Equal(r.entries, want) || len(r.skipped) != 0 {
			t.Errorf("registry %s: entries = %v, skipped = %v, want %v and none", registry, r.entries, r.skipped, want)
		}
	}
}

func TestUVLockSourceKinds(t *testing.T) {
	raw := `version = 1

[[package]]
name = "a"
version = "1.0.0"
source = { virtual = "." }

[[package]]
name = "b"
version = "1.0.0"
source = { path = "../b" }

[[package]]
name = "c"
version = "1.0.0"
source = { url = "https://example.com/c.whl" }

[[package]]
name = "d"
version = "1.0.0"
source = { directory = "d" }
`
	r, err := parseUVLock([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.entries) != 0 {
		t.Errorf("entries = %v, want none", r.entries)
	}
	if len(r.skipped) != 3 {
		t.Errorf("skipped = %v, want b, c and d", r.skipped)
	}
}
