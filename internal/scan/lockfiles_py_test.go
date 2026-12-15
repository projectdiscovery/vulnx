package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// bigRequirements is a requirements file of n pinned lines, then n unpinned ones.
func bigRequirements(n int) []byte {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "pkg%07d==1.0.%d\n", i, i)
	}
	for i := range n {
		fmt.Fprintf(&b, "loose%07d>=1\n", i)
	}
	return []byte(b.String())
}

// TestLockResultLinear reads a 200,000-line requirements file: adding an entry or a skipped dependency is not a
// search of what is already there (that took minutes), and the order read is kept.
func TestLockResultLinear(t *testing.T) {
	raw := bigRequirements(100_000)
	start := time.Now()
	r, err := parseRequirements(raw)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("100,000 pins and 100,000 ranges took %s", took)
	}
	if len(r.entries) != 100_000 || len(r.skipped) != 100_000 {
		t.Fatalf("%d entries, %d skipped", len(r.entries), len(r.skipped))
	}
	if r.entries[0] != "pkg:pypi/pkg0000000@1.0.0" || r.entries[99_999] != "pkg:pypi/pkg0099999@1.0.99999" ||
		r.skipped[0].Name != "loose0000000" {
		t.Errorf("order not kept: %s, %s, %s", r.entries[0], r.entries[99_999], r.skipped[0].Name)
	}
}

// TestLockResultDedup adds each kind twice, and after the list was changed without add (keepModules does that):
// each is listed once.
func TestLockResultDedup(t *testing.T) {
	r := lockResult{eco: "pypi"}
	r.add("pkg:pypi/a@1")
	r.add("pkg:pypi/b@1")
	r.add("pkg:pypi/a@1")
	r.entries = r.entries[:1] // removed outside add
	r.add("pkg:pypi/b@1")
	r.add("pkg:pypi/b@1")
	r.skip("x", "", "no version pinned")
	r.skip("x", "", "no version pinned")
	r.keep("y", "1", "a workspace member")
	r.keep("y", "1", "a workspace member")
	if want := []string{"pkg:pypi/a@1", "pkg:pypi/b@1"}; !slices.Equal(r.entries, want) || len(r.skipped) != 1 || len(r.kept) != 1 {
		t.Errorf("entries %v skipped %v kept %v", r.entries, r.skipped, r.kept)
	}
}

func BenchmarkParseRequirements100k(b *testing.B) {
	raw := bigRequirements(100_000)
	for b.Loop() {
		if _, err := parseRequirements(raw); err != nil {
			b.Fatal(err)
		}
	}
}

// TestRequirementsComments reads pins whose inline comment follows a tab, and a requirement split over lines with
// backslashes, as pip joins them.
func TestRequirementsComments(t *testing.T) {
	raw := "six==1.16.0\t#c\n" +
		"idna==3.6\t# tab comment\n" +
		"urllib3 \\\n    ==2.0.7\n" +
		"requests\\\n==2.31.0 \\\n  --hash=sha256:abc\n" +
		"certifi==2024.2.2 \\\n    --hash=sha256:def \\\n    --hash=sha256:ghi\n    # via requests\n" +
		"flask==3.0.0 \\\n# a comment ends the line\n" +
		"url @ https://example.com/x.whl#sha256=1\n"
	r, err := parseRequirements([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pkg:pypi/six@1.16.0", "pkg:pypi/idna@3.6", "pkg:pypi/urllib3@2.0.7", "pkg:pypi/requests@2.31.0",
		"pkg:pypi/certifi@2024.2.2", "pkg:pypi/flask@3.0.0"}
	if !slices.Equal(r.entries, want) {
		t.Errorf("entries = %v, want %v", r.entries, want)
	}
	if len(r.skipped) != 1 || r.skipped[0].Name != "url" {
		t.Errorf("skipped = %v, want url only", r.skipped)
	}
}

// TestLongLines reads a go.mod and a Gemfile.lock with a line over bufio's default 64 KiB token.
func TestLongLines(t *testing.T) {
	long := strings.Repeat("a", 70_000)
	r, err := parseGoMod([]byte("module x\n// " + long + "\nrequire github.com/pkg/errors v0.9.1\n"))
	if err != nil || !slices.Contains(r.entries, "pkg:golang/github.com/pkg/errors@v0.9.1") {
		t.Errorf("go.mod: %v, %v", r.entries, err)
	}
	r, err = parseGemfileLock([]byte("GEM\n  remote: https://rubygems.org/" + long + "\n  specs:\n    rack (3.0.8)\n"))
	if err != nil || !slices.Contains(r.entries, "pkg:gem/rack@3.0.8") {
		t.Errorf("Gemfile.lock: %v, %v", r.entries, err)
	}
}

// TestGemPlatforms reads a platform gem's version without its platform, whatever the CPU.
func TestGemPlatforms(t *testing.T) {
	raw := "GEM\n  remote: https://rubygems.org/\n  specs:\n" +
		"    grpc (1.59.2-riscv64-linux)\n    ffi (1.16.3-powerpc64le-linux)\n    nokogiri (1.15.4-x86_64-linux-musl)\n" +
		"    jruby-openssl (0.14.2-java)\n    rails (7.1.0.beta1)\n    sass-embedded (1.69.5-riscv64-linux-android)\n"
	r, err := parseGemfileLock([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pkg:gem/grpc@1.59.2", "pkg:gem/ffi@1.16.3", "pkg:gem/nokogiri@1.15.4", "pkg:gem/jruby-openssl@0.14.2",
		"pkg:gem/rails@7.1.0.beta1", "pkg:gem/sass-embedded@1.69.5"}
	if !slices.Equal(r.entries, want) {
		t.Errorf("entries = %v, want %v", r.entries, want)
	}
}

// TestGoToolchainPrerelease takes the go line's version when the toolchain is a development one.
func TestGoToolchainPrerelease(t *testing.T) {
	for raw, want := range map[string]string{
		"module x\ngo 1.20\ntoolchain go1.21rc2\n":    "pkg:golang/stdlib@1.20.0",
		"module x\ngo 1.21\ntoolchain go1.22.5\n":     "pkg:golang/stdlib@1.22.5",
		"module x\ngo 1.22rc1\ntoolchain go1.22rc1\n": "",
	} {
		r, err := parseGoMod([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, e := range r.entries {
			if strings.HasPrefix(e, "pkg:golang/stdlib@") {
				got = e
			}
		}
		if got != want {
			t.Errorf("%q: stdlib %q, want %q", raw, got, want)
		}
	}
}

// TestRegistryQualifiers gives a package from a registry other than its ecosystem's public one a repository_url
// qualifier (credentials left out); one from the public registry has none.
func TestRegistryQualifiers(t *testing.T) {
	cargo := `version = 3

[[package]]
name = "corp-crate"
version = "1.0.0"
source = "registry+https://my-registry.example.com/index"

[[package]]
name = "serde"
version = "1.0.190"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "rand"
version = "0.8.5"
source = "sparse+https://index.crates.io/"
`
	poetry := `[[package]]
name = "internal"
version = "1.0.0"

[package.source]
type = "legacy"
url = "https://user:token@pypi.corp.example/simple"
reference = "corp"

[[package]]
name = "requests"
version = "2.31.0"
`
	gem := "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.8)\n\n" +
		"GEM\n  remote: https://gems.corp.example/\n  specs:\n    corpgem (1.2.3)\n\n" +
		"GEM\n  remote: https://a.example/\n  remote: https://b.example/\n  specs:\n    either (1.0)\n"
	for _, c := range []struct {
		parse func([]byte) (lockResult, error)
		raw   string
		want  []string
	}{
		{parseCargoLock, cargo, []string{"pkg:cargo/corp-crate@1.0.0?repository_url=https%3A%2F%2Fmy-registry.example.com%2Findex",
			"pkg:cargo/serde@1.0.190", "pkg:cargo/rand@0.8.5"}},
		{parsePoetryLock, poetry, []string{"pkg:pypi/internal@1.0.0?repository_url=https%3A%2F%2Fpypi.corp.example%2Fsimple",
			"pkg:pypi/requests@2.31.0"}},
		{parseGemfileLock, gem, []string{"pkg:gem/rack@3.0.8", "pkg:gem/corpgem@1.2.3?repository_url=https%3A%2F%2Fgems.corp.example%2F",
			"pkg:gem/either@1.0"}},
	} {
		r, err := c.parse([]byte(c.raw))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(r.entries, c.want) {
			t.Errorf("entries = %v, want %v", r.entries, c.want)
		}
	}
}

// TestPipfileEditable words an editable Pipfile.lock entry as a requirements file's -e line is.
func TestPipfileEditable(t *testing.T) {
	r, err := parsePipfileLock([]byte(`{"default": {"myapp": {"editable": true, "path": "."}, "lib": {"path": "./lib"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, s := range r.skipped {
		reasons[s.Name] = s.Reason
	}
	if reasons["myapp"] != "an editable install" || reasons["lib"] != "a URL or local path" {
		t.Errorf("reasons = %v", reasons)
	}
}

// TestRequirementsMarkerPins links a "# via" naming a package pinned per platform to each of its pins, not the
// last one only.
func TestRequirementsMarkerPins(t *testing.T) {
	raw := "# This file was autogenerated by uv via the following command:\n" +
		"numpy==1.26.4 ; sys_platform == 'win32'\n    # via -r requirements.in\n" +
		"numpy==2.0.0 ; sys_platform != 'win32'\n    # via -r requirements.in\n" +
		"tzdata==2024.1\n    # via numpy\n"
	r, err := parseRequirements([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.graph.parents["pkg:pypi/tzdata@2024.1"]; !slices.Equal(got, []string{"pkg:pypi/numpy@1.26.4", "pkg:pypi/numpy@2.0.0"}) {
		t.Errorf("tzdata parents = %v", got)
	}
}

// TestUVEditableOutside keeps a uv workspace's members as the project's own, and an editable path dependency
// outside it as a local path whose own dependencies are not direct.
func TestUVEditableOutside(t *testing.T) {
	raw := `version = 1

[manifest]
members = [
    "app",
    "member",
]

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "member" }, { name = "bar" }]

[[package]]
name = "member"
version = "0.1.0"
source = { editable = "packages/member" }

[[package]]
name = "bar"
version = "0.2.0"
source = { editable = "../bar" }
dependencies = [{ name = "six" }]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }
`
	r, err := parseUVLock([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.kept) != 1 || r.kept[0].Name != "member" || len(r.skipped) != 1 || r.skipped[0].Name != "bar" ||
		r.skipped[0].Reason != "a URL or local path" {
		t.Errorf("kept %v, skipped %v", r.kept, r.skipped)
	}
	bar := componentRef("pypi", "bar", "0.2.0")
	if r.graph.direct["pkg:pypi/six@1.16.0"] || !r.graph.direct[bar] ||
		!slices.Equal(r.graph.parents["pkg:pypi/six@1.16.0"], []string{bar}) {
		t.Errorf("graph: direct %v parents %v", r.graph.direct, r.graph.parents)
	}
}

// TestCargoQualifiedDependency links a dependency written with its source only to the package from that source.
func TestCargoQualifiedDependency(t *testing.T) {
	raw := `version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde 1.0.0 (git+https://github.com/fork/serde?branch=main)",
]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde"
version = "1.0.0"
source = "git+https://github.com/fork/serde?branch=main#abc123"
`
	r, err := parseCargoLock([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if r.graph.direct["pkg:cargo/serde@1.0.0"] || len(r.graph.parents["pkg:cargo/serde@1.0.0"]) != 0 {
		t.Errorf("the crates.io serde is linked: direct %v parents %v", r.graph.direct, r.graph.parents)
	}
}

// TestGoModQuotedPaths reads a quoted replacement path with a space as one local directory.
func TestGoModQuotedPaths(t *testing.T) {
	raw := "module x\ngo 1.22\nrequire example.com/a v1.0.0\nreplace example.com/a => \"../my dir/a\"\n"
	r, err := parseGoMod([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.skipped) != 1 || r.skipped[0].Reason != "replaced by a local directory" || len(r.entries) != 1 {
		t.Errorf("entries %v, skipped %v", r.entries, r.skipped)
	}
	f, _ := readGoMod([]byte("go 1.22\nuse \"./my mod\"\n"))
	if !slices.Equal(f.use, []string{"./my mod"}) {
		t.Errorf("use = %q", f.use)
	}
}
