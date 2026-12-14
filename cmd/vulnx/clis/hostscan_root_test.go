package clis

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/vulnx/v2"
	"github.com/spf13/pflag"
)

// TestCheckHostFlagsRootGraph refuses an empty --root (an unset variable would scan the machine running vulnx) and
// --graph where nothing would write the page.
func TestCheckHostFlagsRootGraph(t *testing.T) {
	t.Cleanup(func() { scanHost, scanView, jsonOutput, outputFile = false, "grid", false, "" })
	flags := func(set ...string) *pflag.FlagSet {
		fs := pflag.NewFlagSet("scan", pflag.ContinueOnError)
		fs.String("root", "", "")
		fs.Bool("graph", false, "")
		if err := fs.Parse(set); err != nil {
			t.Fatal(err)
		}
		return fs
	}
	scanHost, scanView = true, "grid"
	for _, set := range [][]string{{"--root="}, {"--root", " "}} {
		if err := checkHostFlags(flags(set...), nil); err == nil || !strings.Contains(err.Error(), "--root") {
			t.Errorf("%q: %v", set, err)
		}
	}
	if err := checkHostFlags(flags("--root=/mnt"), nil); err != nil {
		t.Errorf("--root=/mnt: %v", err)
	}
	if err := checkHostFlags(flags("--graph"), nil); err != nil {
		t.Errorf("--graph: %v", err)
	}
	jsonOutput = true
	if err := checkHostFlags(flags("--graph"), nil); err == nil || !strings.Contains(err.Error(), "--graph") {
		t.Errorf("--graph --json: %v", err)
	}
	jsonOutput, outputFile = false, "x.json"
	if err := checkHostFlags(flags("--graph"), nil); err == nil || !strings.Contains(err.Error(), "--graph") {
		t.Errorf("--graph -o: %v", err)
	}
}

// TestRunHostScanOutputsFirst refuses an -o or --sbom file that could not be written before reading or sending
// anything: the scan does not run to fail at its end.
func TestRunHostScanOutputsFirst(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=debian\nVERSION_ID=12\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"total":0,"items":[]}`))
	}))
	defer srv.Close()
	client, err := vulnx.New(vulnx.WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	saved := vulnxClient
	t.Cleanup(func() {
		vulnxClient = saved
		scanHost, scanRoot, jsonOutput, outputFile, scanSBOM = false, "", false, "", ""
	})
	vulnxClient, scanHost, scanRoot, jsonOutput = client, true, root, true
	dir := t.TempDir()
	existing := filepath.Join(dir, "there.json")
	if err := os.WriteFile(existing, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ out, sbom, want string }{
		{existing, "", "already exists"},
		{filepath.Join(dir, "new.json"), existing, "already exists"},
		{filepath.Join(dir, "new.json"), filepath.Join(dir, "missing", "x.cdx.json"), "cannot write"},
		{filepath.Join(dir, "same.json"), filepath.Join(dir, "same.json"), "same file"},
	} {
		outputFile, scanSBOM = c.out, c.sbom
		if _, err := runHostScan(t.Context()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("-o %s --sbom %s: %v", c.out, c.sbom, err)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("%d API calls before the outputs were checked", n)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}
