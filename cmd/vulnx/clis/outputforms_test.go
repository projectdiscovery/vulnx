package clis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/vulnx/v2/internal/scan"
	"github.com/projectdiscovery/vulnx/v2/pkg/tools/renderer"
	"github.com/spf13/pflag"
)

// resetScanFlags puts every scan and root flag back to its default after a test parsed some.
func resetScanFlags(t *testing.T) {
	t.Helper()
	for _, fs := range []*pflag.FlagSet{scanCmd.Flags(), rootCmd.PersistentFlags()} {
		fs.VisitAll(func(f *pflag.Flag) {
			if f.Changed {
				if err := f.Value.Set(f.DefValue); err != nil {
					t.Error(err)
				}
				f.Changed = false
			}
		})
	}
}

// parseScan parses a scan command line's flags as cobra does and returns its arguments.
func parseScan(t *testing.T, args ...string) []string {
	t.Helper()
	resetScanFlags(t)
	t.Cleanup(func() { resetScanFlags(t) })
	if err := scanCmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	return scanCmd.Flags().Args()
}

// TestCheckScanForms refuses each flag form that did something other than asked, with what to write instead.
func TestCheckScanForms(t *testing.T) {
	dir := t.TempDir()
	existing := t.TempDir()
	for _, c := range []struct {
		args []string
		want string // "" accepted
	}{
		{[]string{dir, "--offline", "--sbom="}, "--sbom= names no file"},
		{[]string{dir, "--offline", "--sbom", "app.cdx.json"}, "--sbom takes its file after an equals sign: --sbom=app.cdx.json"},
		{[]string{"--offline", "--sbom", "app.cdx.json", dir}, "--sbom=app.cdx.json"},
		{[]string{"--host", "--sbom", "host.cdx.json"}, "--sbom=host.cdx.json"},
		{[]string{filepath.Join(dir, "nope"), "--offline", "--sbom=x.json"}, "no such directory"},
		{[]string{dir, "--offline", "--sbom=" + existing}, "is a directory"},
		{[]string{dir, "--sbom=-"}, "works only with --offline"},
		{[]string{dir, "--offline", "--sbom=-", "--json"}, "both write to stdout"},
		{[]string{dir, "--offline", "--resolve-timeout", "5s"}, "--resolve-timeout works only with --resolve"},
		{[]string{dir, "--offline", "-o", "x.csv"}, "give -o a .json file"},
		{[]string{dir, "--offline", "--sbom=x.json"}, ""},
		{[]string{dir, "--offline", "--sbom"}, ""},
		{[]string{dir, "--offline", "--sbom=-", "-o", "x.json"}, ""},
		{[]string{dir, "--offline", "--sbom=-", "--json", "-o", "x.json"}, ""},
		{[]string{dir, "--offline", "--resolve", "--resolve-timeout", "5s"}, ""},
		{[]string{"npm/lodash@4.17.20"}, ""},
	} {
		args := parseScan(t, c.args...)
		err := checkScanForms(scanCmd.Flags(), args)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%q: %v", c.args, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%q: %v, want %q", c.args, err, c.want)
		}
	}
}

// listFiles is every path under dir.
func listFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		out = append(out, path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestBareSBOMNotInsideFolder: a bare --sbom run from inside the folder writes no file there (the next scan would
// read it back); from outside it writes the dated file in the working directory. The SBOM names the folder.
func TestBareSBOMNotInsideFolder(t *testing.T) {
	dir := folderFixture(t)
	inv, err := scan.Folder(t.Context(), dir, scan.FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	saved := scanSBOM
	t.Cleanup(func() { scanSBOM = saved })
	scanSBOM = "auto"
	before := listFiles(t, dir)
	t.Chdir(filepath.Join(dir, "api"))
	path, cleanup, err := folderSBOM(inv, "..")
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	defer func() { _ = os.Remove(path) }()
	if after := listFiles(t, dir); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Errorf("a bare --sbom wrote into the folder: %s", path)
	}
	if !within(path, os.TempDir()) {
		t.Errorf("SBOM at %s, not in the temporary directory", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Metadata struct {
			Component struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Metadata.Component.Name != filepath.Base(dir) || doc.Metadata.Component.Type != "application" {
		t.Errorf("metadata component %+v (%v)", doc.Metadata.Component, err)
	}
	outside := t.TempDir()
	t.Chdir(outside)
	path, _, err = folderSBOM(inv, dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := "vulnx-folder-" + time.Now().Format("2006-01-02") + ".cdx.json"; filepath.Base(path) != want || !within(path, outside) {
		t.Errorf("SBOM at %s, want %s in the working directory", path, want)
	}
}

// TestOfflineSBOMToStdout: --offline --sbom=- writes the SBOM to stdout and nothing else there.
func TestOfflineSBOMToStdout(t *testing.T) {
	dir := folderFixture(t)
	savedSBOM, savedStdout := scanSBOM, os.Stdout
	t.Cleanup(func() { scanSBOM, os.Stdout = savedSBOM, savedStdout })
	scanSBOM = "-"
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	runErr := runFolderOffline(t.Context(), dir)
	os.Stdout = savedStdout
	_ = w.Close()
	out := <-done
	if runErr != nil {
		t.Fatal(runErr)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil || doc["bomFormat"] != "CycloneDX" {
		t.Errorf("stdout is no SBOM (%v): %.200s", err, out)
	}
	if _, err := os.Stat("-"); err == nil {
		t.Error("a file named - was written")
	}
}

// TestSBOMOverLimitWarns: an SBOM with more components than SBOM readers accept is written whole, with a warning.
func TestSBOMOverLimitWarns(t *testing.T) {
	var buf bytes.Buffer
	t.Cleanup(func() { gologger.DefaultLogger.SetWriter(writer.NewCLI()) })
	gologger.DefaultLogger.SetWriter(captureLog{&buf})
	inv := scan.Inventory{EntrySource: map[string]string{}}
	for i := range scan.MaxSBOMComponents + 1 {
		inv.Entries = append(inv.Entries, fmt.Sprintf("pkg:npm/p%d@1.0.0", i))
	}
	raw, err := sbomBytes(inv, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "50,001 components") || !bytes.Contains(raw, []byte(`"pkg:npm/p50000@1.0.0"`)) {
		t.Errorf("warning %q", buf.String())
	}
}

// TestRenderFolderOfflineHonest counts what was not checked once per component, lists every source read (a
// worktree's copy of a lockfile adds no new package but was read), and keeps a crafted name on its own line.
func TestRenderFolderOfflineHonest(t *testing.T) {
	fakeHome(t)
	dir := t.TempDir()
	files := map[string]string{
		"requirements.txt":      "django==3.2.0\nflask>=2\n",
		"copy/requirements.txt": "django==3.2.0\nflask>=2\n",
	}
	if runtime.GOOS != "windows" { // Windows refuses a newline or ':' in a file name
		files["x\n  Not read       FAKE: injected/package-lock.json"] = "{not json"
	}
	for rel, body := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inv, err := scan.Folder(t.Context(), dir, scan.FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := renderFolderOffline(inv, scanSource{input: "app", start: time.Now()}, renderer.NoColorConfig())
	if !strings.Contains(out, "Not checked    1 component kept in the SBOM: 1 no version pinned") {
		t.Errorf("not checked counted per occurrence:\n%s", out)
	}
	var row string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "copy/requirements.txt") {
			row = line
		}
	}
	if f := strings.Fields(row); len(f) != 4 || f[1] != "1" || f[2] != "0" || f[3] != "1" {
		t.Errorf("the copy's row %q in:\n%s", row, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "  Not read       FAKE") {
			t.Errorf("a file name printed a line of its own:\n%s", out)
		}
	}
}
