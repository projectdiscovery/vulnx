package clis

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
)

// TestHelpOfflineNoUpdateCheck: --offline sends nothing, so neither --help nor a flag error's usage runs the update
// check; without --offline they do.
func TestHelpOfflineNoUpdateCheck(t *testing.T) {
	calls := 0
	savedCheck, savedArgs, savedStderr := toolVersionCheck, os.Args, os.Stderr
	t.Cleanup(func() {
		toolVersionCheck, os.Args, os.Stderr = savedCheck, savedArgs, savedStderr
		versionShown, bannerShown, globalDisableUpdateCheck = false, false, false
	})
	toolVersionCheck = func(string, string) func() (string, error) {
		return func() (string, error) { calls++; return "", fmt.Errorf("no network in a test") }
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devnull.Close() }()
	os.Stderr = devnull
	scanCmd.SetOut(io.Discard)
	scanCmd.SetErr(io.Discard)
	t.Cleanup(func() { scanCmd.SetOut(nil); scanCmd.SetErr(nil) })
	globalDisableUpdateCheck, silent = false, false
	for _, args := range [][]string{
		{"vulnx", "scan", "app", "--offline", "--bogus"},
		{"vulnx", "scan", "--bogus", "--offline=true", "app"},
		{"vulnx", "scan", "app", "--offline", "--help"},
	} {
		os.Args = args
		versionShown = false
		_ = rootCmd.UsageFunc()(scanCmd)
		versionShown = false
		rootCmd.HelpFunc()(scanCmd, nil)
	}
	if calls != 0 {
		t.Errorf("the update check ran %d times with --offline", calls)
	}
	os.Args = []string{"vulnx", "scan", "app", "--bogus"}
	versionShown = false
	_ = rootCmd.UsageFunc()(scanCmd)
	if calls != 1 {
		t.Errorf("the update check ran %d times without --offline", calls)
	}
}

// captureLog collects what gologger writes, formatted.
type captureLog struct{ out *bytes.Buffer }

func (c captureLog) Write(data []byte, _ levels.Level) { c.out.Write(append(data, '\n')) }

// TestNoColorLogLines: --no-color makes FTL, ERR and WRN lines plain, as a flag error prints them before any
// command runs.
func TestNoColorLogLines(t *testing.T) {
	var buf bytes.Buffer
	t.Cleanup(func() {
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(false))
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})
	gologger.DefaultLogger.SetWriter(captureLog{&buf})
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(false))
	gologger.Error().Msg("colored")
	if !strings.Contains(buf.String(), "\x1b[") {
		t.Skip("the default formatter writes no colour here")
	}
	buf.Reset()
	applyNoColor([]string{"vulnx", "scan", "--no-color", "--bogus"})
	gologger.Error().Msg("unknown flag: --bogus")
	gologger.Warning().Msg("plain")
	if strings.Contains(buf.String(), "\x1b") || !strings.Contains(buf.String(), "unknown flag") {
		t.Errorf("--no-color log lines: %q", buf.String())
	}
}

// TestWriteNewFileOwnerOnly: a named -o or --sbom file is readable by its owner only, as the dated ones are, and
// a directory is named as such.
func TestWriteNewFileOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.json")
	if err := writeNewFile(path, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); runtime.GOOS != "windows" && perm&0o077 != 0 { // Windows has no Unix permission bits
		t.Errorf("mode %o", perm)
	}
	if err := writeNewFile(t.TempDir(), []byte("{}")); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("a directory: %v", err)
	}
}
