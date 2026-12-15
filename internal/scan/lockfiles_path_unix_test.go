//go:build unix

package scan

import (
	"path/filepath"
	"syscall"
	"testing"
)

// TestProjectBesideFIFOLock reads a .NET project whose packages.lock.json is a FIFO, not a lockfile: the FIFO is
// never read, so the project file is what names its packages.
func TestProjectBesideFIFOLock(t *testing.T) {
	root := writeTree(t, map[string]string{
		"app/App.csproj": `<Project><ItemGroup><PackageReference Include="X" Version="1.0.0" /></ItemGroup></Project>`,
	})
	if err := syscall.Mkfifo(filepath.Join(root, "app", "packages.lock.json"), 0o600); err != nil {
		t.Skip(err)
	}
	if lockParserForPath(root, "app/App.csproj") == nil {
		t.Error("a FIFO named packages.lock.json hides the project file")
	}
}
