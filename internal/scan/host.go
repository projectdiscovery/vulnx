// Package scan reads what a machine (vulnx scan --host) or a folder (vulnx scan <dir>) installs and holds into an
// Inventory of check entries for SecurityContext, and writes that inventory as a CycloneDX SBOM.
package scan

// The machine vulnx runs on, as check entries (vulnx scan --host): what is installed on it, each component under
// the identifier SecurityContext judges it by.
//
//   OS packages       Linux: /etc/os-release names the distribution and release; packages come from dpkg's status
//                     file, apk's installed database, or `rpm -qa`. Each becomes a purl with its release and source
//                     package (pkg:deb/debian/libc6@2.36-9+deb12u7?distro=debian-12&upstream=glibc), the form the
//                     distribution's advisories key on. macOS: the macOS version, as a CPE.
//   language packages Python site-packages, global node_modules and Ruby gems outside the distribution's own
//                     directories (those are OS packages already, judged by the distribution's backported fixes),
//                     as registry purls.
//   binaries          Go executables on PATH (and in Docker's plugin folders), from their embedded module list; Rust
//                     executables that embed their crate list. Each module or crate becomes a registry purl; a Go
//                     executable's function table also says which of a module's packages it compiles in.
//   macOS extras      Homebrew formulae and application bundles have no package ecosystem: they are sent only when
//                     a table below names their NVD product, and listed as not assessed otherwise. A component is
//                     never mapped by its name alone: a wrong product that exists would be judged in its place. A
//                     product the index does not know is listed as not checked (DropUnknownProducts). Applications
//                     built on the Electron framework are read too: the framework and their bundled npm packages;
//                     and every bundle's Go and Rust executables (Docker's CLI plugins, a VPN's tunnel), counted at
//                     the bundle.
//
// Nothing is uploaded but these names and versions.

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/vulnx/v2"
	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// Inventory is what vulnx found on a machine.
type Inventory struct {
	Runtime     *Runtime            `json:"runtime,omitempty"`
	OS          string              `json:"os"`                  // "debian 12", "macOS 26.4", ...
	Source      string              `json:"os_source,omitempty"` // where the OS packages came from: dpkg, rpm, apk, sw_vers
	Entries     []string            `json:"-"`                   // purls and CPEs, each once (the result's items)
	FoundIn     map[string][]string `json:"found_in"`            // entry -> where it was found: a binary, an app, a formula, a directory
	Sources     []Source            `json:"sources"`             // what each reader found
	NotAssessed []Component         `json:"not_assessed"`        // read, but with no identifier SecurityContext judges exactly
	NotRead     []string            `json:"not_read"`            // what no reader covers
	GoBinaries  map[string][]Binary `json:"-"`                   // Go entry -> the binaries linking it, for MarkReachability
	Fixes       map[string]Fix      `json:"fixes"`               // FoundIn label -> how to update what is there
	Paths       map[string]string   `json:"paths"`               // FoundIn label -> where on disk that is, when the label is a name (a binary, an app, a formula)
	EntrySource map[string]string   `json:"-"`                   // entry -> the source (Source.Name) that counted it
	DataOnly    []Component         `json:"data_only"`           // installed, but nothing in them runs: nothing to check
	Pending     []Pending           `json:"-"`                   // read with a source repository but no product yet: ResolvePending decides
	// AgentSurface is what coding agents and editors load and run on the user's behalf: editor extensions, skills,
	// plugins, hooks and MCP servers. Risks are the ones whose setup lets someone else change what runs here.
	AgentSurface []AgentItem `json:"agent_surface"`
	Risks        []Risk      `json:"risks"`
	// Extensions are the installed editor extensions as entries (pkg:vscode-extension/publisher/name@version), kept
	// out of Entries until AddExtensions: an API that does not know the type would refuse the whole list.
	Extensions []string `json:"-"`
	// Images are the container images a folder's Dockerfiles and Compose files name (folder scans only)
	Images []Image `json:"images,omitempty"`
	// Skipped is what a folder scan left out: ignored paths and nested repositories (folder scans only)
	Skipped *Skipped `json:"skipped,omitempty"`
	// GoPackages is, per Go entry, the import paths of it compiled into the executables carrying it (their union):
	// SecurityContext leaves out an advisory whose packages none of them contains. An entry missing here, or one
	// an executable's table could not be read for, is sent without a list.
	GoPackages map[string][]string `json:"-"`
	OwnerApps  map[string]string   `json:"owner_apps,omitempty"` // FoundIn label -> the application it is inside ("Docker")
	// KegLinked is, per formula FoundIn label, whether Homebrew's opt link points at that keg: false is an older
	// keg left behind by an upgrade (brew cleanup removes it)
	KegLinked map[string]bool `json:"keg_linked,omitempty"`
	HostOS    string          `json:"host_os,omitempty"`   // darwin, linux
	HostArch  string          `json:"host_arch,omitempty"` // arm64, amd64; empty for a mounted root
	// What only a folder scan's SBOM carries, never checked or sent: how its lockfiles depend on each component (by
	// purl or Component.Ref), what they name that is neither checked nor listed as not checked (the project's own
	// packages: workspace members, links, local paths), and the native libraries bundled inside its packages.
	Deps    map[string]*Dep `json:"-"`
	Kept    []Component     `json:"-"`
	Bundled []NativeLib     `json:"-"`
	// Resolved is each build tool run --resolve made (FolderOptions.Resolve)
	Resolved []Resolution `json:"-"`
	folder   bool         // read by Folder: its SBOM carries the above, the images and what was not checked

	runtimePlaces     map[string]bool
	goPackagesUnknown map[string]bool
}

// Fix is how to update what was found in one place (a FoundIn label): a command the components or Target are
// appended to, or, with no command, Note says what to do.
type Fix struct {
	Kind    string `json:"kind"`              // macos, app, brew, go-install, cargo, binary, pip, npm, gem, apt, dnf, apk, system, pin
	Command string `json:"command,omitempty"` // "brew upgrade", "/opt/homebrew/bin/python3.12 -m pip install -U", ...
	Target  string `json:"target,omitempty"`  // what the command names for this place (a formula, a Go package); empty: the components
	Note    string `json:"note,omitempty"`    // what to do when there is no command ("update Wireshark")
}

// Line is the update as one line: the command with what it names (quoted for the shell), else the note.
func (f Fix) Line() string {
	if f.Command == "" {
		return f.Note
	}
	if f.Target == "" {
		return f.Command
	}
	return f.Command + " " + ShellQuote(f.Target)
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_~-]+$`)

// ShellQuote quotes s for a POSIX shell when it holds anything but a plain word's characters: a name read from
// disk is printed in a command someone may paste.
func ShellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Pending is a component whose source repository is known and whose product is not: SecurityContext is asked
// which products list that repository (Client.ProductsByRepository), an exact join where a name would be a guess.
type Pending struct {
	Name, Version, Source string
	Repository            string // owner/name, lower-cased
	FoundIn               string // its FoundIn label
}

// Binary is an executable vulnx read: its real path, the name it was found under (a PATH link's) and the place
// it counts at (a bundle, a keg, or its name).
type Binary struct {
	Path, Name string
	Place      string `json:",omitempty"`
}

// Component is an installed component vulnx read but could not identify exactly.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Source  string `json:"source"`
	Reason  string `json:"reason,omitempty"` // why, when it is not the usual "no exact identifier"
}

// Source is one reader's count: Sent components went into Entries, NotAssessed were read but not sent.
type Source struct {
	Name        string `json:"name"`
	Sent        int    `json:"checked"`
	NotAssessed int    `json:"not_assessed"`
	Detail      string `json:"read_from,omitempty"` // "9 binaries", ...
}

// Host reads what is installed on the machine (or on a Linux filesystem mounted at root).
// Components with a known source repository and no product yet are returned in Pending: call ResolvePending (with
// Client.ProductsByRepository's answer, or nil) before checking, or they are in neither Entries nor NotAssessed.
func Host(ctx context.Context, root string) (Inventory, error) {
	if root == "" {
		root = "/"
	}
	root = filepath.Clean(root)
	goos := runtime.GOOS
	if root != "/" {
		goos = "linux"
	}
	if goos != "linux" && goos != "darwin" {
		return Inventory{}, fmt.Errorf("--host reads Linux and macOS machines (this is %s); scan an SBOM of it instead", goos)
	}
	h := newHostReader(root, goos)
	h.ctx = ctx
	var err error
	if perr := safely(func() {
		if goos == "darwin" {
			err = h.macOS()
		} else {
			err = h.linuxOS()
		}
	}); perr != nil {
		h.inv.NotRead = append(h.inv.NotRead, "the operating system's packages "+perr.Error())
	}
	if err != nil {
		return h.inv, err
	}
	// each part is read on its own: a reader failing on what it found costs only that part
	steps := []struct {
		what string
		read func()
		on   bool
	}{
		{"language packages", h.languagePackages, true},
		{"programs", h.binaries, true},
		{"Homebrew", h.homebrew, goos == "darwin" || h.exists("home/linuxbrew/.linuxbrew/Cellar")},
		{"applications", h.applications, goos == "darwin"},
		{"AI tools", h.aiTools, true},
		{"local models", h.localModels, true},
	}
	for _, s := range steps {
		if !s.on {
			continue
		}
		if err := safely(s.read); err != nil {
			h.inv.NotRead = append(h.inv.NotRead, s.what+" "+err.Error())
		}
	}
	return h.inv, nil
}

func newHostReader(root, goos string) *hostReader {
	named := filepath.Clean(root)
	// files are attributed by their real paths, so the root is one too (/tmp is /private/tmp on macOS)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	h := &hostReader{ctx: context.Background(), root: root, goos: goos, seen: map[string]bool{}, binSeen: map[string]bool{},
		dirSeen: map[string]bool{}, metaSeen: map[string]string{}, bundles: map[string]map[string]string{},
		inv: Inventory{FoundIn: map[string][]string{}, GoBinaries: map[string][]Binary{}, Fixes: map[string]Fix{}, Paths: map[string]string{},
			EntrySource: map[string]string{}, OwnerApps: map[string]string{}, KegLinked: map[string]bool{}, HostOS: goos}}
	if root != "/" {
		h.fs = chrootFS(named, root)
	}
	if root == "/" {
		h.inv.HostArch = runtime.GOARCH
		if home, err := os.UserHomeDir(); err == nil {
			h.home = filepath.ToSlash(filepath.Clean(home))
		}
	}
	return h
}

type hostReader struct {
	ctx        context.Context // bounds the programs a reader runs (sw_vers, plutil, rpm)
	root, goos string
	fs         rootFS // how paths are reached: under a mounted root, never outside it
	home       string // the scanning user's home, labelled ~; another user's is ~name
	inv        Inventory
	seen       map[string]bool              // entries already sent
	binSeen    map[string]bool              // executables already read, by real path: true when Go or Rust
	dirSeen    map[string]bool              // package directories already read, by real path (a keg's site-packages is a link to its prefix's)
	metaSeen   map[string]string            // Python metadata files already read, by real path -> the place they were counted at
	bundles    map[string]map[string]string // application bundle -> its Info.plist strings
	backups    int                          // backup copies of executables skipped
}

func (h *hostReader) path(rel string) string { return filepath.Join(h.root, rel) }

func (h *hostReader) exists(rel string) bool {
	_, err := h.fs.stat(h.path(rel))
	return err == nil
}

// glob expands root-relative patterns to the existing paths they name, each once.
func (h *hostReader) glob(patterns ...string) []string {
	abs := make([]string, len(patterns))
	for i, p := range patterns {
		abs[i] = h.path(p)
	}
	return h.fs.glob(abs...)
}

// globAll expands patterns to existing paths, a directory reached through two symlinked paths once.
func globAll(patterns ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range patterns {
		matches, _ := filepath.Glob(p) // the only error is a malformed pattern, and these are constants
		for _, m := range matches {
			if real, err := filepath.EvalSymlinks(m); err == nil && !seen[real] {
				seen[real] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// homes are the user home directories under root, as root-relative patterns.
func (h *hostReader) homes() []string {
	if h.goos == "darwin" {
		return []string{"Users/*", "var/root"}
	}
	return []string{"home/*", "root"}
}

func (h *hostReader) inHomes(rel ...string) []string {
	var out []string
	for _, home := range h.homes() {
		for _, r := range rel {
			out = append(out, home+"/"+r)
		}
	}
	return out
}

var homePrefix = regexp.MustCompile(`^/(Users|home)/[^/]+|^/root|^/var/root`)

// label names a package directory, cut at the interpreter's lib directory (~/.pyenv/versions/3.10.7,
// /opt/homebrew). A label is a key as well as a name: the scanning user's home reads ~ and another user's ~name,
// so two users' places stay apart. Anything uploaded masks every home to ~ (maskHomes).
func (h *hostReader) label(dir string) string {
	p := h.machinePath(dir)
	if home := homePrefix.FindString(p); home != "" {
		user := "~" + path.Base(home)
		if home == h.home {
			user = "~"
		}
		p = user + p[len(home):]
	}
	for _, cut := range []string{"/lib/python", "/lib/node_modules", "/lib/ruby", "/specifications", "/site-packages"} {
		if i := strings.Index(p, cut); i > 0 {
			p = p[:i]
		}
	}
	return p
}

// at records where on disk a place named by label is (as the machine sees it, without a mounted root's prefix),
// the first reader's word standing.
func (h *hostReader) at(label, path string) {
	if _, ok := h.inv.Paths[label]; ok {
		return
	}
	if h.root != "/" {
		path = h.machinePath(path)
	}
	h.inv.Paths[label] = path
}

// fix records how to update a place, the first reader's word standing.
func (h *hostReader) fix(label string, f Fix) {
	if _, ok := h.inv.Fixes[label]; !ok {
		h.inv.Fixes[label] = f
	}
}

// Places are keyed by what owns the files, the thing a person updates: an application bundle for everything inside
// it, a Homebrew keg for everything in it (a formula's several executables, its Python packages), a Go toolchain
// installed from go.dev for its tools; a loose executable is its own place. Paths are compared by real path, so a
// link onto PATH and the file it names are one place, and two files that share a name are two.

var (
	kegPath    = regexp.MustCompile(`^(.*/Cellar/[^/]+/[^/]+)(/|$)`)
	bundlePath = regexp.MustCompile(`^(.*?/[^/]+\.(app|systemextension))(/|$)`)
)

// ownerPlace is the place a file belongs to when something owns it (a bundle, a keg, a Go toolchain), registered
// with its path and update; "" for a loose file.
func (h *hostReader) ownerPlace(real string) string {
	p := filepath.ToSlash(real)
	if m := kegPath.FindStringSubmatch(p); m != nil { // a keg's files, an application inside it too
		return h.kegPlace(filepath.FromSlash(m[1]))
	}
	if m := bundlePath.FindStringSubmatch(p); m != nil {
		return h.bundlePlace(filepath.FromSlash(m[1]))
	}
	if dir := goToolchainRoot(h.fs, real); dir != "" {
		label := h.label(dir)
		h.at(label, dir)
		h.fix(label, Fix{Kind: "binary", Target: "go", Note: "install the current Go from go.dev/dl (this one was installed at " + h.machinePath(dir) + ")"})
		return label
	}
	return ""
}

// goToolchainRoot is the root of a Go distribution a file is in (/usr/local/go for /usr/local/go/bin/gofmt): a
// directory with a VERSION file naming a go release above the file's bin or pkg/tool directory.
func goToolchainRoot(fs rootFS, real string) string {
	for dir := filepath.Dir(real); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		base := filepath.Base(dir)
		if base == "bin" || base == "pkg" || base == "tool" || strings.Contains(base, "_") {
			continue
		}
		raw, err := fs.readFile(filepath.Join(dir, "VERSION"), fsread.MaxConfigFile)
		if err == nil && bytes.HasPrefix(raw, []byte("go1")) {
			return dir
		}
		return ""
	}
	return ""
}

// machinePath is a path as the machine sees it, without a mounted root's prefix (the root named by a link too).
func (h *hostReader) machinePath(p string) string {
	if h.root == "/" {
		return filepath.ToSlash(p)
	}
	// every path read is under the root: one that is not is named by its file only, never as this machine's path
	rel, ok := h.fs.rel(p)
	if !ok { // the root named by another link
		rel, ok = relUnder(h.root, evalOr(p))
	}
	if ok {
		return "/" + filepath.ToSlash(rel)
	}
	return filepath.Base(p)
}

// evalOr is p's real path; for a path that does not exist (yet), its nearest existing ancestor's real path with the
// rest joined on.
func evalOr(p string) string {
	rest := ""
	for dir := p; ; dir = filepath.Dir(dir) {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(real, rest)
		}
		if dir == filepath.Dir(dir) {
			return p
		}
		rest = filepath.Join(filepath.Base(dir), rest)
	}
}

// bundlePlace is an application bundle's place: its file name, updated with the application, owned by it.
func (h *hostReader) bundlePlace(bundle string) string {
	label := filepath.Base(bundle)
	name := strings.TrimSuffix(strings.TrimSuffix(label, ".app"), ".systemextension")
	h.at(label, bundle)
	h.fix(label, Fix{Kind: "app", Target: name, Note: "update " + name})
	if _, ok := h.inv.OwnerApps[label]; !ok {
		h.inv.OwnerApps[label] = h.appName(bundle)
	}
	return label
}

// appName is the name an application shows (CFBundleDisplayName, else CFBundleName, else its file name).
func (h *hostReader) appName(bundle string) string {
	info, ok := h.bundles[bundle]
	if !ok {
		info = h.appInfo(filepath.Join(bundle, "Contents", "Info.plist"))
		if info == nil { // a system extension keeps it at the top
			info = h.appInfo(filepath.Join(bundle, "Info.plist"))
		}
		h.bundles[bundle] = info
	}
	for _, k := range []string{"CFBundleDisplayName", "CFBundleName"} {
		if v := info[k]; v != "" {
			return v
		}
	}
	return strings.TrimSuffix(strings.TrimSuffix(filepath.Base(bundle), ".app"), ".systemextension")
}

// kegPlace is a Homebrew keg's place. The keg Homebrew's opt link points at is the formula ("go (formula)",
// updated with brew upgrade); any other version of it is an older keg an upgrade left behind ("go 1.21.3 (old
// keg)"), not on PATH and removed with brew cleanup.
func (h *hostReader) kegPlace(keg string) string {
	formula, version := filepath.Base(filepath.Dir(keg)), filepath.Base(keg)
	label, fix, linked := formula+" (formula)", Fix{Kind: "brew", Command: "brew upgrade", Target: formula}, true
	if !h.kegCurrent(keg) {
		label, fix, linked = formula+" "+version+" (old keg)", Fix{Kind: "brew", Command: "brew cleanup", Target: formula}, false
	}
	h.at(label, keg)
	h.fix(label, fix)
	h.inv.KegLinked[label] = linked
	return label
}

// kegCurrent is whether <prefix>/opt/<formula> resolves to keg; a formula with no opt link is taken as current.
func (h *hostReader) kegCurrent(keg string) bool {
	prefix := filepath.Dir(filepath.Dir(filepath.Dir(keg)))
	opt, err := h.fs.real(filepath.Join(prefix, "opt", filepath.Base(filepath.Dir(keg))))
	if err != nil {
		return true
	}
	real, err := h.fs.real(keg)
	return err != nil || real == opt
}

var toolVenv = regexp.MustCompile(`/(uv/tools|pipx/venvs)/([^/]+)/lib/python3`)

var pythonLib = regexp.MustCompile(`/lib/(python3\.\d+)/(site|dist)-packages$`)

// pythonPlace labels a site-packages directory with its interpreter and says how its packages are updated: that
// interpreter's pip (a user site with --user); the Command Line Tools' Python comes with them.
func (h *hostReader) pythonPlace(dir string) (string, Fix) {
	label := h.label(dir)
	path := filepath.ToSlash(dir)
	switch {
	case strings.Contains(path, "/Library/Developer/CommandLineTools/"):
		return label, Fix{Kind: "system", Note: "comes with the Command Line Tools: Software Update updates it"}
	case strings.Contains(path, "/Library/Python/"): // ~/Library/Python/3.9/lib/python/site-packages
		v := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(dir))))
		return label + " (python" + v + ")", Fix{Kind: "pip", Command: "python" + v + " -m pip install --user -U"}
	}
	if t := toolVenv.FindStringSubmatch(path); t != nil { // a command-line tool installed in its own environment
		if t[1] == "uv/tools" {
			return label, Fix{Kind: "pip", Command: "uv tool upgrade", Target: t[2]}
		}
		return label, Fix{Kind: "pip", Command: "pipx upgrade", Target: t[2]}
	}
	m := pythonLib.FindStringSubmatch(path)
	if m == nil {
		return label, Fix{Kind: "pip", Command: "python3 -m pip install -U"}
	}
	label += " (" + m[1] + ")"
	if strings.Contains(path, "/.local/lib/") {
		return label, Fix{Kind: "pip", Command: m[1] + " -m pip install --user -U"}
	}
	prefix := strings.TrimSuffix(path, m[0])
	if h.root != "/" {
		prefix = h.machinePath(filepath.FromSlash(prefix))
	}
	return label, Fix{Kind: "pip", Command: ShellQuote(prefix+"/bin/"+m[1]) + " -m pip install -U"}
}

// found is an entry and where it was found.
type found struct{ entry, in string }

func foundIn(in string, entries []string) []found {
	out := make([]found, len(entries))
	for i, e := range entries {
		out[i] = found{e, in}
	}
	return out
}

// add records entries for one source; an entry another source already sent counts once, under the first.
func (h *hostReader) add(name, detail string, entries []found, notAssessed []Component) {
	src := Source{Name: name, Detail: detail, NotAssessed: len(notAssessed)}
	for _, f := range entries {
		if !h.seen[f.entry] {
			h.seen[f.entry] = true
			h.inv.Entries = append(h.inv.Entries, f.entry)
			h.inv.EntrySource[f.entry] = name
			src.Sent++
		}
		if f.in != "" && !slices.Contains(h.inv.FoundIn[f.entry], f.in) {
			h.inv.FoundIn[f.entry] = append(h.inv.FoundIn[f.entry], f.in)
		}
	}
	for _, c := range notAssessed {
		c.Source = name
		h.inv.NotAssessed = append(h.inv.NotAssessed, c)
	}
	h.inv.Sources = append(h.inv.Sources, src) // a reader that found nothing is reported too
}

// commandOutputCap bounds what vulnx reads from a program it runs (rpm -qa lists every package: a few MiB).
const commandOutputCap = 64 << 20

func (h *hostReader) macOS() error {
	h.inv.Source = "sw_vers"
	out, err := runCapped(h.ctx, commandOutputCap, "/usr/bin/sw_vers", "-productVersion")
	if err != nil {
		return fmt.Errorf("sw_vers: %w", err)
	}
	ver := strings.TrimSpace(string(out))
	h.inv.OS = "macOS " + ver
	h.fix("macOS", Fix{Kind: "macos", Note: "Software Update (softwareupdate --install --all)"})
	h.add("macOS", "sw_vers", foundIn("macOS", []string{fmt.Sprintf("cpe:2.3:o:apple:macos:%s:*:*:*:*:*:*:*", ver)}), nil)
	return nil
}

// osRelease reads ID and VERSION_ID from os-release (etc/os-release, else usr/lib/os-release), resolved inside the
// root. found is false when neither is there; err is set when one is there and could not be read.
func osRelease(fs rootFS, root string) (id, version string, found bool, err error) {
	var raw []byte
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		full := filepath.Join(root, p)
		if raw, err = fs.readFile(full, fsread.MaxConfigFile); err == nil {
			break
		}
		// a link to nothing there is no file, as for systemd; a FIFO, a directory or a loop is one not read
		if !errors.Is(err, os.ErrNotExist) && fs.lexists(full) {
			return "", "", true, fmt.Errorf("%s could not be read: %w", "/"+p, err)
		}
	}
	if raw == nil {
		return "", "", false, nil
	}
	id, version = parseOSRelease(raw)
	return id, version, true, nil
}

// parseOSRelease reads ID and VERSION_ID the way systemd reads os-release: comment lines and blank lines are
// skipped, an "export " prefix and blanks around = are allowed, a value is unquoted (up to a blank or a #) or
// quoted, and a later assignment of a key replaces an earlier one.
func parseOSRelease(raw []byte) (id, version string) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "export"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			line = strings.TrimSpace(rest)
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "ID":
			id = strings.ToLower(osReleaseValue(v))
		case "VERSION_ID":
			version = osReleaseValue(v)
		}
	}
	return id, version
}

// osReleaseValue is a shell-style value: quoted parts joined, an unquoted part ended by a blank or a comment.
func osReleaseValue(v string) string {
	v = strings.TrimSpace(v)
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '"':
			for i++; i < len(v) && v[i] != '"'; i++ {
				if v[i] == '\\' && i+1 < len(v) && strings.IndexByte("\"\\$`", v[i+1]) >= 0 {
					i++
				}
				b.WriteByte(v[i])
			}
		case '\'':
			for i++; i < len(v) && v[i] != '\''; i++ {
				b.WriteByte(v[i])
			}
		case ' ', '\t':
			return b.String()
		case '#':
			if i == 0 { // a comment where the value would be
				return ""
			}
			b.WriteByte(c)
		case '\\':
			if i+1 < len(v) {
				i++
				b.WriteByte(v[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// distroQualifier is SecurityContext's distro= value and the purl namespace for a distribution release.
func distroQualifier(id, version string) (namespace, qualifier string) {
	major := strings.SplitN(version, ".", 2)[0]
	switch id {
	case "debian":
		return "debian", "debian-" + major
	case "ubuntu":
		return "ubuntu", "ubuntu-" + version
	case "alpine":
		parts := strings.SplitN(version, ".", 3)
		if len(parts) >= 2 {
			return "alpine", "alpine-" + parts[0] + "." + parts[1]
		}
		return "alpine", "alpine-" + version
	case "rhel":
		return "redhat", "rhel-" + major
	case "rocky":
		return "rocky", "rocky-" + major
	case "almalinux":
		return "almalinux", "almalinux-" + major
	}
	return id, id + "-" + version
}

// linuxOS reads the distribution's package database. A root with none (a minimal image), or with no os-release (an
// image built FROM scratch), is still read for the other sources; the gap is reported.
func (h *hostReader) linuxOS() error {
	id, version, found, err := osRelease(h.fs, h.root)
	switch {
	case err != nil:
		h.inv.NotRead = append(h.inv.NotRead, "OS packages: os-release "+err.Error()+": the distribution is unknown")
		return nil
	case !found:
		h.inv.NotRead = append(h.inv.NotRead, "OS packages: no os-release (an image built FROM scratch has none): the distribution is unknown, so no OS package was read")
		return nil
	}
	h.inv.OS = strings.TrimSpace(id + " " + version)
	// a distribution's advisories are per release, and the API refuses a package of any other: such packages are
	// read and listed, not sent
	unjudged := ""
	switch {
	case !slices.Contains([]string{"debian", "ubuntu", "rhel", "rocky", "almalinux", "alpine"}, id):
		unjudged = "SecurityContext has advisories for Debian, Ubuntu, Alpine, RHEL, Rocky and AlmaLinux, not " + id
	case version == "":
		unjudged = "os-release names no VERSION_ID: the release is unknown"
	}
	source, entries, err := linuxPackages(h.ctx, h.fs, h.root, id, version)
	if err != nil {
		h.inv.NotRead = append(h.inv.NotRead, err.Error())
		return nil
	}
	h.inv.Source = source
	if unjudged != "" {
		notChecked := make([]Component, len(entries))
		for i, e := range entries {
			_, name, version := purlParts(e)
			notChecked[i] = Component{Name: name, Version: version, Reason: unjudged}
		}
		h.add(source, "", nil, notChecked)
		return nil
	}
	h.fix(source, map[string]Fix{
		"dpkg": {Kind: "apt", Command: "sudo apt-get install --only-upgrade"},
		"rpm":  {Kind: "dnf", Command: "sudo dnf upgrade"},
		"apk":  {Kind: "apk", Command: "sudo apk upgrade"},
	}[source])
	h.add(source, "", foundIn(source, entries), nil)
	return nil
}

// purlParts is a purl's namespace, name and version, unescaped (pkg:deb/debian/libc6@2.36-9?... gives debian,
// libc6 and 2.36-9).
func purlParts(purl string) (namespace, name, version string) {
	unescape := func(s string) string {
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}
		return s
	}
	body, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "?")
	_, rest, _ := strings.Cut(body, "/")
	if at := strings.LastIndex(rest, "@"); at > 0 {
		rest, version = rest[:at], unescape(rest[at+1:])
	}
	if slash := strings.LastIndex(rest, "/"); slash >= 0 {
		namespace, rest = unescape(rest[:slash]), rest[slash+1:]
	}
	return namespace, unescape(rest), version
}

func linuxPackages(ctx context.Context, fs rootFS, root, id, version string) (string, []string, error) {
	ns, distro := distroQualifier(id, version)
	var entries []string
	q := func(extra url.Values) string {
		extra.Set("distro", distro)
		return "?" + extra.Encode()
	}
	unreadable := func(what string, err error) error {
		return fmt.Errorf("OS packages: %s under %s is there and could not be read (%v)", what, root, err)
	}
	empty := func(what string) error {
		return fmt.Errorf("OS packages: %s under %s is empty: no package could be read from it", what, root)
	}

	status := filepath.Join(root, "var/lib/dpkg/status")
	var stanzas []string // distroless images keep one file per package in status.d, with no status line
	for _, p := range fs.glob(filepath.Join(root, "var/lib/dpkg/status.d/*")) {
		if !strings.HasSuffix(p, ".md5sums") {
			stanzas = append(stanzas, p)
		}
	}
	if raw, err := fs.readFile(status, fsread.MaxPackageDB); err == nil || fs.lexists(status) || len(stanzas) > 0 {
		var pkgs []osPackage
		switch {
		case err == nil:
			if len(bytes.TrimSpace(raw)) == 0 && len(stanzas) == 0 {
				return "", nil, empty("dpkg's status file")
			}
			if pkgs, err = dpkgInstalled(bytes.NewReader(raw)); err != nil {
				return "", nil, fmt.Errorf("OS packages: dpkg's status file under %s could not be read whole: %w", root, err)
			}
		case fs.lexists(status):
			return "", nil, unreadable("dpkg's status file", err)
		}
		for _, p := range stanzas {
			raw, err := fs.readFile(p, fsread.MaxPackageDB)
			if err != nil {
				return "", nil, unreadable("dpkg's status.d/"+filepath.Base(p), err)
			}
			got, err := dpkgStanzas(bytes.NewReader(raw), false)
			if err != nil {
				return "", nil, fmt.Errorf("OS packages: dpkg's status.d/%s under %s could not be read whole: %w", filepath.Base(p), root, err)
			}
			pkgs = append(pkgs, got...)
		}
		for _, p := range pkgs {
			extra := url.Values{}
			if p.arch != "" {
				extra.Set("arch", p.arch)
			}
			if p.source != "" && p.source != p.name {
				up := p.source
				if p.sourceVersion != "" {
					up += "@" + p.sourceVersion
				}
				extra.Set("upstream", up)
			}
			entries = append(entries, fmt.Sprintf("pkg:deb/%s/%s@%s%s", ns, purlSegment(p.name), purlVersion(p.version), q(extra)))
		}
		return "dpkg", entries, nil
	}
	installed := filepath.Join(root, "lib/apk/db/installed")
	if raw, err := fs.readFile(installed, fsread.MaxPackageDB); err == nil || fs.lexists(installed) {
		if err != nil {
			return "", nil, unreadable("apk's installed database", err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return "", nil, empty("apk's installed database")
		}
		pkgs, err := apkInstalled(bytes.NewReader(raw))
		if err != nil {
			return "", nil, fmt.Errorf("OS packages: apk's installed database under %s could not be read whole: %w", root, err)
		}
		for _, p := range pkgs {
			extra := url.Values{}
			if p.arch != "" {
				extra.Set("arch", p.arch)
			}
			if p.source != "" && p.source != p.name {
				extra.Set("upstream", p.source)
			}
			entries = append(entries, fmt.Sprintf("pkg:apk/alpine/%s@%s%s", purlSegment(p.name), purlVersion(p.version), q(extra)))
		}
		return "apk", entries, nil
	}
	pkgs, err := rpmPackages(ctx, fs, root)
	if err != nil {
		return "", nil, err
	}
	for _, p := range pkgs {
		if p.name == "" || p.name == "gpg-pubkey" {
			continue
		}
		extra := url.Values{}
		if p.epoch != "" && p.epoch != "0" {
			extra.Set("epoch", p.epoch)
		}
		if p.arch != "" && p.arch != "(none)" {
			extra.Set("arch", p.arch)
		}
		if p.source != "" && p.source != "(none)" {
			extra.Set("upstream", p.source)
		}
		entries = append(entries, fmt.Sprintf("pkg:rpm/%s/%s@%s%s", ns, purlSegment(p.name), purlVersion(p.version), q(extra)))
	}
	return "rpm", entries, nil
}

// purlSegment escapes a package name as one purl segment: a / or ? in a name read from disk would otherwise move it
// into the namespace or the qualifiers.
func purlSegment(name string) string {
	return strings.ReplaceAll(url.PathEscape(name), "@", "%40")
}

type osPackage struct{ name, version, arch, source, sourceVersion, epoch string }

// dpkgInstalled reads dpkg's status file: installed packages with their source package. A scan that stops early
// (a line over 1 MiB) is an error: a part of the database would read as all of it.
func dpkgInstalled(f io.Reader) ([]osPackage, error) {
	return dpkgStanzas(f, true)
}

// dpkgStanzas reads dpkg control stanzas; with needStatus only those whose Status says installed (status.d files
// carry none: each is an installed package).
func dpkgStanzas(f io.Reader, needStatus bool) ([]osPackage, error) {
	var out []osPackage
	var cur osPackage
	installed := !needStatus
	flush := func() {
		if installed && cur.name != "" && cur.version != "" {
			out = append(out, cur)
		}
		cur, installed = osPackage{}, !needStatus
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch k {
		case "Package":
			cur.name = v
		case "Version":
			cur.version = v
		case "Architecture":
			cur.arch = v
		case "Status":
			installed = strings.HasSuffix(v, " installed")
		case "Source": // "src" or "src (version)"
			src, ver, _ := strings.Cut(v, " (")
			cur.source, cur.sourceVersion = strings.TrimSpace(src), strings.TrimSuffix(ver, ")")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}

// apkInstalled reads apk's installed database: P: name, V: version, o: origin (the source package). A scan that
// stops early is an error, as for dpkgInstalled.
func apkInstalled(f io.Reader) ([]osPackage, error) {
	var out []osPackage
	var cur osPackage
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	flush := func() {
		if cur.name != "" && cur.version != "" {
			out = append(out, cur)
		}
		cur = osPackage{}
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			cur.name = line[2:]
		case 'V':
			cur.version = line[2:]
		case 'A':
			cur.arch = line[2:]
		case 'o':
			cur.source = line[2:]
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}

// languagePackages reads installed Python, Node and Ruby packages. On Linux the distribution's own directories
// (/usr/lib/python3*, /usr/lib/node_modules, /usr/lib/ruby) are left out: their contents are OS packages, and
// judging them by upstream version would report fixes the distribution backported as open.
func (h *hostReader) languagePackages() {
	var pyDirs, nodeDirs, gemDirs []string
	pyDirs = append(pyDirs, "usr/local/lib/python3*/site-packages", "usr/local/lib/python3*/dist-packages")
	pyDirs = append(pyDirs, h.inHomes(".local/lib/python3*/site-packages", ".pyenv/versions/*/lib/python3*/site-packages",
		".local/share/uv/tools/*/lib/python3*/site-packages", ".local/pipx/venvs/*/lib/python3*/site-packages",
		".local/share/pipx/venvs/*/lib/python3*/site-packages")...)
	nodeDirs = append(nodeDirs, "usr/local/lib/node_modules")
	nodeDirs = append(nodeDirs, h.inHomes(".npm-global/lib/node_modules", ".nvm/versions/node/*/lib/node_modules")...)
	gemDirs = append(gemDirs, "usr/local/lib/ruby/gems/*/specifications", "usr/local/share/gems/specifications")
	gemDirs = append(gemDirs, h.inHomes(".gem/ruby/*/specifications", ".local/share/gem/ruby/*/specifications",
		".rbenv/versions/*/lib/ruby/gems/*/specifications", ".rvm/gems/*/specifications")...)
	if h.goos == "darwin" {
		pyDirs = append(pyDirs, "opt/homebrew/lib/python3*/site-packages",
			"Library/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages",
			"Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/*/lib/python3*/site-packages")
		pyDirs = append(pyDirs, h.inHomes("Library/Python/*/lib/python/site-packages")...)
		nodeDirs = append(nodeDirs, "opt/homebrew/lib/node_modules")
		gemDirs = append(gemDirs, "opt/homebrew/lib/ruby/gems/*/specifications", "Library/Ruby/Gems/*/specifications",
			"System/Library/Frameworks/Ruby.framework/Versions/*/usr/lib/ruby/gems/*/specifications")
	} else {
		gemDirs = append(gemDirs, "var/lib/gems/*/specifications")
	}
	if h.goos == "darwin" || h.exists("home/linuxbrew/.linuxbrew") {
		pyDirs = append(pyDirs, "home/linuxbrew/.linuxbrew/lib/python3*/site-packages")
		nodeDirs = append(nodeDirs, "home/linuxbrew/.linuxbrew/lib/node_modules")
		gemDirs = append(gemDirs, "home/linuxbrew/.linuxbrew/lib/ruby/gems/*/specifications")
	}

	dirs := h.glob(pyDirs...)
	var py []found
	var leftovers []Component
	for _, d := range dirs {
		label, f := h.pythonPlace(d)
		h.fix(label, f)
		got, stale := h.pythonFound(d, label)
		py = append(py, got...)
		leftovers = append(leftovers, stale...)
	}
	h.add("python", count(len(dirs), "site-packages dir", "site-packages dirs"), py, leftovers)

	dirs = h.glob(nodeDirs...)
	var node []found
	for _, d := range dirs {
		node = append(node, h.nodeFound(d)...)
	}
	h.add("npm", count(len(dirs), "global node_modules", "global node_modules"), node, nil)

	dirs = h.glob(gemDirs...)
	var gems []found
	for _, d := range dirs {
		real, _ := h.fs.real(d)
		if h.dirSeen[real] {
			continue
		}
		h.dirSeen[real] = true
		label, defaults := h.label(d), h.label(d)+" (default gems)"
		path := filepath.ToSlash(d)
		apple := strings.HasPrefix(h.machinePath(d), "/System/Library/") || strings.HasPrefix(h.machinePath(d), "/Library/Ruby/")
		switch {
		case strings.Contains(path, "/System/Library/"):
			h.fix(label, Fix{Kind: "system", Note: "comes with macOS: updated with it"})
		case apple: // /Library/Ruby/Gems: root-owned, and Apple's Ruby is not to be changed
			h.fix(label, Fix{Kind: "system", Note: "Apple's Ruby: gem update needs sudo and Apple advises against changing it; use a Homebrew or rbenv Ruby for your projects"})
		default:
			h.fix(label, Fix{Kind: "gem", Command: "gem update"})
		}
		// a default gem ships with its Ruby: gem update installs a second copy beside it, and this one stays
		if apple {
			h.fix(defaults, Fix{Kind: "system", Note: "default gems of Apple's Ruby: they come with macOS, and gem update installs a second copy beside them"})
		} else {
			h.fix(defaults, Fix{Kind: "gem", Note: "default gems ship with Ruby: update that Ruby (gem update installs a second copy beside them)"})
		}
		h.at(defaults, filepath.Join(d, "default"))
		gems = append(gems, foundIn(label, rubyGemsIn(h.fs, d))...)
		gems = append(gems, foundIn(defaults, rubyGemsIn(h.fs, filepath.Join(d, "default")))...)
	}
	h.add("gems", count(len(dirs), "gem dir", "gem dirs"), gems, nil)
	h.inv.NotRead = append(h.inv.NotRead, "virtualenvs, conda environments and project dependencies (scan their lockfiles)",
		"packages of version managers this scan does not list (mise, asdf, volta, bun, pnpm)")
}

// pythonFound reads a site-packages directory once by its real path (a python@3.12 keg's site-packages is a link
// to the prefix's lib/python3.12/site-packages), for the place in. A distribution whose metadata file is a link into
// another formula's keg (Homebrew links certifi into each Python's site-packages) belongs to that formula. Where one
// distribution has several metadata directories, the one the installed files match counts and the others are
// leftovers, returned as not assessed.
func (h *hostReader) pythonFound(dir, in string) (out []found, leftovers []Component) {
	real, err := h.fs.real(dir)
	if err != nil || h.dirSeen[real] {
		return nil, nil
	}
	h.dirSeen[real] = true
	dirKeg := kegPath.FindStringSubmatch(filepath.ToSlash(real))
	current, stale := pickCurrentDists(h.fs, dir, pythonDists(h.fs, dir))
	for _, d := range current {
		entry := d.entry()
		metaReal, err := h.fs.real(d.meta)
		if err != nil {
			metaReal = d.meta
		}
		if place, ok := h.metaSeen[metaReal]; ok {
			out = append(out, found{entry, place})
			continue
		}
		place := in
		if m := kegPath.FindStringSubmatch(filepath.ToSlash(metaReal)); m != nil && (dirKeg == nil || dirKeg[1] != m[1]) {
			place = h.kegPlace(filepath.FromSlash(m[1]))
		}
		h.metaSeen[metaReal] = place
		out = append(out, found{entry, place})
	}
	for _, d := range stale {
		leftovers = append(leftovers, Component{Name: d.name, Version: d.version,
			Reason: "leftover metadata in " + maskHomes(h.machinePath(dir)) + ": another install of " + d.name + " replaced it"})
	}
	return out, leftovers
}

// nodeFound reads a global node_modules directory once by its real path, one place per top-level package: a
// vulnerable dependency of a global tool is updated with the tool (npm update -g <tool>). npm in a Homebrew
// prefix came with the node formula and is updated with it.
func (h *hostReader) nodeFound(dir string) []found {
	real, err := h.fs.real(dir)
	if err != nil || h.dirSeen[real] {
		return nil
	}
	h.dirSeen[real] = true
	var out []found
	base := h.label(dir)
	for _, tool := range nodeTools(h.fs, dir) {
		entries := nodePackageTree(h.fs, tool.dir, 0)
		if len(entries) == 0 {
			continue
		}
		place := ""
		if tool.name == "npm" && (strings.HasSuffix(base, "/homebrew") || strings.HasSuffix(base, "/.linuxbrew") || base == "/usr/local") {
			if keg, err := h.fs.real(filepath.Join(filepath.Dir(filepath.Dir(dir)), "opt", "node")); err == nil {
				place = h.kegPlace(keg)
			}
		}
		if place == "" {
			place = base + " (npm " + tool.name + ")"
			h.at(place, tool.dir)
			h.fix(place, Fix{Kind: "npm", Command: "npm update -g", Target: tool.name})
		}
		out = append(out, foundIn(place, entries)...)
	}
	return out
}

type nodeTool struct{ name, dir string }

// nodeTools are the packages at the top of a node_modules directory (scoped ones included); linked packages
// (symlinks to a working copy) are local code and left out.
func nodeTools(fs rootFS, dir string) []nodeTool {
	var out []nodeTool
	ents, err := fs.readDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if !strings.HasPrefix(e.Name(), "@") {
			out = append(out, nodeTool{e.Name(), filepath.Join(dir, e.Name())})
			continue
		}
		scoped, _ := fs.readDir(filepath.Join(dir, e.Name()))
		for _, s := range scoped {
			if s.IsDir() {
				out = append(out, nodeTool{e.Name() + "/" + s.Name(), filepath.Join(dir, e.Name(), s.Name())})
			}
		}
	}
	return out
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

var pypiNameSep = regexp.MustCompile(`[-_.]+`)

// pythonPackages reads a site-packages directory: each *.dist-info/METADATA or *.egg-info/PKG-INFO names one
// installed distribution; of several for one name, the one installed (pickCurrentDists).
func pythonPackages(dir string) []string {
	fs := withinFS(dir) // a folder's site-packages: a link out of it is not followed
	current, _ := pickCurrentDists(fs, dir, pythonDists(fs, dir))
	out := make([]string, len(current))
	for i, d := range current {
		out[i] = d.entry()
	}
	return out
}

// pyDist is one distribution's metadata in a site-packages directory.
type pyDist struct {
	name, version string // name normalized as PyPI does
	info          string // its .dist-info or .egg-info (a directory, or an egg-info file)
	meta          string // its METADATA or PKG-INFO
}

func (d pyDist) entry() string {
	return fmt.Sprintf("pkg:pypi/%s@%s", purlSegment(d.name), purlVersion(d.version))
}

func pythonDists(fs rootFS, dir string) []pyDist {
	var out []pyDist
	ents, err := fs.readDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range ents {
		var meta string
		switch {
		case strings.HasSuffix(e.Name(), ".dist-info"):
			meta = filepath.Join(dir, e.Name(), "METADATA")
		case strings.HasSuffix(e.Name(), ".egg-info") && e.IsDir():
			meta = filepath.Join(dir, e.Name(), "PKG-INFO")
		case strings.HasSuffix(e.Name(), ".egg-info"):
			meta = filepath.Join(dir, e.Name())
		default:
			continue
		}
		name, version := pythonMetadataIn(fs, meta)
		if name == "" || version == "" {
			continue
		}
		name = pypiNameSep.ReplaceAllString(strings.ToLower(name), "-")
		out = append(out, pyDist{name: name, version: version, info: filepath.Join(dir, e.Name()), meta: meta})
	}
	return out
}

// pickCurrentDists keeps, of several metadata directories for one distribution (an egg-info an old setup.py
// install left, a dist-info a crashed pip left), the one whose files are installed: a dist-info whose RECORD hash
// for a module file differs from the file is out; then the one whose version the module's __version__ names; then
// the most recently written. A name with one metadata directory is kept as it is.
func pickCurrentDists(fs rootFS, dir string, dists []pyDist) (current, stale []pyDist) {
	byName := map[string][]pyDist{}
	var order []string
	for _, d := range dists {
		if _, ok := byName[d.name]; !ok {
			order = append(order, d.name)
		}
		byName[d.name] = append(byName[d.name], d)
	}
	for _, name := range order {
		group := byName[name]
		if len(group) == 1 {
			current = append(current, group[0])
			continue
		}
		keep := group
		if matched := filterDists(keep, func(d pyDist) bool { return recordMatches(fs, dir, d) >= 0 }); len(matched) > 0 {
			keep = matched
		}
		if len(keep) > 1 {
			if v := moduleVersion(fs, dir, keep[0]); v != "" {
				if matched := filterDists(keep, func(d pyDist) bool { return d.version == v }); len(matched) > 0 {
					keep = matched
				}
			}
		}
		if len(keep) > 1 {
			newest := keep[0]
			for _, d := range keep[1:] {
				if modTime(fs, d.meta).After(modTime(fs, newest.meta)) {
					newest = d
				}
			}
			keep = []pyDist{newest}
		}
		current = append(current, keep[0])
		for _, d := range group {
			if d != keep[0] {
				stale = append(stale, d)
			}
		}
	}
	return current, stale
}

func filterDists(ds []pyDist, keep func(pyDist) bool) []pyDist {
	var out []pyDist
	for _, d := range ds {
		if keep(d) {
			out = append(out, d)
		}
	}
	return out
}

func modTime(fs rootFS, path string) time.Time {
	st, err := fs.stat(path)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

// recordMatches checks a dist-info's RECORD against one installed module file it lists with a hash: 1 when the
// file's sha256 is the one recorded, -1 when it differs or the file is gone, 0 when there is nothing to check (an
// egg-info, no RECORD, no hashed module file).
func recordMatches(fs rootFS, dir string, d pyDist) int {
	if !strings.HasSuffix(d.info, ".dist-info") {
		return 0
	}
	raw, err := fs.readFile(filepath.Join(d.info, "RECORD"), fsread.MaxConfigFile)
	if err != nil {
		return 0
	}
	// RECORD is CSV: a path holding a comma or a quote is quoted
	rows := csv.NewReader(bytes.NewReader(raw))
	rows.FieldsPerRecord, rows.LazyQuotes = -1, true
	for {
		f, err := rows.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if len(f) < 2 || !strings.HasSuffix(f[0], ".py") || strings.HasPrefix(f[0], "..") || strings.HasPrefix(f[0], "/") ||
			strings.Contains(f[0], ".dist-info/") || !strings.HasPrefix(f[1], "sha256=") {
			continue
		}
		body, err := fs.readFile(filepath.Join(dir, filepath.FromSlash(f[0])), 64<<20)
		if err != nil {
			return -1
		}
		sum := sha256.Sum256(body)
		if base64.RawURLEncoding.EncodeToString(sum[:]) == strings.TrimRight(strings.TrimPrefix(f[1], "sha256="), "=") {
			return 1
		}
		return -1
	}
	return 0
}

var dunderVersion = regexp.MustCompile(`(?m)^__version__\s*(?::\s*str\s*)?=\s*['"]([^'"]+)['"]`)

// moduleVersion is the __version__ a distribution's top-level module declares ("" when it declares none): the
// module named in its top_level.txt, else the distribution's name.
func moduleVersion(fs rootFS, dir string, d pyDist) string {
	module := strings.ReplaceAll(d.name, "-", "_")
	if raw, err := fs.readFile(filepath.Join(d.info, "top_level.txt"), fsread.MaxConfigFile); err == nil {
		if first, _, _ := strings.Cut(strings.TrimSpace(string(raw)), "\n"); first != "" {
			module = strings.TrimSpace(first)
		}
	}
	for _, f := range []string{filepath.Join(module, "__init__.py"), module + ".py", filepath.Join(module, "__about__.py"), filepath.Join(module, "_version.py")} {
		raw, err := fs.readFile(filepath.Join(dir, f), 1<<20)
		if err != nil {
			continue
		}
		if m := dunderVersion.FindSubmatch(raw); m != nil {
			return string(m[1])
		}
	}
	return ""
}

// pythonMetadata reads Name and Version from the header block of a core metadata file.
func pythonMetadata(path string) (name, version string) {
	return pythonMetadataIn(rootFS{}, path)
}

func pythonMetadataIn(fs rootFS, path string) (name, version string) {
	raw, err := fs.readFile(path, fsread.MaxConfigFile)
	if err != nil {
		return "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() && (name == "" || version == "") {
		line := sc.Text()
		if line == "" {
			break
		}
		if v, ok := strings.CutPrefix(line, "Name:"); ok {
			name = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Version:"); ok {
			version = strings.TrimSpace(v)
		}
	}
	return name, version
}

// nodePackages reads a node_modules directory, scoped packages and nested node_modules included. Linked
// packages (symlinks to a working copy) are local code, not a registry release, and are not read.
func nodePackages(dir string, depth int) []string {
	return nodePackagesIn(withinFS(dir), dir, depth) // a folder's node_modules: a link out of it is not followed
}

func nodePackagesIn(fs rootFS, dir string, depth int) []string {
	if depth > 32 {
		return nil
	}
	var out []string
	ents, err := fs.readDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		pkgDirs := []string{filepath.Join(dir, e.Name())}
		if strings.HasPrefix(e.Name(), "@") {
			pkgDirs = nil
			scoped, _ := fs.readDir(filepath.Join(dir, e.Name()))
			for _, s := range scoped {
				if s.IsDir() {
					pkgDirs = append(pkgDirs, filepath.Join(dir, e.Name(), s.Name()))
				}
			}
		}
		for _, p := range pkgDirs {
			raw, err := fs.readFile(filepath.Join(p, "package.json"), fsread.MaxConfigFile)
			if err != nil {
				continue
			}
			var pj struct{ Name, Version string }
			if json.Unmarshal(raw, &pj) == nil && pj.Name != "" && pj.Version != "" {
				out = append(out, npmPurl(pj.Name, pj.Version))
			}
			out = append(out, nodePackagesIn(fs, filepath.Join(p, "node_modules"), depth+1)...)
		}
	}
	return out
}

// nodePackageTree is one package directory: its own package and the packages in its node_modules.
func nodePackageTree(fs rootFS, dir string, depth int) []string {
	var out []string
	if raw, err := fs.readFile(filepath.Join(dir, "package.json"), fsread.MaxConfigFile); err == nil {
		var pj struct{ Name, Version string }
		if json.Unmarshal(raw, &pj) == nil && pj.Name != "" && pj.Version != "" {
			out = append(out, npmPurl(pj.Name, pj.Version))
		}
	}
	return append(out, nodePackagesIn(fs, filepath.Join(dir, "node_modules"), depth+1)...)
}

var (
	gemspecName    = regexp.MustCompile(`\.name\s*=\s*["']([^"']+)["']`)
	gemspecVersion = regexp.MustCompile(`\.version\s*=\s*["']([^"']+)["']`)
)

// rubyGems reads a gem specifications directory: one name-version.gemspec per installed gem.
func rubyGems(dir string) []string {
	return rubyGemsIn(withinFS(dir), dir)
}

func rubyGemsIn(fs rootFS, dir string) []string {
	var out []string
	ents, err := fs.readDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".gemspec") {
			continue
		}
		raw, err := fs.readFile(filepath.Join(dir, e.Name()), fsread.MaxConfigFile)
		if err != nil {
			continue
		}
		n, v := gemspecName.FindSubmatch(raw), gemspecVersion.FindSubmatch(raw)
		if n == nil || v == nil {
			continue
		}
		out = append(out, fmt.Sprintf("pkg:gem/%s@%s", n[1], purlVersion(string(v[1]))))
	}
	return out
}

// binaries reads the Go and Rust executables in the PATH directories.
func (h *hostReader) binaries() {
	dirs := []string{"usr/local/bin", "usr/local/sbin", "usr/bin", "usr/sbin", "bin", "sbin"}
	// Docker's CLI plugins and tools that keep their own bin folder off PATH
	dirs = append(dirs, "usr/local/lib/docker/cli-plugins", "usr/libexec/docker/cli-plugins")
	dirs = append(dirs, h.inHomes("go/bin", ".cargo/bin", ".local/bin", "bin", ".docker/cli-plugins", ".jarvis/bin", ".pdtm/go/bin")...)
	if h.goos == "darwin" {
		dirs = append(dirs, "opt/homebrew/bin", "opt/homebrew/sbin", "opt/homebrew/lib/docker/cli-plugins")
	}
	if h.goos == "darwin" || h.exists("home/linuxbrew/.linuxbrew") {
		dirs = append(dirs, "home/linuxbrew/.linuxbrew/bin")
	}
	if h.root == "/" {
		for _, d := range filepath.SplitList(os.Getenv("PATH")) {
			if filepath.IsAbs(d) {
				dirs = append(dirs, strings.TrimPrefix(d, "/"))
			}
		}
	}
	b := h.readBinaries(h.glob(dirs...))
	h.add("go binaries", count(b.goBins, "binary", "binaries"), b.goEntries, nil)
	h.add("rust binaries", count(b.rustBins, "binary", "binaries"), b.rustEntries, nil)
	h.inv.NotRead = append(h.inv.NotRead, "Rust binaries built without an embedded crate list; other compiled programs no package manager installed")
}

// backupName is a copy a tool or a person kept of an executable before replacing it (jarvis.bak-20261107,
// tool-before-upgrade, tool.before-fix, tool.old): not what runs, so not read.
var backupName = regexp.MustCompile(`\.(bak|old|orig|backup)([-._]|$)|[.-]before[-._]|~$`)

// readExecutable reads one executable, found under name, once by its real path: its Go modules or Rust crates,
// counted at the place that owns the file (a bundle, a keg) or, loose, at its own name.
// In a bundle (inBundle) a file without an execute bit is read too: some applications set it when they first run
// what they ship.
func (h *hostReader) readExecutable(name, path string, b *binaryModules, inBundle bool) {
	if err := safely(func() { h.readOneExecutable(name, path, b, inBundle) }); err != nil {
		h.inv.NotRead = append(h.inv.NotRead, h.machinePath(path)+" "+err.Error())
	}
}

func (h *hostReader) readOneExecutable(name, path string, b *binaryModules, inBundle bool) {
	real, err := h.fs.real(path)
	if err != nil {
		return
	}
	if judged, ok := h.binSeen[real]; ok {
		if judged {
			b.judged++
		}
		return
	}
	st, err := os.Stat(real)
	if err != nil || !st.Mode().IsRegular() || (st.Mode()&0o111 == 0 && !inBundle) || st.Size() > runtimeExecutableSize {
		return // not marked read: a bundle's walk reads a file without an execute bit
	}
	if backupName.MatchString(filepath.Base(path)) {
		h.backups++
		return // not marked read: the file may be reached under its active name too
	}
	h.binSeen[real] = false
	place := func(main string) string {
		if owner := h.ownerPlace(real); owner != "" {
			return owner
		}
		label := name
		if prev, ok := h.inv.Paths[label]; ok && prev != h.machinePath(real) {
			label = h.label(real) // another file of that name has the name: this one is its path
		}
		h.at(label, real)
		h.fix(label, binaryFix(name, real, main))
		return label
	}
	if mods, renamed, main, ok := goModules(real); ok {
		in := place(main)
		b.goBins++
		b.goEntries = append(b.goEntries, foundIn(in, mods)...)
		h.inv.addGoPackages(mods, goPackagesFile(real))
		for _, m := range mods {
			if !renamed[m] {
				h.inv.GoBinaries[m] = append(h.inv.GoBinaries[m], Binary{Path: real, Name: name, Place: in})
			}
		}
	} else if crates, ok := rustCrates(real); ok {
		b.rustBins++
		b.rustEntries = append(b.rustEntries, foundIn(place(""), crates)...)
	} else {
		return
	}
	h.binSeen[real] = true
	b.judged++
}

type binaryModules struct {
	goEntries, rustEntries []found
	goBins, rustBins       int
	judged                 int // Go and Rust executables in dirs, counting those an earlier call read
}

// readBinaries reads the executables in dirs, each file once across calls (PATH links into Homebrew's Cellar).
func (h *hostReader) readBinaries(dirs []string) binaryModules {
	var b binaryModules
	for _, d := range dirs {
		ents, err := h.fs.readDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			h.readExecutable(e.Name(), filepath.Join(d, e.Name()), &b, false)
		}
	}
	return b
}

// goModules reads a Go executable's build info: the toolchain as pkg:golang/stdlib and every module linked in
// (a replaced module as its replacement; one replaced by a local directory has no version and is left out).
// renamed holds the entries of modules replaced by another module path: their code is compiled under the original
// import paths, so an advisory's function names for the replacement cannot be looked up in the binary.
// main is the binary's main package path, what `go install` names.
func goModules(path string) (out []string, renamed map[string]bool, main string, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, "", false
	}
	out, renamed, main, ok = goModulesFrom(f)
	if err := f.Close(); err != nil {
		return nil, nil, "", false
	}
	return
}

func goModulesFrom(reader io.ReaderAt) (out []string, renamed map[string]bool, main string, ok bool) {
	bi, err := buildinfo.Read(reader)
	if err != nil {
		return nil, nil, "", false
	}
	renamed = map[string]bool{}
	if v := strings.TrimPrefix(bi.GoVersion, "go"); v != "" {
		v, _, _ = strings.Cut(v, " ") // "go1.22.1 X:boringcrypto"
		out = append(out, "pkg:golang/stdlib@"+purlVersion(v))
	}
	mods := append([]*debug.Module{&bi.Main}, bi.Deps...)
	for _, m := range mods {
		moved := m.Replace != nil && m.Replace.Path != m.Path
		if m.Replace != nil {
			m = m.Replace
		}
		if m.Path == "" || m.Version == "" || m.Version == "(devel)" {
			continue
		}
		entry := fmt.Sprintf("pkg:golang/%s@%s", m.Path, purlVersion(m.Version))
		out = append(out, entry)
		if moved {
			renamed[entry] = true
		}
	}
	return out, renamed, bi.Path, true
}

var cellarFormula = regexp.MustCompile(`/Cellar/([^/]+)/`)

// binaryFix says how a Go or Rust executable is updated: by its Homebrew formula when it lives in a Cellar,
// `go install <main package>@latest` from a Go bin directory, `cargo install` from Cargo's, else by hand.
func binaryFix(name, real, main string) Fix {
	path := filepath.ToSlash(real)
	switch {
	case cellarFormula.MatchString(path):
		return Fix{Kind: "brew", Command: "brew upgrade", Target: cellarFormula.FindStringSubmatch(path)[1]}
	case strings.Contains(path, "/go/bin/") && strings.Contains(strings.SplitN(main, "/", 2)[0], "."):
		// a main package with a module path (not command-line-arguments: a binary built from loose files)
		return Fix{Kind: "go-install", Command: "go install", Target: main + "@latest"}
	case strings.Contains(path, "/.cargo/bin/"):
		return Fix{Kind: "cargo", Command: "cargo install", Target: name}
	}
	return Fix{Kind: "binary", Target: name, Note: "update " + name + " (" + real + ")"}
}

// rustCrates reads the crate list a Rust executable embeds when built for auditing: a zlib-compressed JSON
// document in the .dep-v0 section (ELF) or __DATA,__dep_v0 (Mach-O). Only crates from crates.io are sent; git
// and path dependencies have no registry release to judge.
func rustCrates(path string) ([]string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	entries, ok := rustCratesFrom(f)
	if err := f.Close(); err != nil {
		return nil, false
	}
	return entries, ok
}

func rustCratesFrom(reader io.ReaderAt) ([]string, bool) {
	raw := depV0SectionFrom(reader)
	if raw == nil {
		return nil, false
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, false
	}
	var doc struct {
		Packages []struct{ Name, Version, Source string }
	}
	decodeErr := json.NewDecoder(io.LimitReader(zr, 64<<20)).Decode(&doc)
	closeErr := zr.Close()
	if decodeErr != nil || closeErr != nil {
		return nil, false
	}
	var out []string
	for _, p := range doc.Packages {
		if p.Source == "crates.io" && p.Name != "" && p.Version != "" {
			out = append(out, fmt.Sprintf("pkg:cargo/%s@%s", purlSegment(p.Name), purlVersion(p.Version)))
		}
	}
	return out, true
}

func depV0SectionFrom(reader io.ReaderAt) []byte {
	if f, err := elf.NewFile(reader); err == nil {
		if s := f.Section(".dep-v0"); s != nil && s.Size <= 64<<20 && s.FileSize <= 64<<20 {
			data, err := s.Data()
			if err == nil {
				return data
			}
		}
		return nil
	}
	var mf *macho.File
	if ff, err := macho.NewFatFile(reader); err == nil {
		if len(ff.Arches) > 0 {
			mf = ff.Arches[0].File
		}
	} else if f, err := macho.NewFile(reader); err == nil {
		mf = f
	}
	if mf != nil {
		for _, s := range mf.Sections {
			if s.Name == "__dep_v0" && s.Seg == "__DATA" && s.Size <= 64<<20 {
				data, err := s.Data()
				if err == nil {
					return data
				}
			}
		}
	}
	return nil
}

// brewProducts names the NVD product of Homebrew formulae whose version is the upstream release version.
// Each entry was checked against SecurityContext's product index; a formula missing here is listed as not
// assessed. Versioned formulae (openssl@3, python@3.12) are looked up without the @ suffix.
var brewProducts = map[string][]string{
	"openssl":     {"openssl:openssl"},
	"curl":        {"haxx:curl"},
	"sqlite":      {"sqlite:sqlite"},
	"redis":       {"redis:redis"},
	"postgresql":  {"postgresql:postgresql"},
	"mysql":       {"oracle:mysql"},
	"php":         {"php:php"},
	"node":        {"nodejs:node.js"},
	"python":      {"python:python"},
	"go":          {"golang:go"},
	"wget":        {"gnu:wget"},
	"libssh2":     {"libssh2:libssh2"},
	"libssh":      {"libssh:libssh"},
	"xz":          {"tukaani:xz"},
	"libpng":      {"libpng:libpng"},
	"libtiff":     {"libtiff:libtiff"},
	"imagemagick": {"imagemagick:imagemagick"},
	"ffmpeg":      {"ffmpeg:ffmpeg"},
	"gnupg":       {"gnupg:gnupg"},
	"gnutls":      {"gnu:gnutls"},
	"nghttp2":     {"nghttp2:nghttp2"},
	"krb5":        {"mit:kerberos_5"},
	"pcre2":       {"pcre:pcre2"},
	"tor":         {"torproject:tor"},
	"unbound":     {"nlnetlabs:unbound"},
	"nmap":        {"nmap:nmap"},
	"ghostscript": {"artifex:ghostscript"},
	"lua":         {"lua:lua"},
	"c-ares":      {"c-ares:c-ares", "c-ares_project:c-ares"},
	"jq":          {"jqlang:jq"},
	"tcpdump":     {"tcpdump:tcpdump"},
	"libpcap":     {"tcpdump:libpcap"},
	"nss":         {"mozilla:nss"},
	"libarchive":  {"libarchive:libarchive"},
	"libgcrypt":   {"gnupg:libgcrypt"},
	"libde265":    {"struktur:libde265"},
	"libheif":     {"struktur:libheif"},
	"webp":        {"webmproject:libwebp"},
	"freetype":    {"freetype:freetype"},
	"glib":        {"gnome:glib"},
	"libidn2":     {"gnu:libidn2"},
	"libevent":    {"libevent_project:libevent"},
	"libuv":       {"libuv:libuv"},
	"zlib":        {"zlib:zlib"},
	"expat":       {"libexpat_project:libexpat"},
	"libxml2":     {"xmlsoft:libxml2"},
	"git":         {"git-scm:git"},
	"bash":        {"gnu:bash"},
	"openssh":     {"openbsd:openssh"},
	"unixodbc":    {"unixodbc:unixodbc"},
	"tmux":        {"tmux_project:tmux"},
	// each product below lists the formula's own source repository (the top-level url, homepage or head of its
	// formula file) in SecurityContext's index: a join on the repository, not on the name
	"abseil":     {"abseil:common_libraries"},
	"brotli":     {"google:brotli"},
	"fmt":        {"fmt:fmt"},
	"fribidi":    {"gnu:fribidi"},
	"gd":         {"libgd:libgd"},
	"ghidra":     {"nsa:ghidra"},
	"graphite2":  {"sil:graphite2"},
	"harfbuzz":   {"harfbuzz_project:harfbuzz"},
	"icu4c":      {"icu-project:international_components_for_unicode", "unicode:international_components_for_unicode"},
	"jasper":     {"jasper_project:jasper"},
	"jbig2dec":   {"artifex:jbig2dec"},
	"jpeg-turbo": {"d.r.commander:libjpeg-turbo", "libjpeg-turbo:libjpeg-turbo"},
	"jpeg-xl":    {"libjxl_project:libjxl"},
	"leptonica":  {"leptonica:leptonica"},
	"libavif":    {"aomedia:libavif"},
	"libnghttp2": {"nghttp2:nghttp2"},
	"libngtcp2":  {"tatsuhiro-t:ngtcp2"},
	"libusb":     {"libusb:libusb"},
	"libvpx":     {"webmproject:libvpx"},
	"llama.cpp":  {"ggml:llama.cpp"},
	"lz4":        {"lz4_project:lz4"},
	"net-snmp":   {"net-snmp:net-snmp"},
	"nvm":        {"openjsf:node_version_manager"},
	"oniguruma":  {"oniguruma_project:oniguruma"},
	"openexr":    {"openexr:openexr"},
	"openjpeg":   {"uclouvain:openjpeg"},
	"p11-kit":    {"p11-kit_project:p11-kit"},
	"pnpm":       {"pnpm:pnpm"},
	"pyenv":      {"pyenv:pyenv"},
	"sdl2":       {"libsdl:simple_directmedia_layer"},
	"squashfs":   {"squashfs-tools_project:squashfs-tools", "squashfs_project:squashfs"},
	"tesseract":  {"tesseract-ocr:tesseract_ocr"},
	"tidy-html5": {"htacg:tidy"},
	"uv":         {"astral:uv"},
	"z3":         {"microsoft:z3"},
	"zstd":       {"facebook:zstandard"},
}

// homebrew reads the installed formulae (Cellar/<formula>/<version>). A formula is judged by its NVD product when
// brewProducts names one, and in any case by what it installs that has an exact identifier: Python and Node
// packages it carries, and its Go and Rust executables (linked onto PATH or not). The rest are not assessed;
// casks are applications and read from their bundles.
func (h *hostReader) homebrew() {
	var entries []found
	var notAssessed []Component
	formulae, byProduct, byContents := 0, 0, 0
	for _, cellar := range h.glob("opt/homebrew/Cellar", "usr/local/Cellar", "home/linuxbrew/.linuxbrew/Cellar") {
		if h.fs.mode != fsLive { // under a mounted root, the Cellar as resolved inside it: its kegs are walked
			if real, err := h.fs.real(cellar); err == nil {
				cellar = real
			}
		}
		names, _ := h.fs.readDir(cellar)
		for _, n := range names {
			// a link (Cellar/postgresql -> postgresql@14, python-certifi -> certifi) is an old name of a formula
			// read under its own
			if n.Type()&os.ModeSymlink != 0 {
				continue
			}
			versions, _ := h.fs.readDir(filepath.Join(cellar, n.Name()))
			for _, v := range versions {
				if !v.IsDir() || strings.HasPrefix(v.Name(), ".") {
					continue
				}
				formulae++
				keg := filepath.Join(cellar, n.Name(), v.Name())
				contents, read := h.kegContents(keg)
				entries = append(entries, contents...)
				in := h.kegPlace(keg)
				base, _, _ := strings.Cut(n.Name(), "@")
				if products, ok := brewProducts[base]; ok {
					// a keg with nothing runnable (python@3.9's leftover Python Launcher and man pages) is not the
					// product: its CVEs are not on this machine
					if !kegRunnable(h.fs, keg) {
						h.inv.DataOnly = append(h.inv.DataOnly, Component{Name: n.Name(), Version: v.Name(), Source: "homebrew",
							Reason: "no program or library in the keg: an upgrade's leftover"})
						continue
					}
					ver := brewVersion(h.fs, base, keg, brewRevision.ReplaceAllString(v.Name(), ""))
					for _, p := range products {
						entries = append(entries, found{productCPE(p, ver), in})
					}
					byProduct++
					continue
				}
				if read {
					byContents++
					continue
				}
				// a keg with nothing to run is data before it is looked up by repository
				if !hasExecutable(h.fs, keg) {
					h.inv.DataOnly = append(h.inv.DataOnly, Component{Name: n.Name(), Version: v.Name(), Source: "homebrew"})
					continue
				}
				if repo := formulaRepository(h.fs, keg, n.Name()); repo != "" && !brewSlices[base] {
					h.inv.Pending = append(h.inv.Pending, Pending{Name: n.Name(), Version: v.Name(), Source: "homebrew",
						Repository: repo, FoundIn: in})
					continue
				}
				notAssessed = append(notAssessed, Component{Name: n.Name(), Version: v.Name()})
			}
		}
	}
	detail := fmt.Sprintf("%s: %d by product, %d by their packages or binaries", count(formulae, "formula", "formulae"), byProduct, byContents)
	h.add("homebrew", detail, entries, notAssessed)
}

// kegContents is what one installed formula carries with an exact identifier; read is false when it carries
// nothing (its executables already read from PATH count).
func (h *hostReader) kegContents(keg string) (out []found, read bool) {
	in := h.kegPlace(keg)
	for _, d := range h.fs.glob(filepath.Join(keg, "lib/python3*/site-packages"), filepath.Join(keg, "libexec/lib/python3*/site-packages"),
		filepath.Join(keg, "libexec/venv/lib/python3*/site-packages"), filepath.Join(keg, "Frameworks/Python.framework/Versions/*/lib/python3*/site-packages")) {
		got, _ := h.pythonFound(d, in) // a leftover in a keg goes with the keg
		out = append(out, got...)
	}
	for _, d := range h.fs.glob(filepath.Join(keg, "lib/node_modules"), filepath.Join(keg, "libexec/lib/node_modules")) {
		if real, err := h.fs.real(d); err == nil && !h.dirSeen[real] {
			h.dirSeen[real] = true
			out = append(out, foundIn(in, nodePackagesIn(h.fs, d, 0))...)
		}
	}
	b := h.readBinaries(h.fs.glob(filepath.Join(keg, "bin"), filepath.Join(keg, "sbin"), filepath.Join(keg, "libexec/bin")))
	out = append(out, b.goEntries...)
	out = append(out, b.rustEntries...)
	return out, len(out) > 0 || b.judged > 0
}

// brewSlices are formulae that build one part of their source repository (a runtime library out of a compiler's
// repository, one tool out of a collection): the repository's product would judge code they do not install.
var brewSlices = map[string]bool{"libomp": true, "llvm": true, "docker-completion": true, "gnu-getopt": true}

var formulaSource = regexp.MustCompile(`(?m)^  (?:url|homepage|head)\s+"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/"#?]|$)`)

// formulaRepository is the source repository a keg's own formula file names (owner/name, lower-cased), from its
// top-level url, homepage or head line only: a resource or test block names other projects' files.
func formulaRepository(fs rootFS, keg, formula string) string {
	raw, err := fs.readFile(filepath.Join(keg, ".brew", formula+".rb"), fsread.MaxConfigFile)
	if err != nil {
		return ""
	}
	m := formulaSource.FindSubmatch(raw)
	if m == nil {
		return ""
	}
	return strings.ToLower(string(m[1]) + "/" + string(m[2]))
}

// source is the reader named name; nil when there is none.
func (inv *Inventory) source(name string) *Source {
	for i := range inv.Sources {
		if inv.Sources[i].Name == name {
			return &inv.Sources[i]
		}
	}
	return nil
}

// PendingRepositories are the source repositories ResolvePending needs products for, each once.
func (inv Inventory) PendingRepositories() []string {
	var out []string
	for _, p := range inv.Pending {
		if !slices.Contains(out, p.Repository) {
			out = append(out, p.Repository)
		}
	}
	return out
}

// ResolvePending settles every pending component: with products for its repository it is checked as each of
// them; without (no product lists the repository, or the API could not be asked) it is not assessed.
func (inv *Inventory) ResolvePending(products map[string][]string) {
	have := map[string]bool{}
	for _, e := range inv.Entries {
		have[e] = true
	}
	for _, p := range inv.Pending {
		src := inv.source(p.Source)
		if len(products[p.Repository]) == 0 {
			inv.NotAssessed = append(inv.NotAssessed, Component{Name: p.Name, Version: p.Version, Source: p.Source})
			if src != nil {
				src.NotAssessed++
			}
			continue
		}
		for _, vp := range products[p.Repository] {
			e := productCPE(vp, brewRevision.ReplaceAllString(p.Version, ""))
			if !have[e] {
				have[e] = true
				inv.Entries = append(inv.Entries, e)
				inv.EntrySource[e] = p.Source
				if src != nil {
					src.Sent++
				}
			}
			if !slices.Contains(inv.FoundIn[e], p.FoundIn) {
				inv.FoundIn[e] = append(inv.FoundIn[e], p.FoundIn)
			}
		}
	}
	inv.Pending = nil
}

// hasExecutable is whether anything under dir can run: a regular file with an execute bit, or a library.
// A keg without one (certificates, schemas, headers) is data: there is nothing in it to check.
func hasExecutable(fs rootFS, dir string) bool {
	dir, ok := fs.confined(dir)
	if !ok {
		return true // not read through: not called data
	}
	found := false
	walked := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if found {
			return filepath.SkipAll
		}
		if d.Type().IsRegular() {
			ext := filepath.Ext(path)
			if st, err := d.Info(); err == nil && (st.Mode()&0o111 != 0 || ext == ".dylib" || ext == ".so" || ext == ".a") {
				found = true
			}
		}
		return nil
	})
	// a keg that could not be read through is not called data: it stays "not checked"
	return found || walked != nil
}

// kegRunnable is whether a keg holds a program or a library where Homebrew puts them (bin, sbin, libexec, lib,
// Frameworks): an application or data at the keg's top (python@3.9's "Python Launcher 3.app", share/man) is not the
// formula's product. A keg that could not be read through counts as runnable.
func kegRunnable(fs rootFS, keg string) bool {
	for _, d := range []string{"bin", "sbin", "libexec", "lib", "Frameworks"} {
		_, err := fs.stat(filepath.Join(keg, d))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return true // could not be checked
		}
		if err == nil && hasExecutable(fs, filepath.Join(keg, d)) {
			return true
		}
	}
	return false
}

// brewVersions are formulae whose upstream (and NVD) numbers releases differently from the formula's version, with
// where the keg records upstream's: llama.cpp's formula is tagged 0.8.0, its CVEs name builds (b3561), and its
// CMake package config records the build number. Without that record the formula's version is sent.
var brewVersions = map[string]func(fs rootFS, keg string) string{
	"llama.cpp": func(fs rootFS, keg string) string {
		return cmakeBuild(fs, filepath.Join(keg, "lib/cmake/llama/llama-config.cmake"), "LLAMA_BUILD_NUMBER")
	},
}

// brewVersion is the version a formula's product is sent with: the keg's own record of upstream's when
// brewVersions has one, else the formula's.
func brewVersion(fs rootFS, base, keg, formulaVersion string) string {
	if read, ok := brewVersions[base]; ok {
		if v := read(fs, keg); v != "" {
			return v
		}
	}
	return formulaVersion
}

// cmakeBuild reads set(<variable> <n>) from a CMake file as the build bNNNN.
func cmakeBuild(fs rootFS, path, variable string) string {
	raw, err := fs.readFile(path, fsread.MaxConfigFile)
	if err != nil {
		return ""
	}
	m := regexp.MustCompile(`(?m)^\s*set\(\s*` + regexp.QuoteMeta(variable) + `\s+"?(\d+)"?\s*\)`).FindSubmatch(raw)
	if m == nil || string(m[1]) == "0" {
		return ""
	}
	return "b" + string(m[1])
}

var brewRevision = regexp.MustCompile(`_\d+$`)

func productCPE(vendorProduct, version string) string {
	vendor, product, _ := strings.Cut(vendorProduct, ":")
	return fmt.Sprintf("cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*", vendor, product, cpeEscape(version))
}

// cpeEscape quotes the characters CPE 2.3 formatted strings reserve.
func cpeEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\:*?!"#$%&'()+,/;<=>@[]^{|}~ `, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// appProducts names the NVD product of applications by bundle identifier, where the bundle's short version is
// the version NVD records. Each entry was checked against SecurityContext's product index; any other bundle is
// listed as not assessed.
var appProducts = map[string]string{
	"com.apple.Safari":          "apple:safari",
	"com.apple.dt.Xcode":        "apple:xcode",
	"com.google.Chrome":         "google:chrome",
	"org.mozilla.firefox":       "mozilla:firefox",
	"com.microsoft.VSCode":      "microsoft:visual_studio_code",
	"com.docker.docker":         "docker:desktop",
	"org.wireshark.Wireshark":   "wireshark:wireshark",
	"org.videolan.vlc":          "videolan:vlc_media_player",
	"com.teamviewer.TeamViewer": "teamviewer:teamviewer",
	"io.tailscale.ipn.macsys":   "tailscale:tailscale",
	"io.tailscale.ipn.macos":    "tailscale:tailscale",
	"com.1password.1password":   "1password:1password",
	"com.tdesktop.Telegram":     "telegram:telegram_desktop",
	"com.postmanlabs.mac":       "postman:postman",
}

// applications reads the bundles in /Applications and each user's ~/Applications.
func (h *hostReader) applications() {
	var entries []found
	var notAssessed []Component
	var bins binaryModules
	bundles := h.glob(append([]string{"Applications/*.app", "Applications/Utilities/*.app"}, h.inHomes("Applications/*.app")...)...)
	for _, b := range bundles {
		info := h.appInfo(filepath.Join(b, "Contents", "Info.plist"))
		h.bundles[b] = info
		id, ver := info["CFBundleIdentifier"], info["CFBundleShortVersionString"]
		if ver == "" {
			ver = info["CFBundleVersion"]
		}
		name := strings.TrimSuffix(filepath.Base(b), ".app")
		h.at(name+".app", b)
		if !strings.HasPrefix(id, "com.apple.") { // Apple's own carry no Go or Rust package list, and Xcode is vast
			h.bundleExecutables(b, &bins)
		}
		bundled := h.electronContents(b)
		if len(bundled) > 0 {
			h.fix(name+".app", Fix{Kind: "app", Target: name, Note: "update " + name})
			entries = append(entries, foundIn(name+".app", bundled)...)
		}
		if p, ok := appProducts[id]; ok && ver != "" {
			if id == "com.apple.Safari" {
				h.fix(name+".app", Fix{Kind: "macos", Note: "Software Update (softwareupdate --install --all)"})
			} else {
				h.fix(name+".app", Fix{Kind: "app", Target: name, Note: "update " + name})
			}
			entries = append(entries, found{productCPE(p, ver), name + ".app"})
			continue
		}
		if _, ai := aiApps[id]; ai || len(bundled) > 0 { // an AI application is aiTools' to report
			continue
		}
		if bundleRead(bins, name+".app") {
			continue // its executables were read
		}
		notAssessed = append(notAssessed, Component{Name: name, Version: ver})
	}
	h.add("applications", count(len(bundles), "bundle", "bundles"), entries, notAssessed)
	// system extensions (network filters, VPN tunnels) are bundles an application installs outside itself
	exts := h.glob("Library/SystemExtensions/*/*.systemextension")
	for _, b := range exts {
		h.bundleExecutables(b, &bins)
	}
	h.add("application binaries", fmt.Sprintf("%s in %s", count(bins.goBins+bins.rustBins, "Go or Rust executable", "Go or Rust executables"),
		count(len(bundles)+len(exts), "bundle", "bundles")), append(bins.goEntries, bins.rustEntries...), nil)
	if h.backups > 0 {
		h.inv.NotRead = append(h.inv.NotRead, count(h.backups, "backup copy of an executable (name.bak, -before-)", "backup copies of executables (name.bak, -before-)")+": not what runs")
	}
	h.inv.NotRead = append(h.inv.NotRead, "Apple's own applications' executables (updated with macOS)",
		"Homebrew casks' files outside an application bundle, unless linked onto PATH",
		"executables tools keep in ~/Library/Application Support and /Library/Application Support (staged updates among them)")
}

// bundleRead is whether some executable of a bundle was read at place.
func bundleRead(b binaryModules, place string) bool {
	for _, f := range append(b.goEntries, b.rustEntries...) {
		if f.in == place {
			return true
		}
	}
	return false
}

// bundleExecutableLimit bounds the executables read in one bundle, bundleEntryLimit the files looked at.
const (
	bundleExecutableLimit = 400
	bundleEntryLimit      = 100000
	bundleExecutableMin   = 256 << 10 // a Go or Rust program is larger; scripts and stubs are not read
)

// bundleExecutables reads the Go and Rust executables inside a bundle (Contents/MacOS, Resources/bin,
// Resources/cli-plugins, Helpers, nested applications, an Electron app's node_modules), by their Mach-O or ELF
// header, each counted at the bundle: Docker Desktop's CLI plugins and daemons, a VPN's tunnel, an editor's
// bundled esbuild.
func (h *hostReader) bundleExecutables(bundle string, b *binaryModules) {
	seen, read := 0, 0
	_ = filepath.WalkDir(bundle, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		seen++
		if seen > bundleEntryLimit || read >= bundleExecutableLimit {
			// the rest of the bundle is not looked at: said so
			limit := fmt.Sprintf("%d files", bundleEntryLimit)
			if read >= bundleExecutableLimit {
				limit = fmt.Sprintf("%d executables", bundleExecutableLimit)
			}
			h.inv.NotRead = append(h.inv.NotRead, h.machinePath(bundle)+": executables past the first "+limit+" in the bundle")
			return filepath.SkipAll
		}
		name := d.Name()
		if d.IsDir() {
			if name == "_CodeSignature" || strings.HasSuffix(name, ".lproj") || strings.HasSuffix(name, ".dSYM") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() < bundleExecutableMin || !executableMagic(path) {
			return nil
		}
		read++
		h.readExecutable(name, path, b, true)
		return nil
	})
}

// executableMagic is whether a file starts as a Mach-O (thin or universal) or ELF executable.
func executableMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	var head [4]byte
	_, rerr := io.ReadFull(f, head[:])
	if f.Close() != nil || rerr != nil {
		return false
	}
	switch binary.BigEndian.Uint32(head[:]) {
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0x7f454c46:
		return true
	}
	return false
}

// appInfo reads the string values of an Info.plist's top-level dictionary. Binary property lists are converted
// with plutil, which every macOS has; it reads the property list from its standard input, the bytes already read.
func (h *hostReader) appInfo(path string) map[string]string {
	raw, err := h.fs.readFile(path, fsread.MaxConfigFile)
	if err != nil {
		return nil
	}
	if bytes.HasPrefix(raw, []byte("bplist")) {
		if raw, err = runCappedInput(h.ctx, raw, fsread.MaxConfigFile, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "-"); err != nil {
			return nil
		}
	}
	return plistStrings(raw)
}

func plistStrings(raw []byte) map[string]string {
	out := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = false
	depth, key := 0, ""
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth != 3 { // plist > dict > key|value
				continue
			}
			var text string
			if t.Name.Local == "key" || t.Name.Local == "string" {
				if dec.DecodeElement(&text, &t) != nil {
					return out
				}
				depth--
			}
			switch t.Name.Local {
			case "key":
				key = text
			case "string":
				if key != "" {
					out[key] = strings.TrimSpace(text)
				}
				key = ""
			default:
				key = ""
			}
		case xml.EndElement:
			depth--
		}
	}
}

// MarkReachability marks a host scan's Go findings by what each binary links, from the advisories' function lists
// (res.GoFunctions). A row is reachable when a binary carrying the module version links a function its advisory
// names as affected, and not_reachable when none of those binaries links any function of the packages it names; it
// stays unmarked (unknown) without a list, or when a binary links the package but none of the functions by name
// (goFunctions.verdict). A binary is not_reachable only when every row of the item was answered and none is
// reachable: an item whose rows were cut (AdvisoryRowsTotal above the rows listed) or that lists none is unknown. Each item gets, per binary, reachable / not_reachable / unknown. Binaries are read one at
// a time: a large Go binary links tens of thousands of functions.
func (inv Inventory) MarkReachability(res *vulnx.StackResult) {
	type use struct {
		item int
		bin  Binary
	}
	byPath := map[string][]use{}
	for i, it := range res.Items {
		if it.Status != "affected" {
			continue
		}
		for _, b := range inv.GoBinaries[it.Input] {
			byPath[b.Path] = append(byPath[b.Path], use{i, b})
		}
	}
	rowState := map[int]map[int]string{} // item -> row -> the most reachable verdict over its binaries
	rank := map[string]int{"reachable": 0, "unknown": 1, "not_reachable": 2}
	for path, uses := range byPath {
		fns, err := goFunctionTable(path)
		for _, u := range uses {
			it := &res.Items[u.item]
			if it.Reachability == nil {
				it.Reachability = &vulnx.ItemReachability{}
			}
			if rowState[u.item] == nil {
				rowState[u.item] = map[int]string{}
			}
			// the binary's verdict: the most reachable of its rows; rows the answer left out may name a function
			// it links, so without every row it is never not_reachable
			state := "not_reachable"
			if len(it.AdvisoryRows) == 0 || it.AdvisoryRowsTotal > len(it.AdvisoryRows) {
				state = "unknown"
			}
			for r, row := range it.AdvisoryRows {
				v := "unknown"
				if lists, ok := res.GoFunctions[it.Package][row.AdvisoryID]; ok && err == nil {
					v = fns.verdict(lists)
				}
				if prev, ok := rowState[u.item][r]; !ok || rank[v] < rank[prev] {
					rowState[u.item][r] = v
				}
				if rank[v] < rank[state] {
					state = v
				}
			}
			switch state {
			case "reachable":
				it.Reachability.Reachable = append(it.Reachability.Reachable, u.bin.Name)
			case "not_reachable":
				it.Reachability.NotReachable = append(it.Reachability.NotReachable, u.bin.Name)
			default:
				it.Reachability.Unknown = append(it.Reachability.Unknown, u.bin.Name)
			}
		}
	}
	for i, rows := range rowState {
		for r, v := range rows {
			if v != "unknown" {
				res.Items[i].AdvisoryRows[r].Reachability = v
			}
		}
	}
}

// goFunctions is a Go binary's function table: every function it links, as the advisories name them
// (path.Func, path.Type.Method), and the packages they are in.
type goFunctions struct{ funcs, packages map[string]bool }

var goTypeParams = regexp.MustCompile(`\[[^\]]*\]`)

// goFunctionTable reads a Go executable's pclntab (present in stripped binaries too: the runtime needs it).
func goFunctionTable(path string) (goFunctions, error) {
	tab, text, err := pclntab(path)
	if err != nil {
		return goFunctions{}, err
	}
	t, err := gosym.NewTable(nil, gosym.NewLineTable(tab, text))
	if err != nil {
		return goFunctions{}, err
	}
	out := goFunctions{funcs: map[string]bool{}, packages: map[string]bool{}}
	for _, f := range t.Funcs {
		out.add(f.Name)
	}
	return out, nil
}

// add records one symbol table name as advisories name functions: "net/http.(*Client).Do" as net/http.Client.Do,
// "pkg.Map[...].Get" as pkg.Map.Get, a closure ("pkg.F.func1") or method value ("pkg.T.M-fm") as its function.
// The linker escapes a dot in an import path's last element
// (gopkg.in/yaml%2ev3.Unmarshal), so the package ends at the first dot after the last slash of the escaped name and
// is unescaped after.
func (g goFunctions) add(symbol string) {
	name := strings.NewReplacer("(*", "", ")", "").Replace(goTypeParams.ReplaceAllString(symbol, ""))
	name = strings.TrimSuffix(name, "-fm")
	if i := strings.Index(name, ".func"); i > 0 {
		name = name[:i]
	}
	slash := strings.LastIndex(name, "/")
	if dot := strings.Index(name[slash+1:], "."); dot > 0 {
		g.packages[goUnescape(name[:slash+1+dot])] = true
	}
	g.funcs[goUnescape(name)] = true
}

// goUnescape undoes the linker's %xx escaping of an import path; a name that is not valid escaping is kept as is.
func goUnescape(name string) string {
	if !strings.Contains(name, "%") {
		return name
	}
	if u, err := url.PathUnescape(name); err == nil {
		return u
	}
	return name
}

// verdict is what the binary's function table says of an advisory's lists: reachable when it links a listed
// function (a package listed with no functions: any of it), not_reachable when it links no function of any listed
// package, and unknown when it links the package but none of the listed functions by name: a function the compiler
// inlined at every call has no entry of its own, so its absence proves nothing (strings.Contains is in no table).
func (g goFunctions) verdict(lists []vulnx.AffectedPackage) string {
	linkedPackage := false
	for _, l := range lists {
		if !g.packages[l.Package] {
			continue
		}
		if len(l.Functions) == 0 {
			return "reachable"
		}
		linkedPackage = true
		for _, f := range l.Functions {
			if g.funcs[l.Package+"."+f] {
				return "reachable"
			}
		}
	}
	if linkedPackage {
		return "unknown"
	}
	return "not_reachable"
}

// pclntab returns a Go executable's pclntab section and the address of its text section (ELF, Mach-O, universal).
func pclntab(path string) (tab []byte, text uint64, err error) {
	if f, openErr := elf.Open(path); openErr == nil {
		s, t := f.Section(".gopclntab"), f.Section(".text")
		if s == nil || t == nil {
			return nil, 0, errors.Join(fmt.Errorf("%s: no Go function table", path), f.Close())
		}
		tab, err = s.Data()
		return tab, t.Addr, errors.Join(err, f.Close())
	}
	if ff, openErr := macho.OpenFat(path); openErr == nil {
		if len(ff.Arches) == 0 {
			return nil, 0, errors.Join(fmt.Errorf("%s: an empty universal binary", path), ff.Close())
		}
		tab, text, err = machoPclntab(path, ff.Arches[0].File)
		return tab, text, errors.Join(err, ff.Close())
	}
	f, err := macho.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: not an ELF or Mach-O executable", path)
	}
	tab, text, err = machoPclntab(path, f)
	return tab, text, errors.Join(err, f.Close())
}

func machoPclntab(path string, mf *macho.File) ([]byte, uint64, error) {
	s, t := mf.Section("__gopclntab"), mf.Section("__text")
	if s == nil || t == nil {
		return nil, 0, fmt.Errorf("%s: no Go function table", path)
	}
	tab, err := s.Data()
	return tab, t.Addr, err
}

// sbomPlace is one place components were found in, as the SBOM names it for a reader of the report: where it is on
// disk and how it is updated. Home directories read ~.
type sbomPlace struct {
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	Kind     string `json:"kind,omitempty"`      // Fix.Kind
	Fix      string `json:"fix,omitempty"`       // the command to run, else what to do in words
	OwnerApp string `json:"owner_app,omitempty"` // the application the place is inside ("Docker")
	// KegLinked, on a Homebrew keg, is whether opt/<formula> points at it; false: an older keg (brew cleanup)
	KegLinked *bool `json:"keg_linked,omitempty"`
}

var (
	homeAnywhere = regexp.MustCompile(`/(Users|home)/[^/\s)]+|/var/root|/root\b`)
	userLabel    = regexp.MustCompile(`(^|[\s(])~[^/\s)]+`)
)

// maskHomes reads every home directory in a path, label or command as ~ (/Users/sam/go/bin, ~sam/.npm-global):
// what leaves the machine names no user.
func maskHomes(s string) string {
	return userLabel.ReplaceAllString(homeAnywhere.ReplaceAllString(s, "~"), "${1}~")
}

// fixLine is a place's update action as one line, homes masked.
func fixLine(f Fix) string {
	return maskHomes(f.Line())
}

// CycloneDX is the inventory as a CycloneDX 1.5 JSON SBOM: one component per entry, by its purl or CPE, with where
// it was found as properties, and each such place's disk location and update action on the document's subject. It
// is what --host checked, in a form other tools read and SecurityContext stores: homes read ~. An executable only
// the runtime snapshot read is named by its path (and the application it is inside), never as running: the
// snapshot itself and its source stay here.
//
// Properties SecurityContext reads:
//
//	component  vulnx:source       the reader that found it
//	           vulnx:found_in     each place it was found in (repeated)
//	           vulnx:owner_app    each application a place of it is inside, by the name it shows ("Docker")
//	           vulnx:keg_linked   for one found in Homebrew kegs: "false" when every such keg is an older one
//	                              an upgrade left behind (brew cleanup), else "true"
//	           vulnx:go_packages  for a Go module or the standard library: a JSON list of its import paths
//	                              compiled into the executables carrying this version (their union, from the
//	                              function name table); absent when some executable's table could not be read
//
// A folder scan's SBOM also carries, on every component, how its lockfiles depend on it (vulnx:scope,
// vulnx:manifest, vulnx:parent, vulnx:graph_note), the components that are not checked (vulnx:skipped), the native
// libraries its packages bundle (vulnx:native) and the container images it names, with the graph in
// "dependencies", and its metadata says what it does not cover (vulnx:not_read, vulnx:skipped_paths,
// vulnx:resolve_run): see sbomfolder.go.
//
//	host       vulnx:host_os      darwin, linux (a host scan's)
//	           vulnx:host_arch    arm64, amd64 (a host scan's; absent for a mounted root)
//	           vulnx:place        each place as JSON: name, path, kind, fix, owner_app, keg_linked
//	metadata   vulnx:not_read     each thing not read (repeated)
func (inv Inventory) CycloneDX(now time.Time) ([]byte, error) {
	raw, _, err := inv.SBOM(now, "")
	return raw, err
}

// SBOM is CycloneDX with the number of components it lists. name is a folder scan's metadata component name (the
// folder's base name; "folder" when empty); a host scan's is its OS.
func (inv Inventory) SBOM(now time.Time, name string) ([]byte, int, error) {
	type property = cdxProperty
	type component = cdxComponent
	components := make([]component, 0, len(inv.Entries))
	named := map[string]string{} // masked place name -> its label
	for _, e := range inv.Entries {
		c := component{Type: "library", BOMRef: e}
		if strings.HasPrefix(e, "cpe:2.3:") {
			f := strings.Split(e, ":")
			c.CPE, c.Type = e, "application"
			if len(f) > 5 {
				c.Name, c.Version = f[4], strings.ReplaceAll(f[5], `\`, "")
				if f[2] == "o" {
					c.Type = "operating-system"
				}
			}
		} else {
			// the namespace (a distribution, an npm scope, a Go module's path) is the group: deb, rpm and apk
			// names are the package's own
			c.PURL = e
			c.Group, c.Name, c.Version = purlParts(e)
		}
		if src := inv.EntrySource[e]; src != "" && src != runtimeInventorySource {
			c.Properties = append(c.Properties, property{"vulnx:source", src})
		}
		has := func(name, value string) bool {
			return slices.ContainsFunc(c.Properties, func(p property) bool { return p.Name == name && p.Value == value })
		}
		keg := ""
		for _, in := range inv.FoundIn[e] {
			masked := maskHomes(in)
			if !has("vulnx:found_in", masked) {
				c.Properties = append(c.Properties, property{"vulnx:found_in", masked})
			}
			if _, ok := named[masked]; !ok {
				named[masked] = in
			}
			if app := inv.OwnerApps[in]; app != "" && !has("vulnx:owner_app", app) {
				c.Properties = append(c.Properties, property{"vulnx:owner_app", app})
			}
			if linked, ok := inv.KegLinked[in]; ok && keg != "true" {
				keg = strconv.FormatBool(linked)
			}
		}
		if keg != "" { // false: found only in kegs an upgrade left behind
			c.Properties = append(c.Properties, property{"vulnx:keg_linked", keg})
		}
		if pkgs := inv.GoPackages[e]; len(pkgs) > 0 && !inv.goPackagesUnknown[e] {
			value, err := json.Marshal(pkgs)
			if err != nil {
				return nil, 0, err
			}
			c.Properties = append(c.Properties, property{"vulnx:go_packages", string(value)})
		}
		if inv.folder {
			c.Properties = append(c.Properties, inv.depProperties(e, inv.EntrySource[e])...)
		}
		components = append(components, c)
	}
	var dependencies []cdxDependency
	if inv.folder {
		components, dependencies = inv.folderComponents(components)
	}
	labels := make([]string, 0, len(named))
	for label := range named {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	// the graph's root keeps the bom-ref "host" for a folder too: readers take metadata.component's bom-ref as it
	subject := map[string]any{"type": "device", "bom-ref": "host", "name": inv.OS}
	if inv.folder {
		subject["type"], subject["name"] = "application", folderSubject(name)
	}
	var places []property
	for _, name := range labels {
		label := named[name]
		place := sbomPlace{Name: name, Path: maskHomes(inv.Paths[label]), OwnerApp: inv.OwnerApps[label]}
		if fix, ok := inv.Fixes[label]; ok {
			place.Kind, place.Fix = fix.Kind, fixLine(fix)
		}
		if linked, ok := inv.KegLinked[label]; ok {
			place.KegLinked = &linked
		}
		if place.Path == "" && place.Fix == "" {
			continue
		}
		value, err := json.Marshal(place)
		if err != nil {
			return nil, 0, err
		}
		places = append(places, property{"vulnx:place", string(value)})
	}
	var host []property
	if inv.HostOS != "" && !inv.folder { // the machine that ran a folder scan is no part of the folder
		host = append(host, property{"vulnx:host_os", inv.HostOS})
	}
	if inv.HostArch != "" && !inv.folder {
		host = append(host, property{"vulnx:host_arch", inv.HostArch})
	}
	if all := append(host, places...); len(all) > 0 {
		subject["properties"] = all
	}
	metadata := map[string]any{
		"timestamp": now.UTC().Format(time.RFC3339),
		"tools":     []map[string]string{{"name": "vulnx"}},
		"component": subject,
	}
	coverage, err := inv.coverageProperties(len(components))
	if err != nil {
		return nil, 0, err
	}
	if len(coverage) > 0 {
		metadata["properties"] = coverage
	}
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata":    metadata,
		"components":  components,
	}
	if len(dependencies) > 0 {
		doc["dependencies"] = dependencies
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	return raw, len(components), err
}

// electronContents is what an application built on the Electron framework carries with an exact identifier: the
// framework itself, as the npm package electron at the framework's version, and the npm packages in its bundle
// (the app.asar archive, its unpacked directory, or a plain app directory). nil for any other application. The
// browser engine inside the framework is not sent: the framework backports fixes, so its engine version says
// nothing exact.
func (h *hostReader) electronContents(bundle string) []string {
	info := h.appInfo(filepath.Join(bundle, "Contents/Frameworks/Electron Framework.framework/Resources/Info.plist"))
	version := info["CFBundleVersion"]
	if version == "" {
		return nil
	}
	out := []string{"pkg:npm/electron@" + purlVersion(version)}
	res := filepath.Join(bundle, "Contents/Resources")
	out = append(out, asarPackages(filepath.Join(res, "app.asar"))...)
	out = append(out, nodePackagesIn(h.fs, filepath.Join(res, "app.asar.unpacked/node_modules"), 0)...)
	return append(out, nodePackagesIn(h.fs, filepath.Join(res, "app/node_modules"), 0)...)
}

// asarPackages reads the npm packages inside an asar archive without unpacking it: the archive starts with a JSON
// index of its files (offset and size each), and the package.json of each package directory under node_modules
// (node_modules/<name>/package.json or node_modules/@scope/<name>/package.json) names one.
func asarPackages(path string) []string {
	f, err := fsread.Open(path)
	if err != nil {
		return nil
	}
	out := asarIndexPackages(f)
	if f.Close() != nil {
		return nil
	}
	return out
}

// asarIndexPackages reads an open asar archive's index and the package.json files it names.
func asarIndexPackages(f *os.File) []string {
	var head [16]byte
	if _, err := io.ReadFull(f, head[:]); err != nil {
		return nil
	}
	headerSize, jsonSize := binary.LittleEndian.Uint32(head[4:8]), binary.LittleEndian.Uint32(head[12:16])
	if jsonSize == 0 || jsonSize > 64<<20 || jsonSize > headerSize {
		return nil
	}
	raw := make([]byte, jsonSize)
	if _, err := io.ReadFull(f, raw); err != nil {
		return nil
	}
	type node struct {
		Files  map[string]*node `json:"files"`
		Offset string           `json:"offset"`
		Size   int64            `json:"size"`
	}
	var root node
	if json.Unmarshal(raw, &root) != nil {
		return nil
	}
	base := int64(8) + int64(headerSize)
	var out []string
	// dirs is the directory path below the archive's root: a package's own directory ends in node_modules/<name>
	// or node_modules/@scope/<name>; a package.json deeper in it (a fixture, a template) names no installed package
	var walk func(n *node, dirs []string)
	walk = func(n *node, dirs []string) {
		if n == nil || len(dirs) > 64 {
			return
		}
		for name, child := range n.Files {
			if child == nil {
				continue
			}
			if child.Files != nil {
				walk(child, append(dirs[:len(dirs):len(dirs)], name))
				continue
			}
			// a file packed in the archive (one kept beside it has no offset and is read from the unpacked directory)
			if !packageDir(dirs) || name != "package.json" || child.Offset == "" || child.Size <= 0 || child.Size > 1<<20 {
				continue
			}
			offset, err := strconv.ParseInt(child.Offset, 10, 64)
			if err != nil {
				continue
			}
			body := make([]byte, child.Size)
			if _, err := f.ReadAt(body, base+offset); err != nil {
				continue
			}
			var pj struct{ Name, Version string }
			if json.Unmarshal(body, &pj) == nil && pj.Name != "" && pj.Version != "" {
				out = append(out, npmPurl(pj.Name, pj.Version))
			}
		}
	}
	walk(&root, nil)
	sort.Strings(out)
	return out
}

// packageDir is whether a directory path ends in a package's own directory: node_modules/<name> or
// node_modules/@scope/<name>.
func packageDir(dirs []string) bool {
	n := len(dirs)
	switch {
	case n >= 2 && dirs[n-2] == "node_modules" && !strings.HasPrefix(dirs[n-1], "@"):
		return true
	case n >= 3 && dirs[n-3] == "node_modules" && strings.HasPrefix(dirs[n-2], "@"):
		return true
	}
	return false
}

// purlVersion is a version as a purl carries it: percent-encoded, '+' included (%2B), as purl-spec writes it. A
// bare '+' reads as a space to a form decoder, so "1.2+dfsg" and "v2.0.0+incompatible" are sent as 1.2%2Bdfsg and
// v2.0.0%2Bincompatible.
func purlVersion(v string) string {
	return strings.ReplaceAll(url.PathEscape(v), "+", "%2B")
}

func npmPurl(name, version string) string {
	if strings.HasPrefix(name, "@") {
		name = "%40" + strings.TrimPrefix(name, "@")
	}
	return fmt.Sprintf("pkg:npm/%s@%s", name, purlVersion(version))
}

// DropUnknownProducts takes out of a checked result the products SecurityContext does not know (an item it marks
// seen: none). Such a product reads clean only because no rule names it: it was not checked, and is listed so.
func (inv *Inventory) DropUnknownProducts(res *vulnx.StackResult) {
	unknown := map[string]bool{}
	kept := res.Items[:0]
	for _, it := range res.Items {
		if it.Seen != "none" || it.Status != "clean" || !strings.HasPrefix(it.Input, "cpe:") {
			kept = append(kept, it)
			continue
		}
		unknown[it.Input] = true
		src := inv.EntrySource[it.Input]
		name := strings.TrimPrefix(it.Package, "cpe/")
		if in := inv.FoundIn[it.Input]; len(in) > 0 {
			name = in[0]
		}
		inv.NotAssessed = append(inv.NotAssessed, Component{Name: name, Version: it.Version, Source: src,
			Reason: "its product (" + strings.TrimPrefix(it.Package, "cpe/") + ") is not in the index"})
		if s := inv.source(src); s != nil {
			s.Sent--
			s.NotAssessed++
		}
		res.Summary.Unseen--
		res.Summary.Packages--
		res.Total--
	}
	res.Items = kept
	if len(unknown) == 0 {
		return
	}
	entries := inv.Entries[:0]
	for _, e := range inv.Entries {
		if !unknown[e] {
			entries = append(entries, e)
		}
	}
	inv.Entries = entries
}

var (
	rangeVersion    = regexp.MustCompile(`\d[0-9A-Za-z.+-]*`)
	calendarVersion = regexp.MustCompile(`^(19|20)\d\d\.\d{1,2}(\.|-|$)`)
)

// DropOtherSchemes removes, from a product's rows, the advisories whose every range bound is a date (2025.09.17)
// where the installed version is not: one product can cover two programs numbered differently (an editor at 3.29
// and its command-line agent at 2025.09.17), and a date bound compared with 3.29 reads affected whatever it says.
// An item left with no row is clean.
func DropOtherSchemes(res *vulnx.StackResult) {
	for i := range res.Items {
		it := &res.Items[i]
		if !strings.HasPrefix(it.Input, "cpe:") || it.Status != "affected" || calendarVersion.MatchString(it.Version) {
			continue
		}
		kept := it.AdvisoryRows[:0]
		for _, row := range it.AdvisoryRows {
			bounds := rangeVersion.FindAllString(strings.Join(row.Ranges, " "), -1)
			other := len(bounds) > 0
			for _, b := range bounds {
				other = other && calendarVersion.MatchString(b)
			}
			if !other {
				kept = append(kept, row)
			}
		}
		dropped := len(it.AdvisoryRows) - len(kept)
		if dropped == 0 {
			continue
		}
		it.AdvisoryRows = kept
		it.Advisories -= dropped
		it.AdvisoryRowsTotal = max(it.AdvisoryRowsTotal-dropped, 0)
		it.WorstSeverity = ""
		for _, row := range kept {
			if it.WorstSeverity == "" || vulnx.WorseSeverity(row.Severity, it.WorstSeverity) {
				it.WorstSeverity = row.Severity
			}
		}
		if len(kept) == 0 && it.Advisories <= 0 {
			it.Status, it.Advisories, it.FixedVersion, it.KnownExploited = "clean", 0, "", nil
			res.Summary.Affected--
			res.Summary.Clean++
		}
	}
}
