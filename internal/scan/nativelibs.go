package scan

// Native libraries a folder's packages bundle, read for its SBOM: the libraries an npm package ships prebuilt
// (sharp's libvips and everything compiled into it, listed in its versions.json) and the shared libraries inside
// installed Python distributions and vendored wheels (Pillow's libwebp, libjpeg-turbo, libpng). A library is named
// as SecurityContext's library index names it; its version comes from the package's own metadata, a version string
// compiled into it, or, for libraries whose file name carries the release, the file name. Nothing is guessed: a
// library with none of these has no version.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// NativeLib is a native library bundled inside a package in a folder.
type NativeLib struct {
	Name    string // as SecurityContext's library index names it: libwebp, jpeg, Little-CMS, libvips
	Version string // "" when nothing in the package gives it
	Parent  string // the purl of the package carrying it; "" when no package claims the file
	Path    string // where, relative to the folder; a file inside a wheel as wheel!file
	How     string // how the version was read: versions.json, a version string, the file name
	Reason  string // why it has no checkable version, when it has none
}

// Bounds on reading bundled libraries.
const (
	maxNativeEntries = 200_000  // files and directories visited inside one package tree
	maxNativeDepth   = 24       // directories below the tree's root
	maxNativeFiles   = 2_000    // libraries read per folder
	maxNativeSize    = 96 << 20 // a library read for its version string, inside a wheel too
)

// Budgets on the bytes read from bundled libraries, on disk or inflated from wheels: a folder whose libraries (or a
// wheel whose entries) hold more is read up to the budget, and the rest is a Not read line. Variables for tests.
var (
	maxNativeBytes int64 = 512 << 20 // per folder scan
	maxWheelBytes  int64 = 256 << 20 // inflated from one wheel
)

// nativeAllowed charges n bytes to the folder's library budget; false, with one Not read line naming what it
// stopped at, once the budget or the count of libraries read is spent.
func (w *folderWalk) nativeAllowed(n int64, where string) bool {
	if w.nativeSpent {
		return false
	}
	var why string
	switch {
	case w.nativeRead >= maxNativeFiles:
		why = fmt.Sprintf("more than the %d bundled libraries a folder scan reads", maxNativeFiles)
	case n > maxNativeBytes-w.nativeBytes:
		why = fmt.Sprintf("more than the %d MiB of bundled libraries a folder scan reads", maxNativeBytes>>20)
	default:
		w.nativeRead++
		w.nativeBytes += n
		return true
	}
	w.nativeSpent = true
	w.notRead(where+" and the bundled libraries after it", errors.New(why))
	return false
}

// validUTF8 replaces what is not UTF-8 in a name, a version or a path: JSON output would turn each invalid byte
// into U+FFFD, so two names differing only there would become the same bom-ref.
func validUTF8(s string) string {
	return strings.ToValidUTF8(s, string(unicode.ReplacementChar))
}

// libRule says how a library is named and its version read.
type libRule struct {
	name     string
	pattern  *regexp.Regexp // a version string the library compiles in, its version the first group
	bare     bool           // its version is a bare string constant ("8.5.0"): taken when it is the only one
	fromFile bool           // its file name carries the release (libz.so.1.3.1, libopenjp2.2.5.2.dylib)
}

var (
	jpegVersion = regexp.MustCompile(`libjpeg-turbo version (\d+\.\d+\.\d+)`)
	pngVersion  = regexp.MustCompile(`libpng version (\d+\.\d+\.\d+)`)
	tiffVersion = regexp.MustCompile(`LIBTIFF, Version (\d+\.\d+\.\d+)`)
	zlibVersion = regexp.MustCompile(`(?:deflate|inflate) (\d+\.\d+(?:\.\d+)*) Copyright`)
	sslVersion  = regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]?) `)
	xmlVersion  = regexp.MustCompile(`expat_(\d+\.\d+\.\d+)`)
	curlVersion = regexp.MustCompile(`libcurl/(\d+\.\d+\.\d+)`)
	archVersion = regexp.MustCompile(`libarchive (\d+\.\d+\.\d+)`)
	bareVersion = regexp.MustCompile(`\x00(\d+\.\d+\.\d+)`) // and a NUL after it (bareVersionIn)
)

// libRules are the libraries read, by the file name's stem: lib, the version, a wheel's hash and the extension
// dropped (libwebp-50d90bab.so.7.1.9 is webp).
var libRules = map[string]libRule{
	"jpeg":         {name: "jpeg", pattern: jpegVersion},
	"turbojpeg":    {name: "jpeg", pattern: jpegVersion},
	"png":          {name: "libpng", pattern: pngVersion},
	"png16":        {name: "libpng", pattern: pngVersion},
	"tiff":         {name: "libtiff", pattern: tiffVersion},
	"z":            {name: "zlib", pattern: zlibVersion, fromFile: true},
	"zlib":         {name: "zlib", pattern: zlibVersion},
	"freetype":     {name: "freetype"},
	"harfbuzz":     {name: "harfbuzz", bare: true},
	"lcms2":        {name: "Little-CMS"},
	"openjp2":      {name: "openjpeg", bare: true, fromFile: true},
	"lzma":         {name: "xz", bare: true, fromFile: true},
	"brotlicommon": {name: "brotli", fromFile: true},
	"brotlidec":    {name: "brotli", fromFile: true},
	"brotlienc":    {name: "brotli", fromFile: true},
	"webp":         {name: "libwebp"},
	"webpmux":      {name: "libwebp"},
	"webpdemux":    {name: "libwebp"},
	"sharpyuv":     {name: "libwebp"},
	"xml2":         {name: "libxml2"},
	"xslt":         {name: "libxslt"},
	"expat":        {name: "libexpat", pattern: xmlVersion},
	"vips":         {name: "libvips"},
	"vips-cpp":     {name: "libvips", fromFile: true},
	"heif":         {name: "libheif"},
	"de265":        {name: "libde265"},
	"aom":          {name: "libaom"},
	"avif":         {name: "libavif"},
	"ssl":          {name: "openssl", pattern: sslVersion},
	"crypto":       {name: "openssl", pattern: sslVersion},
	"sqlite3":      {name: "sqlite", bare: true},
	"zstd":         {name: "zstd", bare: true},
	"ffi":          {name: "libffi"},
	"archive":      {name: "libarchive", pattern: archVersion},
	"yaml":         {name: "libyaml", bare: true},
	"curl":         {name: "libcurl", pattern: curlVersion},
	"ssh2":         {name: "libssh2"},
	"sodium":       {name: "libsodium"},
	"git2":         {name: "libgit2"},
	"exif":         {name: "libexif"},
	"imagequant":   {name: "libimagequant"},
	"spng":         {name: "spng"},
	"gif":          {name: "gif"},
	"glib-2.0":     {name: "glib"},
	"cairo":        {name: "cairo"},
	"pixman-1":     {name: "pixman"},
	"fontconfig":   {name: "fontconfig"},
	"fribidi":      {name: "fribidi"},
	"rsvg-2":       {name: "librsvg"},
	"pango-1.0":    {name: "pango"},
	"hdf5":         {name: "hdf5"},
	"gdal":         {name: "gdal"},
	"protobuf":     {name: "protobuf"},
}

// sharpLibs names what sharp's versions.json lists as SecurityContext's library index does.
var sharpLibs = map[string]string{"aom": "libaom", "archive": "libarchive", "cgif": "cgif", "de265": "libde265", "exif": "libexif",
	"expat": "libexpat", "ffi": "libffi", "heif": "libheif", "imagequant": "libimagequant", "jpeg": "jpeg", "lcms": "Little-CMS",
	"png": "libpng", "rsvg": "librsvg", "tiff": "libtiff", "uhdr": "libultrahdr", "vips": "libvips", "webp": "libwebp",
	"xml": "libxml2", "xml2": "libxml2"}

var (
	trailingVersion = regexp.MustCompile(`^(.*?)((?:\.\d+)+)$`)
	wheelHash       = regexp.MustCompile(`-[0-9a-f]{8}$`)
	windowsMajor    = regexp.MustCompile(`^(.*?)-?\d+$`)
	releaseVersion  = regexp.MustCompile(`^\d+(\.\d+)+[A-Za-z0-9.+-]*$`)
)

// libFile reads a shared library's file name: the rule for it and the version the name carries (x.y.z or longer
// only: a soname's 7 or 6.0 is not a release). ok is false for any other file.
func libFile(name string) (rule libRule, fileVersion string, ok bool) {
	n := strings.ToLower(name)
	var stem, tail string
	switch {
	case strings.HasSuffix(n, ".dylib"), strings.HasSuffix(n, ".dll"):
		stem = strings.TrimSuffix(strings.TrimSuffix(n, ".dylib"), ".dll")
	case strings.HasSuffix(n, ".so") || strings.Contains(n, ".so."):
		i := strings.LastIndex(n, ".so")
		stem, tail = n[:i], strings.TrimPrefix(n[i+3:], ".")
		if tail != "" && trailingVersion.FindString("."+tail) == "" {
			return libRule{}, "", false
		}
	default:
		return libRule{}, "", false
	}
	if m := trailingVersion.FindStringSubmatch(stem); m != nil {
		stem, tail = m[1], strings.TrimPrefix(m[2], ".")
	}
	stem = strings.TrimPrefix(wheelHash.ReplaceAllString(stem, ""), "lib")
	rule, ok = libRules[stem]
	if !ok {
		if m := windowsMajor.FindStringSubmatch(stem); m != nil { // libwebp-7.dll, zlib1.dll
			rule, ok = libRules[m[1]]
		}
	}
	if strings.Count(tail, ".") >= 2 {
		fileVersion = tail
	}
	return rule, fileVersion, ok
}

// libVersion reads a library's version from its bytes, then its file name; how says which.
func libVersion(rule libRule, data []byte, fileVersion string) (version, how string) {
	if rule.pattern != nil {
		if m := rule.pattern.FindSubmatch(data); m != nil {
			return string(m[1]), "version string"
		}
	}
	if rule.bare {
		if v := bareVersionIn(data); v != "" {
			return v, "version string"
		}
	}
	if rule.fromFile && fileVersion != "" {
		return fileVersion, "file name"
	}
	return "", ""
}

// bareVersionIn is the one NUL-delimited x.y.z string in data; "" when there is none or more than one. The search
// resumes at each match's closing NUL, the next string's opening one, and stops at a second version.
func bareVersionIn(data []byte) string {
	found := ""
	for off := 0; off < len(data); {
		m := bareVersion.FindSubmatchIndex(data[off:])
		if m == nil {
			break
		}
		end := off + m[1]
		if end < len(data) && data[end] == 0 {
			switch v := string(data[off+m[2] : end]); {
			case found == "":
				found = v
			case v != found:
				return ""
			}
		}
		off = end
	}
	return found
}

// nativeLib records a library, once per parent and version: a file without a version (libwebpmux beside libwebp,
// libvips-cpp.so.42 beside sharp's versions.json) adds nothing to one with, and one with a version replaces it.
func (w *folderWalk) nativeLib(l NativeLib) {
	l.Name, l.Version, l.Parent, l.Path = validUTF8(l.Name), validUTF8(l.Version), validUTF8(l.Parent), validUTF8(l.Path)
	if l.Version == "" && l.Reason == "" {
		l.Reason = "no version found in the library or its package"
	} else if l.Version != "" && !releaseVersion.MatchString(l.Version) {
		l.Reason = "a commit or build name, not a release version"
	}
	for i := range w.h.inv.Bundled {
		b := &w.h.inv.Bundled[i]
		switch {
		case b.Name != l.Name || b.Parent != l.Parent:
		case b.Version == l.Version && l.How == "versions.json": // the package's own list says more than a file name
			*b = l
			return
		case b.Version == l.Version || l.Version == "":
			return
		case b.Version == "":
			*b = l
			return
		}
	}
	w.h.inv.Bundled = append(w.h.inv.Bundled, l)
}

// readLib reads one shared library file found in a package tree.
func (w *folderWalk) readLib(file, parent string) {
	rule, fileVersion, ok := libFile(filepath.Base(file))
	if !ok {
		return
	}
	info, err := os.Lstat(file)
	if err != nil {
		w.notRead(w.rel(file), err)
		return
	}
	if info.Size() > maxNativeSize {
		w.notRead(w.rel(file), fmt.Errorf("larger than %d MiB", maxNativeSize>>20))
		return
	}
	if !w.nativeAllowed(info.Size(), w.rel(file)) {
		return
	}
	data, err := fsread.ReadFile(file, maxNativeSize)
	if err != nil {
		w.notRead(w.rel(file), err)
		return
	}
	version, how := libVersion(rule, data, fileVersion)
	w.nativeLib(NativeLib{Name: rule.name, Version: version, Parent: parent, Path: w.rel(file), How: how})
}

// nativeTree walks a package tree (node_modules, site-packages) for the libraries its packages bundle; parentOf is
// the purl of the package a file belongs to. Links are not followed, so pnpm's store is read once, where it is.
func (w *folderWalk) nativeTree(root string, parentOf func(file string) string) {
	visited := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if skip, ret := w.nativeEntry(root, p, d, err, &visited); skip {
			return ret
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if d.Name() == "versions.json" {
			w.sharpVersions(p, parentOf(p))
			return nil
		}
		w.readLib(p, parentOf(p))
		return nil
	})
	if err != nil {
		w.notRead(w.rel(root), err)
	}
}

var errTooMany = errors.New("more files than a bundled-library read visits")

// nativeEntry is what a package tree's walk does with p before reading it, skip set when it goes no further: what
// cannot be read, or lies deeper than maxNativeDepth, is a Not read line (the tree's root failing is the walk's
// error), and a directory is entered.
func (w *folderWalk) nativeEntry(root, p string, d fs.DirEntry, err error, visited *int) (skip bool, ret error) {
	if err != nil {
		if p == root {
			return true, err
		}
		w.notRead(w.rel(p), err)
		if d != nil && d.IsDir() {
			return true, fs.SkipDir
		}
		return true, nil
	}
	if *visited++; *visited > maxNativeEntries {
		w.notRead(w.rel(root), errTooMany)
		return true, fs.SkipAll
	}
	if !d.IsDir() {
		return false, nil
	}
	if rel, _ := filepath.Rel(root, p); strings.Count(filepath.ToSlash(rel), "/") >= maxNativeDepth {
		w.notRead(w.rel(p), fmt.Errorf("deeper than %d directories", maxNativeDepth))
		return true, fs.SkipDir
	}
	return true, nil
}

// sharpVersions reads sharp's versions.json: the version of every library compiled into its prebuilt libvips, in
// @img/sharp-libvips-<platform> (sharp 0.33 and later) or sharp/vendor/<version>/<platform> before.
func (w *folderWalk) sharpVersions(file, parent string) {
	slashed := filepath.ToSlash(file)
	if !strings.Contains(slashed, "/sharp-libvips") && !strings.Contains(slashed, "/sharp/vendor/") {
		return
	}
	raw, err := fsread.ReadFile(file, fsread.MaxConfigFile)
	if err != nil {
		w.notRead(w.rel(file), err)
		return
	}
	var versions map[string]string
	if json.Unmarshal(raw, &versions) != nil {
		return
	}
	dropped := 0
	for _, key := range sortedKeys(versions) {
		name, ok := sharpLibs[key]
		if !ok && sharpOther[key] {
			name, ok = key, true
		}
		if !ok || !sharpVersion.MatchString(versions[key]) {
			dropped++
			continue
		}
		w.nativeLib(NativeLib{Name: name, Version: versions[key], Parent: parent, Path: w.rel(file), How: "versions.json"})
	}
	if dropped > 0 {
		w.notRead(w.rel(file), fmt.Errorf("%s naming no library sharp bundles, or no version", count(dropped, "entry", "entries")))
	}
}

// sharpOther are the other libraries sharp-libvips builds list in versions.json, named as the key.
var sharpOther = map[string]bool{"cairo": true, "croco": true, "fftw": true, "fontconfig": true, "freetype": true,
	"fribidi": true, "gdkpixbuf": true, "gif": true, "glib": true, "gsf": true, "harfbuzz": true, "highway": true,
	"lzma": true, "mozjpeg": true, "orc": true, "pango": true, "pixman": true, "proxy-libintl": true, "spng": true,
	"svg": true, "x265": true, "zlib": true, "zlib-ng": true}

// sharpVersion is a version or commit in versions.json: anything else (empty, a control character, a path) is not.
var sharpVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)

// npmOwner is the purl of the npm package a file in node_modules belongs to: the nearest package.json above it,
// its tree's root not passed.
func npmOwner(root string) func(file string) string {
	cache := map[string]string{}
	return func(file string) string {
		var walked []string
		owner := ""
		for dir := filepath.Dir(file); len(dir) >= len(root); dir = filepath.Dir(dir) {
			if v, ok := cache[dir]; ok {
				owner = v
				break
			}
			walked = append(walked, dir)
			if raw, err := fsread.ReadFile(filepath.Join(dir, "package.json"), fsread.MaxConfigFile); err == nil {
				var pj struct{ Name, Version string }
				if json.Unmarshal(raw, &pj) == nil && pj.Name != "" && pj.Version != "" {
					owner = npmPurl(pj.Name, pj.Version)
					break
				}
			}
			if dir == root || filepath.Dir(dir) == dir {
				break
			}
		}
		for _, d := range walked {
			cache[d] = owner
		}
		return owner
	}
}

// pythonOwner is the purl of the distribution a file in site-packages belongs to: the one whose RECORD lists it.
// A RECORD or METADATA that a link leads out of top (the folder) is not read.
func pythonOwner(root, top string) func(file string) string {
	owners := map[string]string{} // path relative to site-packages, slashed -> purl
	records, _ := filepath.Glob(filepath.Join(root, "*.dist-info", "RECORD"))
	for _, record := range records {
		metadata := filepath.Join(filepath.Dir(record), "METADATA")
		if !within(top, record) || !within(top, metadata) {
			continue
		}
		name, version := pythonMetadata(metadata)
		raw, err := fsread.ReadFile(record, fsread.MaxPackageDB)
		if err != nil || name == "" || version == "" {
			continue
		}
		purl := pypiPurl(name, version)
		for _, line := range strings.Split(string(raw), "\n") {
			if p, _, ok := strings.Cut(line, ","); ok && p != "" {
				owners[path.Clean(strings.Trim(p, `"`))] = purl
			}
		}
	}
	return func(file string) string {
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return ""
		}
		return owners[filepath.ToSlash(rel)]
	}
}

// wheelParent is the purl of the distribution a wheel's file name names: {name}-{version}-....whl.
func wheelParent(name string) string {
	parts := strings.Split(strings.TrimSuffix(name, filepath.Ext(name)), "-")
	if len(parts) < 5 {
		return ""
	}
	return pypiPurl(parts[0], parts[1])
}

// wheel reads the shared libraries inside a vendored wheel (.whl, a zip archive), within the wheel's and the folder's
// budgets.
func (w *folderWalk) wheel(file, rel string) {
	f, err := fsread.Open(file)
	if err != nil {
		w.notRead(rel, err)
		return
	}
	defer func() {
		if err := f.Close(); err != nil {
			w.notRead(rel, err)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		w.notRead(rel, err)
		return
	}
	if info.Size() > maxWheelSize {
		w.notRead(rel, fmt.Errorf("a wheel larger than %d MiB", maxWheelSize>>20))
		return
	}
	zr, err := openWheel(f, info.Size())
	if err != nil {
		w.notRead(rel, err)
		return
	}
	parent := wheelParent(filepath.Base(file))
	left := maxWheelBytes
	for _, e := range zr.entries {
		rule, fileVersion, ok := libFile(path.Base(e.name))
		if !ok {
			continue
		}
		where := rel + "!" + validUTF8(e.name)
		if e.usize > maxNativeSize {
			w.notRead(where, fmt.Errorf("larger than %d MiB", maxNativeSize>>20))
			continue
		}
		if int64(e.usize) > left {
			w.notRead(where+" and the libraries after it in the wheel",
				fmt.Errorf("more than the %d MiB read from one wheel", maxWheelBytes>>20))
			return
		}
		if !w.nativeAllowed(int64(e.usize), where) {
			return
		}
		left -= int64(e.usize)
		data, err := zr.read(e, maxNativeSize)
		if err != nil {
			w.notRead(where, err)
			continue
		}
		version, how := libVersion(rule, data, fileVersion)
		w.nativeLib(NativeLib{Name: rule.name, Version: version, Parent: parent, Path: where, How: how})
	}
}

// vendoredWheels reads the wheels under a vendor directory, which a folder walk does not enter.
func (w *folderWalk) vendoredWheels(root string) {
	visited := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if skip, ret := w.nativeEntry(root, p, d, err, &visited); skip {
			return ret
		}
		if wheelFile(d.Name(), d) {
			w.wheel(p, w.rel(p))
		}
		return nil
	})
	if err != nil {
		w.notRead(w.rel(root), err)
	}
}

// wheelFile is whether a file is a wheel worth opening: a regular, non-empty .whl file (one too large to read is
// opened to say so).
func wheelFile(name string, d fs.DirEntry) bool {
	if !strings.HasSuffix(strings.ToLower(name), ".whl") {
		return false
	}
	info, err := d.Info()
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}
