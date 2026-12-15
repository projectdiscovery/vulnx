package scan

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestLibFile reads shared library file names: the library they are, and the version the name carries when it
// is a release-shaped x.y.z (a soname's 7 or 62 is not).
func TestLibFile(t *testing.T) {
	for name, want := range map[string][2]string{ // library, file version; "" library: not a library read
		"libwebp-50d90bab.so.7.1.9":         {"libwebp", "7.1.9"},
		"libwebp.7.dylib":                   {"libwebp", ""},
		"libz.1.3.1.dylib":                  {"zlib", "1.3.1"},
		"libz.so.1":                         {"zlib", ""},
		"libjpeg.62.4.0.dylib":              {"jpeg", "62.4.0"},
		"libjpeg-77ae51ab.so.62.4.0":        {"jpeg", "62.4.0"},
		"libvips-cpp.8.18.7.dylib":          {"libvips", "8.18.7"},
		"libvips-cpp.so.42":                 {"libvips", ""},
		"libwebp-7.dll":                     {"libwebp", ""},
		"zlib1.dll":                         {"zlib", ""},
		"libopenjp2-2a0b1c2d.so.2.5.2":      {"openjpeg", "2.5.2"},
		"libssl.so.3":                       {"openssl", ""},
		"liblcms2.2.dylib":                  {"Little-CMS", ""},
		"_imaging.cpython-312-darwin.so":    {"", ""},
		"libunknown.so.1.2.3":               {"", ""},
		"notes.so.txt":                      {"", ""},
		"libpng16.16.dylib":                 {"libpng", ""},
		"libbrotlicommon.1.1.0.dylib":       {"brotli", "1.1.0"},
		"libharfbuzz-a69be65e.so.0.60850.0": {"harfbuzz", "0.60850.0"},
	} {
		rule, version, ok := libFile(name)
		if got := [2]string{rule.name, version}; ok != (want[0] != "") || ok && got != want {
			t.Errorf("%s: %v %q, want %q", name, ok, got, want)
		}
	}
}

// TestLibVersion reads a library's version from a version string it compiles in, from a bare version constant only
// when there is one, and from its file name only for a library whose file name carries its release.
func TestLibVersion(t *testing.T) {
	for _, c := range []struct {
		file, data, want, how string
	}{
		{"libjpeg.62.4.0.dylib", "\x00libjpeg-turbo version 3.0.3 (build 20240701)\x00", "3.0.3", "version string"},
		{"libjpeg.62.4.0.dylib", "nothing", "", ""}, // 62.4.0 is the soname, not libjpeg-turbo's release
		{"libtiff.6.dylib", "LIBTIFF, Version 4.6.0\n", "4.6.0", "version string"},
		{"libharfbuzz.0.dylib", "x\x008.5.0\x00y", "8.5.0", "version string"},
		{"libharfbuzz.0.dylib", "x\x008.5.0\x00y\x001.6.43\x00", "", ""},                           // two bare versions: neither is taken
		{"libharfbuzz.0.dylib", "x\x008.5.0\x001.6.43\x00", "", ""},                                // adjacent ones too
		{"libharfbuzz.0.dylib", "\x008.5.0\x008.5.0\x00y\x008.5.0\x00", "8.5.0", "version string"}, // one, repeated
		{"libharfbuzz.0.dylib", "\x008.5.0.1\x00", "", ""},                                         // not x.y.z
		{"libz.1.3.1.dylib", " deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly ", "1.3.1", "version string"},
		{"libz.1.3.1.dylib", "stripped", "1.3.1", "file name"},
		{"libopenjp2.2.5.2.dylib", "x\x002.5.2\x00", "2.5.2", "version string"},
		{"libwebp.7.dylib", "\x001.6.43\x00", "", ""}, // libwebp keeps no version string
		{"libssl.so.3", "OpenSSL 3.0.13 30 Jan 2024", "3.0.13", "version string"},
	} {
		rule, fileVersion, ok := libFile(c.file)
		if !ok {
			t.Fatalf("%s: not a library", c.file)
		}
		if v, how := libVersion(rule, []byte(c.data), fileVersion); v != c.want || how != c.how {
			t.Errorf("%s %q: %q (%s), want %q (%s)", c.file, c.data, v, how, c.want, c.how)
		}
	}
}

// writeWheel writes a wheel (a zip archive) holding files.
func writeWheel(t *testing.T, path string, files map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestFolderNativeLibs finds the native libraries a folder's packages bundle: sharp's libvips and what is compiled
// into it (its versions.json, in pnpm's store), Pillow's shared libraries in a virtual environment (owned by the
// distribution whose RECORD lists them), a library no distribution claims, and a vendored wheel's libraries.
func TestFolderNativeLibs(t *testing.T) {
	fakeHome(t)
	libvips := "node_modules/.pnpm/@img+sharp-libvips-linux-x64@1.0.4/node_modules/@img/sharp-libvips-linux-x64/"
	site := "venv/lib/python3.12/site-packages/"
	root := writeTree(t, map[string]string{
		libvips + "package.json":                           `{"name": "@img/sharp-libvips-linux-x64", "version": "1.0.4"}`,
		libvips + "versions.json":                          `{"vips": "8.15.3", "webp": "1.4.0", "mozjpeg": "0826579", "lcms": "2.16"}`,
		libvips + "lib/libvips-cpp.so.42":                  "\x7fELF no version here",
		"node_modules/other/package.json":                  `{"name": "other", "version": "1.0.0"}`,
		"node_modules/other/versions.json":                 `{"webp": "9.9.9"}`, // not sharp's: not read
		site + "pillow-10.4.0.dist-info/METADATA":          "Metadata-Version: 2.1\nName: pillow\nVersion: 10.4.0\n\n",
		site + "pillow-10.4.0.dist-info/RECORD":            "PIL/__init__.py,sha256=x,1\npillow.libs/libjpeg-77ae51ab.so.62.4.0,sha256=y,2\npillow.libs/libwebp-50d90bab.so.7.1.9,sha256=z,3\npillow.libs/libsharpyuv-898c0cb5.so.0.1.0,sha256=w,4\n",
		site + "pillow.libs/libjpeg-77ae51ab.so.62.4.0":    "\x7fELF ... libjpeg-turbo version 3.0.3 (build 20240508) ...",
		site + "pillow.libs/libwebp-50d90bab.so.7.1.9":     "\x7fELF",
		site + "pillow.libs/libsharpyuv-898c0cb5.so.0.1.0": "\x7fELF",
		site + "stray.libs/libz.so.1.3.1":                  "\x7fELF deflate 1.3.1 Copyright 1995-2024",
	})
	writeWheel(t, filepath.Join(root, "vendor/wheels/Pillow-10.3.0-cp312-cp312-manylinux_2_28_x86_64.whl"), map[string]string{
		"PIL/__init__.py": "", "pillow.libs/libpng16-abcdef12.so.16.43.0": "libpng version 1.6.43 - April 2024"})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sharp, pillow := "pkg:npm/%40img/sharp-libvips-linux-x64@1.0.4", "pkg:pypi/pillow@10.4.0"
	want := map[[2]string]NativeLib{ // parent, library
		{sharp, "libvips"}:    {Version: "8.15.3", How: "versions.json", Path: libvips + "versions.json"},
		{sharp, "libwebp"}:    {Version: "1.4.0", How: "versions.json", Path: libvips + "versions.json"},
		{sharp, "mozjpeg"}:    {Version: "0826579", How: "versions.json", Path: libvips + "versions.json", Reason: "a commit or build name, not a release version"},
		{sharp, "Little-CMS"}: {Version: "2.16", How: "versions.json", Path: libvips + "versions.json"},
		{pillow, "jpeg"}:      {Version: "3.0.3", How: "version string", Path: site + "pillow.libs/libjpeg-77ae51ab.so.62.4.0"},
		{pillow, "libwebp"}:   {Path: site + "pillow.libs/libsharpyuv-898c0cb5.so.0.1.0", Reason: "no version found in the library or its package"},
		{"", "zlib"}:          {Version: "1.3.1", How: "version string", Path: site + "stray.libs/libz.so.1.3.1"},
		{"pkg:pypi/pillow@10.3.0", "libpng"}: {Version: "1.6.43", How: "version string",
			Path: "vendor/wheels/Pillow-10.3.0-cp312-cp312-manylinux_2_28_x86_64.whl!pillow.libs/libpng16-abcdef12.so.16.43.0"},
	}
	for _, l := range inv.Bundled { // each expected library once
		w, ok := want[[2]string{l.Parent, l.Name}]
		w.Name, w.Parent = l.Name, l.Parent
		if !ok || l != w {
			t.Errorf("%+v\nwant %+v", l, w)
		}
		delete(want, [2]string{l.Parent, l.Name})
	}
	if len(want) > 0 {
		t.Errorf("missing %+v from %+v", want, inv.Bundled)
	}
}

// TestFolderSharpVersionsChecked: what sharp's versions.json lists is taken only for a library sharp bundles with a
// version-like value; anything else is one Not read line, not a library named "" or "evil\x00name".
func TestFolderSharpVersionsChecked(t *testing.T) {
	fakeHome(t)
	dir := "node_modules/@img/sharp-libvips-linux-x64/"
	root := writeTree(t, map[string]string{
		dir + "package.json":      `{"name": "@img/sharp-libvips-linux-x64", "version": "1.0.4"}`,
		dir + "lib/versions.json": `{"": "1.2.3", "vips": "8.15.3", "evil\u0000name": "1.0.0", "png": "1.6.43\nInjected", "webp": "../../../x", "aom": "", "zz": "1.0.0", "cairo": "1.18.0"}`,
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range inv.Bundled {
		got = append(got, l.Name+"@"+l.Version)
	}
	if slices.Sort(got); !slices.Equal(got, []string{"cairo@1.18.0", "libvips@8.15.3"}) {
		t.Errorf("bundled %q", got)
	}
	if why := folderNotRead(inv, dir+"lib/versions.json: 6 entries"); why == "" {
		t.Errorf("not read %q", inv.NotRead)
	}
}

// TestFolderNativeTreeNotRead: a package tree's directory that cannot be read, or lies deeper than a bundled-library
// read goes, is a Not read line, and the libraries beside it are still read.
func TestFolderNativeTreeNotRead(t *testing.T) {
	skipOnWindows(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	fakeHome(t)
	deep := "node_modules/x/" + strings.Repeat("d/", maxNativeDepth) + "libz.so.1.3.1"
	root := writeTree(t, map[string]string{
		"node_modules/x/package.json":         `{"name": "x", "version": "1.0.0"}`,
		"node_modules/x/lib/libz.so.1.3.1":    "deflate 1.3.1 Copyright",
		"node_modules/x/locked/libz.so.1.2.3": "deflate 1.2.3 Copyright",
		deep:                                  "deflate 1.2.13 Copyright",
	})
	locked := filepath.Join(root, "node_modules", "x", "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if folderNotRead(inv, "node_modules/x/locked: ") == "" {
		t.Errorf("no Not read line for the unreadable directory: %q", inv.NotRead)
	}
	if why := folderNotRead(inv, "node_modules/x/"+strings.Repeat("d/", maxNativeDepth-1)+"d: "); !strings.Contains(why, "deeper than") {
		t.Errorf("no Not read line for the directory past the depth read: %q", inv.NotRead)
	}
	if len(inv.Bundled) != 1 || inv.Bundled[0].Version != "1.3.1" {
		t.Errorf("bundled %+v", inv.Bundled)
	}
}
