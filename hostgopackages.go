package vulnx

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The packages compiled into a Go executable, per module: the evidence SecurityContext needs to tell an advisory
// whose vulnerable package is in a program from one whose package is not (a client binary linking only
// github.com/docker/docker/client is not exposed to a flaw in github.com/docker/docker/daemon). They come from the
// function name table in the pclntab section, which the runtime needs and so survives stripping. That table also
// names every inlined function, so a package whose code was all inlined into its callers is still listed: the list
// errs towards naming a package, never towards leaving one out. Only import paths are read, at package level;
// function names are not sent.

// maxPclntab bounds the function table read from one executable (Docker's largest plugins hold about 40 MiB).
const maxPclntab = 256 << 20

// goPackageNames reads the import paths a Go executable's function table names.
func goPackageNames(r io.ReaderAt) (map[string]bool, error) {
	tab, text, err := pclntabFrom(r)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	names, err := funcNames(tab)
	if err != nil {
		// a table layout this reader does not know: the standard library's reader, which lists functions with
		// a body of their own (an inlined-only package is missed, so a result from it says less)
		t, terr := gosym.NewTable(nil, gosym.NewLineTable(tab, text))
		if terr != nil {
			return nil, errors.Join(err, terr)
		}
		for _, f := range t.Funcs {
			names = append(names, f.Name)
		}
	}
	for _, n := range names {
		if p := symbolPackage(n); p != "" {
			out[p] = true
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no Go function names")
	}
	return out, nil
}

// funcNames returns every name in a Go 1.16+ pclntab's function name table: the functions and the ones inlined into
// them, as NUL-terminated strings between the table's funcnametab and cutab offsets.
func funcNames(tab []byte) ([]string, error) {
	if len(tab) < 8 {
		return nil, errors.New("pclntab too short")
	}
	ptr := int(tab[7])
	if ptr != 4 && ptr != 8 {
		return nil, fmt.Errorf("pclntab pointer size %d", ptr)
	}
	var order binary.ByteOrder = binary.LittleEndian
	magic := order.Uint32(tab)
	if magic != 0xfffffff1 && magic != 0xfffffff0 && magic != 0xfffffffa {
		order = binary.BigEndian
		magic = order.Uint32(tab)
	}
	word := func(i int) (uint64, bool) {
		off := 8 + i*ptr
		if off+ptr > len(tab) {
			return 0, false
		}
		if ptr == 4 {
			return uint64(order.Uint32(tab[off:])), true
		}
		return order.Uint64(tab[off:]), true
	}
	var nameAt, cuAt int // header words: 1.18+ insert textStart after nfiles
	switch magic {
	case 0xfffffff1, 0xfffffff0: // Go 1.20+, 1.18-1.19
		nameAt, cuAt = 3, 4
	case 0xfffffffa: // Go 1.16-1.17
		nameAt, cuAt = 2, 3
	default:
		return nil, fmt.Errorf("pclntab magic %#x", magic)
	}
	start, ok1 := word(nameAt)
	end, ok2 := word(cuAt)
	if !ok1 || !ok2 || start >= end || end > uint64(len(tab)) {
		return nil, errors.New("pclntab name table out of range")
	}
	var out []string
	for _, n := range strings.Split(string(tab[start:end]), "\x00") {
		if n != "" {
			out = append(out, n)
		}
	}
	return out, nil
}

var importPath = regexp.MustCompile(`^[A-Za-z0-9_~+-][A-Za-z0-9_.~+%-]*(/[A-Za-z0-9_.~+%-]+)*$`)

// symbolPackage is the import path of a function name ("net/http.(*Client).Do" gives net/http,
// "gopkg.in/yaml%2ev3.Unmarshal" gopkg.in/yaml.v3); "" for the linker's own names (type:.eq.*, go:buildid).
// Type arguments ("slices.Sort[go.shape.string]") can hold other paths and are cut first.
func symbolPackage(symbol string) string {
	s, _, _ := strings.Cut(symbol, "[")
	slash := strings.LastIndex(s, "/")
	dot := strings.Index(s[slash+1:], ".")
	if dot <= 0 {
		return ""
	}
	p := s[:slash+1+dot]
	if !importPath.MatchString(p) {
		return ""
	}
	switch p {
	case "go", "type", "main", "command-line-arguments":
		return ""
	}
	return goUnescape(p)
}

// pclntabFrom returns a Go executable's pclntab section and the address of its text section (ELF, Mach-O,
// universal: its first architecture).
func pclntabFrom(r io.ReaderAt) ([]byte, uint64, error) {
	section := func(s interface{ Data() ([]byte, error) }, size uint64) ([]byte, error) {
		if size > maxPclntab {
			return nil, errors.New("pclntab over the size limit")
		}
		return s.Data()
	}
	if f, err := elf.NewFile(r); err == nil {
		s, t := f.Section(".gopclntab"), f.Section(".text")
		if s == nil || t == nil {
			return nil, 0, errors.New("no Go function table")
		}
		tab, err := section(s, s.Size)
		return tab, t.Addr, err
	}
	var mf *macho.File
	if ff, err := macho.NewFatFile(r); err == nil {
		if len(ff.Arches) == 0 {
			return nil, 0, errors.New("an empty universal binary")
		}
		mf = ff.Arches[0].File
	} else if f, err := macho.NewFile(r); err == nil {
		mf = f
	} else {
		return nil, 0, errors.New("not an ELF or Mach-O executable")
	}
	s, t := mf.Section("__gopclntab"), mf.Section("__text")
	if s == nil || t == nil {
		return nil, 0, errors.New("no Go function table")
	}
	tab, err := section(s, s.Size)
	return tab, t.Addr, err
}

// goModulePrefix is a module of an executable: the import path its packages start with and its entry.
type goModulePrefix struct{ path, entry string }

// goModulePrefixes are an executable's modules longest path first (a nested module before its parent), each with
// the entry it is sent as; the main module and modules with no version have no entry: their packages are not sent.
// Code from a module replaced by another is compiled under the original path, so the original path leads to the
// replacement's entry.
func goModulePrefixes(bi *buildinfo.BuildInfo) []goModulePrefix {
	var out []goModulePrefix
	if bi.Main.Path != "" {
		out = append(out, goModulePrefix{path: bi.Main.Path})
	}
	for _, m := range bi.Deps {
		path, version := m.Path, m.Version
		if m.Replace != nil {
			version = m.Replace.Version
		}
		entry := ""
		if version != "" && version != "(devel)" {
			target := m.Path
			if m.Replace != nil {
				target = m.Replace.Path
			}
			entry = fmt.Sprintf("pkg:golang/%s@%s", target, url.PathEscape(version))
		}
		out = append(out, goModulePrefix{path: path, entry: entry})
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].path) > len(out[j].path) })
	return out
}

// goPackagesByEntry assigns an executable's packages to the entries it is sent as: a module's packages to its
// entry, the standard library's (a first path element with no dot, outside every module) to pkg:golang/stdlib.
func goPackagesByEntry(bi *buildinfo.BuildInfo, packages map[string]bool) map[string][]string {
	mods := goModulePrefixes(bi)
	std := ""
	if v := strings.TrimPrefix(bi.GoVersion, "go"); v != "" {
		v, _, _ = strings.Cut(v, " ")
		std = "pkg:golang/stdlib@" + url.PathEscape(v)
	}
	out := map[string][]string{}
	for p := range packages {
		entry, matched := "", false
		for _, m := range mods {
			if p == m.path || strings.HasPrefix(p, m.path+"/") {
				entry, matched = m.entry, true
				break
			}
		}
		if !matched {
			first, _, _ := strings.Cut(p, "/")
			if strings.Contains(first, ".") {
				continue // a path no module of this executable claims: not sent
			}
			entry = std
		}
		if entry != "" {
			out[entry] = append(out[entry], p)
		}
	}
	for e := range out {
		sort.Strings(out[e])
	}
	return out
}

// goPackagesOf reads an executable's packages per entry; nil when its build info or function table cannot be read.
func goPackagesOf(r io.ReaderAt) map[string][]string {
	bi, err := buildinfo.Read(r)
	if err != nil {
		return nil
	}
	pkgs, err := goPackageNames(r)
	if err != nil {
		return nil
	}
	return goPackagesByEntry(bi, pkgs)
}

// goPackagesFile is goPackagesOf for a file on disk.
func goPackagesFile(path string) map[string][]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	out := goPackagesOf(f)
	if f.Close() != nil {
		return nil
	}
	return out
}

// addGoPackages records one executable's packages: each of its entries gets the union of the packages every
// executable carrying it compiles in. An entry of an executable whose table could not be read (packages nil) is
// marked unknown and never sent with a list: a list missing one executable's packages could clear a row that
// executable is exposed to.
func (inv *HostInventory) addGoPackages(entries []string, packages map[string][]string) {
	if inv.GoPackages == nil {
		inv.GoPackages = map[string][]string{}
	}
	if inv.goPackagesUnknown == nil {
		inv.goPackagesUnknown = map[string]bool{}
	}
	for _, e := range entries {
		if !strings.HasPrefix(e, "pkg:golang/") {
			continue
		}
		got, ok := packages[e]
		if packages == nil || !ok {
			// nil: unreadable; an entry with no package of its own is still known (a module linked for its
			// init or types only has an empty list)
			if packages == nil {
				inv.goPackagesUnknown[e] = true
			}
			if _, seen := inv.GoPackages[e]; !seen {
				inv.GoPackages[e] = []string{}
			}
			continue
		}
		merged := inv.GoPackages[e]
		for _, p := range got {
			if !slices.Contains(merged, p) {
				merged = append(merged, p)
			}
		}
		sort.Strings(merged)
		inv.GoPackages[e] = merged
	}
}
