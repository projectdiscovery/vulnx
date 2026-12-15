package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// rpmPackages reads the packages in a root's RPM database. The SQLite database current distributions keep
// (rpmdb.sqlite: RHEL and UBI 9, Fedora 33 and later) is read here, without rpm, so an image is read the same on any
// scanning machine; an older Berkeley DB or ndb database is read by the rpm program on PATH. This machine's own
// database is asked of rpm first, as before, and read here only when rpm is not installed.
func rpmPackages(ctx context.Context, fs rootFS, root string) ([]osPackage, error) {
	// the first directory holding a database (SQLite, Berkeley DB or ndb), else the first there: an empty
	// var/lib/rpm left beside the database in usr/lib/sysimage/rpm is not the database
	dbDir := ""
	for _, rel := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm"} {
		if d, err := fs.resolve(filepath.Join(root, rel)); err == nil {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				if dbDir == "" {
					dbDir = d
				}
				if rpmDatabaseIn(fs, d) {
					dbDir = d
					break
				}
			}
		}
	}
	if dbDir == "" {
		return nil, fmt.Errorf("OS packages: no dpkg, apk or rpm package database under %s", root)
	}
	rpm := rpmProgram()
	sqlite := filepath.Join(dbDir, "rpmdb.sqlite")
	if fs.lexists(sqlite) && (fs.mode != fsLive || rpm == "") {
		pkgs, err := rpmSQLitePackages(fs, sqlite)
		if err != nil {
			return nil, fmt.Errorf("OS packages: an RPM database is under %s and could not be read (%v)", root, err)
		}
		return pkgs, nil
	}
	if rpm == "" {
		return nil, fmt.Errorf("OS packages: an RPM database is under %s, and reading it needs the rpm program, which is not on this machine's PATH: install rpm to read it", root)
	}
	args := []string{"-qa", "--qf", "%{NAME}|%{EPOCHNUM}|%{VERSION}-%{RELEASE}|%{ARCH}|%{SOURCERPM}\\n"}
	if fs.mode != fsLive {
		// the database directory as resolved inside the root: rpm --root would follow a link in it out of the root
		args = append([]string{"--dbpath", dbDir}, args...)
	}
	out, err := runCapped(ctx, commandOutputCap, rpm, args...)
	if err != nil {
		return nil, fmt.Errorf("OS packages: an RPM database is under %s, and rpm could not read it (%w)", root, err)
	}
	var pkgs []osPackage
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(strings.TrimSpace(line), "|")
		if len(f) != 5 || f[0] == "" {
			continue
		}
		pkgs = append(pkgs, osPackage{name: f[0], epoch: f[1], version: f[2], arch: f[3], source: f[4]})
	}
	return pkgs, nil
}

// rpmDatabaseIn is whether a directory holds an RPM database file: rpmdb.sqlite, Berkeley DB's Packages or ndb's
// Packages.db.
func rpmDatabaseIn(fs rootFS, dir string) bool {
	for _, name := range []string{"rpmdb.sqlite", "Packages", "Packages.db"} {
		if fs.lexists(filepath.Join(dir, name)) {
			return true
		}
	}
	return false
}

// rpmProgram is the rpm program to run: /usr/bin/rpm, else rpm on PATH; "" when there is none. A variable so a
// test can take rpm away.
var rpmProgram = func() string {
	if st, err := os.Stat("/usr/bin/rpm"); err == nil && st.Mode().IsRegular() {
		return "/usr/bin/rpm"
	}
	if p, err := exec.LookPath("rpm"); err == nil {
		return p
	}
	return ""
}

// rpmSQLitePackages reads rpm's SQLite database: each row of its Packages table holds one package's header.
func rpmSQLitePackages(fs rootFS, path string) ([]osPackage, error) {
	f, err := fs.open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	db, err := openSQLite(f, st.Size())
	if err != nil {
		return nil, err
	}
	root, err := db.tableRoot("Packages")
	if err != nil {
		return nil, err
	}
	var out []osPackage
	err = db.rows(root, func(cols []any) error {
		if len(cols) < 2 {
			return nil
		}
		blob, ok := cols[1].([]byte)
		if !ok {
			return nil
		}
		p, err := rpmHeaderPackage(blob)
		if err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

// RPM header tags vulnx reads.
const (
	rpmTagName      = 1000
	rpmTagVersion   = 1001
	rpmTagRelease   = 1002
	rpmTagEpoch     = 1003
	rpmTagArch      = 1022
	rpmTagSourceRPM = 1044
)

// rpmHeaderPackage reads a package's name, epoch, version-release, architecture and source package from an RPM
// header as rpm stores it: an index of (tag, type, offset, count) entries over a data store.
func rpmHeaderPackage(blob []byte) (osPackage, error) {
	bad := errors.New("a malformed package header")
	if len(blob) < 8 {
		return osPackage{}, bad
	}
	il, dl := uint64(binary.BigEndian.Uint32(blob)), uint64(binary.BigEndian.Uint32(blob[4:]))
	if il > 1<<20 || 8+il*16+dl > uint64(len(blob)) {
		return osPackage{}, bad
	}
	store := blob[8+il*16 : 8+il*16+dl]
	var p osPackage
	var version, release string
	decoded := map[uint32]bool{} // each tag read is decoded once: a crafted header repeating one is not read again
	for i := uint64(0); i < il; i++ {
		e := blob[8+i*16:]
		tag, typ, off := binary.BigEndian.Uint32(e), binary.BigEndian.Uint32(e[4:]), uint64(binary.BigEndian.Uint32(e[8:]))
		if off >= uint64(len(store)) || decoded[tag] {
			continue
		}
		str := func() string {
			if typ != 6 && typ != 8 && typ != 9 { // STRING, STRING_ARRAY, I18NSTRING
				return ""
			}
			s := store[off:]
			if n := bytes.IndexByte(s, 0); n >= 0 {
				s = s[:n]
			}
			return string(s)
		}
		switch tag {
		case rpmTagName, rpmTagVersion, rpmTagRelease, rpmTagArch, rpmTagSourceRPM, rpmTagEpoch:
			decoded[tag] = true
		}
		switch tag {
		case rpmTagName:
			p.name = str()
		case rpmTagVersion:
			version = str()
		case rpmTagRelease:
			release = str()
		case rpmTagArch:
			p.arch = str()
		case rpmTagSourceRPM:
			p.source = str()
		case rpmTagEpoch:
			if typ == 4 && off+4 <= uint64(len(store)) { // INT32
				p.epoch = strconv.FormatUint(uint64(binary.BigEndian.Uint32(store[off:])), 10)
			}
		}
	}
	if p.name == "" || version == "" {
		return osPackage{}, bad
	}
	p.version = version
	if release != "" {
		p.version += "-" + release
	}
	return p, nil
}

// sqliteDB reads the tables of a SQLite 3 database file, read-only: enough of the file format to list one table's
// rows (https://www.sqlite.org/fileformat.html). A write-ahead log is not applied: rpm checkpoints it when a
// transaction ends, so an image's database is whole in the main file.
type sqliteDB struct {
	r                io.ReaderAt
	pageSize, usable int
	pages            uint32
}

// Bounds on what one database may make the reader do: a crafted file cannot loop or make it allocate without end.
const (
	sqliteMaxPages   = 1 << 20
	sqliteMaxPayload = 64 << 20
)

func openSQLite(r io.ReaderAt, size int64) (*sqliteDB, error) {
	var hdr [100]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("not a SQLite database: %w", err)
	}
	if string(hdr[:16]) != "SQLite format 3\x00" {
		return nil, errors.New("not a SQLite database")
	}
	ps := int(binary.BigEndian.Uint16(hdr[16:]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps&(ps-1) != 0 {
		return nil, errors.New("a SQLite database with a bad page size")
	}
	usable := ps - int(hdr[20])
	if usable < 480 {
		return nil, errors.New("a SQLite database with a bad page size")
	}
	return &sqliteDB{r: r, pageSize: ps, usable: usable, pages: uint32(size / int64(ps))}, nil
}

func (db *sqliteDB) page(n uint32) ([]byte, error) {
	if n < 1 || n > db.pages {
		return nil, fmt.Errorf("a SQLite page %d out of range", n)
	}
	buf := make([]byte, db.pageSize)
	if _, err := db.r.ReadAt(buf, int64(n-1)*int64(db.pageSize)); err != nil {
		return nil, err
	}
	return buf, nil
}

// tableRoot is the root page of a table, from the schema table on page 1.
func (db *sqliteDB) tableRoot(name string) (uint32, error) {
	root := uint32(0)
	err := db.rows(1, func(cols []any) error {
		if len(cols) < 4 || root != 0 {
			return nil
		}
		typ, _ := cols[0].([]byte)
		n, _ := cols[1].([]byte)
		if string(typ) == "table" && string(n) == name {
			if r, ok := cols[3].(int64); ok && r > 0 && r <= int64(db.pages) {
				root = uint32(r)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if root == 0 {
		return 0, fmt.Errorf("no %s table", name)
	}
	return root, nil
}

// rows calls fn with each row of the table b-tree rooted at page root, its columns decoded (an integer as int64,
// a text or blob as []byte, NULL and a float as nil).
func (db *sqliteDB) rows(root uint32, fn func([]any) error) error {
	visited := map[uint32]bool{}
	stack := []uint32{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[n] || len(visited) >= sqliteMaxPages {
			return errors.New("a SQLite table whose pages loop")
		}
		visited[n] = true
		p, err := db.page(n)
		if err != nil {
			return err
		}
		off := 0
		if n == 1 {
			off = 100
		}
		if off+12 > len(p) {
			return errors.New("a truncated SQLite page")
		}
		kind, cells := p[off], int(binary.BigEndian.Uint16(p[off+3:]))
		switch kind {
		case 0x05: // interior table page: children left of each cell, then the right-most one
			ptrs := off + 12
			if ptrs+2*cells > len(p) {
				return errors.New("a truncated SQLite page")
			}
			stack = append(stack, binary.BigEndian.Uint32(p[off+8:]))
			for i := cells - 1; i >= 0; i-- {
				c := int(binary.BigEndian.Uint16(p[ptrs+2*i:]))
				if c+4 > len(p) {
					return errors.New("a truncated SQLite page")
				}
				stack = append(stack, binary.BigEndian.Uint32(p[c:]))
			}
		case 0x0d: // leaf table page: the rows
			ptrs := off + 8
			if ptrs+2*cells > len(p) {
				return errors.New("a truncated SQLite page")
			}
			for i := 0; i < cells; i++ {
				payload, err := db.cellPayload(p, int(binary.BigEndian.Uint16(p[ptrs+2*i:])))
				if err != nil {
					return err
				}
				cols, err := sqliteRecord(payload)
				if err != nil {
					return err
				}
				if err := fn(cols); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("a SQLite page of an unexpected kind (%#x)", kind)
		}
	}
	return nil
}

// cellPayload is a leaf table cell's record: the part on the page and the rest from its overflow pages.
func (db *sqliteDB) cellPayload(p []byte, c int) ([]byte, error) {
	if c >= len(p) {
		return nil, errors.New("a truncated SQLite cell")
	}
	size, n := sqliteVarint(p[c:])
	if n == 0 {
		return nil, errors.New("a truncated SQLite cell")
	}
	c += n
	if _, n = sqliteVarint(p[c:]); n == 0 { // the rowid
		return nil, errors.New("a truncated SQLite cell")
	}
	c += n
	if size > sqliteMaxPayload {
		return nil, errors.New("a SQLite row too large")
	}
	total := int(size)
	u := db.usable
	local, x := total, u-35
	if total > x {
		m := ((u-12)*32/255 - 23)
		k := m + (total-m)%(u-4)
		local = m
		if k <= x {
			local = k
		}
	}
	if c+local > len(p) {
		return nil, errors.New("a truncated SQLite cell")
	}
	out := make([]byte, 0, total)
	out = append(out, p[c:c+local]...)
	if local == total {
		return out, nil
	}
	if c+local+4 > len(p) {
		return nil, errors.New("a truncated SQLite cell")
	}
	next := binary.BigEndian.Uint32(p[c+local:])
	seen := map[uint32]bool{}
	for len(out) < total {
		if next == 0 || seen[next] {
			return nil, errors.New("a SQLite row whose overflow pages end early or loop")
		}
		seen[next] = true
		op, err := db.page(next)
		if err != nil {
			return nil, err
		}
		next = binary.BigEndian.Uint32(op)
		take := min(total-len(out), u-4)
		out = append(out, op[4:4+take]...)
	}
	return out, nil
}

// sqliteVarint reads a SQLite variable-length integer: its value and its length (0 when b is too short).
func sqliteVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9; i++ {
		if i >= len(b) {
			return 0, 0
		}
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return v, 9
}

// sqliteRecord decodes a record: a header of serial types, then the values.
func sqliteRecord(rec []byte) ([]any, error) {
	bad := errors.New("a malformed SQLite record")
	hsize, n := sqliteVarint(rec)
	if n == 0 || hsize > uint64(len(rec)) || hsize < uint64(n) {
		return nil, bad
	}
	var types []uint64
	for i := n; i < int(hsize); {
		t, m := sqliteVarint(rec[i:int(hsize)])
		if m == 0 {
			return nil, bad
		}
		types = append(types, t)
		i += m
	}
	body := rec[hsize:]
	var out []any
	for _, t := range types {
		var size uint64
		switch {
		case t == 0, t == 8, t == 9:
			size = 0
		case t >= 1 && t <= 4:
			size = t
		case t == 5:
			size = 6
		case t == 6, t == 7:
			size = 8
		case t >= 12:
			size = (t - 12) / 2
		default:
			return nil, bad
		}
		if size > uint64(len(body)) {
			return nil, bad
		}
		v := body[:size]
		body = body[size:]
		switch {
		case t == 8:
			out = append(out, int64(0))
		case t == 9:
			out = append(out, int64(1))
		case t >= 1 && t <= 6:
			var x int64
			if v[0]&0x80 != 0 {
				x = -1
			}
			for _, b := range v {
				x = x<<8 | int64(b)
			}
			out = append(out, x)
		case t >= 12:
			out = append(out, v)
		default:
			out = append(out, nil)
		}
	}
	return out, nil
}
