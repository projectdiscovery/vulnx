package scan

// A wheel's zip directory, read here rather than by archive/zip, so that what a crafted wheel can cost is bounded
// before anything is allocated: archive/zip reads every central-directory record up to the end of the file into
// memory (about five times the directory's size) and lets entries share or overlap their data, so a 235 KB wheel
// whose thousands of entries all point at one 96 MiB block of zeros inflates that block thousands of times. Here the
// directory's size and entry count are checked from its end record first, and a wheel whose entries share or
// overlap data is refused whole.

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Bounds on reading a wheel.
const (
	maxWheelSize      = 256 << 20 // a wheel opened at all
	maxWheelEntries   = 100_000   // files listed in its directory (a large wheel lists a few tens of thousands)
	maxWheelDirectory = 32 << 20  // bytes of its central directory
)

var (
	errWheelOverlap = errors.New("a crafted wheel: its entries share or overlap their data")
	errWheelFormat  = errors.New("not a zip archive")
)

// zipEntry is one file in a wheel's central directory.
type zipEntry struct {
	name          string
	flags, method uint16
	csize, usize  uint64
	offset        uint64 // of its local header
	end           uint64 // where the next entry (or the directory) starts: its data must end before
}

// wheelArchive is a wheel's entries, checked to be disjoint.
type wheelArchive struct {
	r       io.ReaderAt
	entries []zipEntry // in directory order
}

var le = binary.LittleEndian

// openWheel reads a zip archive's central directory, refusing one too large to read or whose entries overlap.
func openWheel(r io.ReaderAt, size int64) (*wheelArchive, error) {
	count, dirSize, dirOff, err := zipDirectoryEnd(r, size)
	if err != nil {
		return nil, err
	}
	switch {
	case count > maxWheelEntries:
		return nil, fmt.Errorf("%d files in one wheel, more than the %d read", count, maxWheelEntries)
	case dirSize > maxWheelDirectory:
		return nil, fmt.Errorf("a %d MiB zip directory, more than the %d MiB read", dirSize>>20, maxWheelDirectory>>20)
	case dirOff > uint64(size) || dirSize > uint64(size)-dirOff:
		return nil, errWheelFormat
	}
	dir := make([]byte, dirSize)
	if _, err := r.ReadAt(dir, int64(dirOff)); err != nil {
		return nil, err
	}
	var entries []zipEntry
	for len(dir) > 0 {
		if len(dir) < 46 || le.Uint32(dir) != 0x02014b50 {
			return nil, errWheelFormat
		}
		n, x, c := int(le.Uint16(dir[28:])), int(le.Uint16(dir[30:])), int(le.Uint16(dir[32:]))
		if len(dir) < 46+n+x+c {
			return nil, errWheelFormat
		}
		e := zipEntry{name: string(dir[46 : 46+n]), flags: le.Uint16(dir[8:]), method: le.Uint16(dir[10:]),
			csize: uint64(le.Uint32(dir[20:])), usize: uint64(le.Uint32(dir[24:])), offset: uint64(le.Uint32(dir[42:]))}
		zip64Sizes(&e, dir[46+n:46+n+x])
		if entries = append(entries, e); len(entries) > maxWheelEntries {
			return nil, fmt.Errorf("more than %d files in one wheel", maxWheelEntries)
		}
		dir = dir[46+n+x+c:]
	}
	// each entry's local header and data lie between its offset and the next entry's: none may share or cross
	order := make([]int, len(entries))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return cmpUint(entries[a].offset, entries[b].offset) })
	for k, i := range order {
		e := &entries[i]
		e.end = dirOff
		if k+1 < len(order) {
			e.end = entries[order[k+1]].offset
		}
		if e.csize > uint64(size) || e.offset >= e.end || e.end-e.offset < 30+uint64(len(e.name))+e.csize {
			return nil, errWheelOverlap
		}
	}
	return &wheelArchive{r: r, entries: entries}, nil
}

func cmpUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// zip64Sizes reads a zip64 extra field's sizes and offset, for the fields the directory record left at their maximum.
func zip64Sizes(e *zipEntry, extra []byte) {
	for len(extra) >= 4 {
		id, n := le.Uint16(extra), int(le.Uint16(extra[2:]))
		if len(extra) < 4+n {
			return
		}
		if id == 0x0001 {
			f := extra[4 : 4+n]
			for _, v := range []*uint64{&e.usize, &e.csize, &e.offset} {
				if *v == 0xffffffff && len(f) >= 8 {
					*v, f = le.Uint64(f), f[8:]
				}
			}
		}
		extra = extra[4+n:]
	}
}

// zipDirectoryEnd reads a zip archive's end record (and its zip64 one): the entry count, and the central directory's
// size and offset.
func zipDirectoryEnd(r io.ReaderAt, size int64) (count, dirSize, dirOff uint64, err error) {
	tail := min(size, 22+65535)
	buf := make([]byte, tail)
	if _, err := r.ReadAt(buf, size-tail); err != nil && !errors.Is(err, io.EOF) {
		return 0, 0, 0, err
	}
	// the last signature whose record and comment fit before the end, as archive/zip finds it: the same four bytes
	// inside the archive's comment, followed by no record that fits, are passed over
	i := len(buf)
	for {
		if i = bytes.LastIndex(buf[:i], []byte("PK\x05\x06")); i < 0 {
			return 0, 0, 0, errWheelFormat
		}
		if i+22 <= len(buf) && i+22+int(le.Uint16(buf[i+20:])) <= len(buf) {
			break
		}
	}
	end := buf[i:]
	count, dirSize, dirOff = uint64(le.Uint16(end[10:])), uint64(le.Uint32(end[12:])), uint64(le.Uint32(end[16:]))
	if count != 0xffff && dirSize != 0xffffffff && dirOff != 0xffffffff {
		return count, dirSize, dirOff, nil
	}
	locator := size - tail + int64(i) - 20
	if locator < 0 {
		return 0, 0, 0, errWheelFormat
	}
	var loc [20]byte
	if _, err := r.ReadAt(loc[:], locator); err != nil || le.Uint32(loc[:]) != 0x07064b50 {
		return 0, 0, 0, errWheelFormat
	}
	var rec [56]byte
	at := le.Uint64(loc[8:])
	if at > uint64(size) {
		return 0, 0, 0, errWheelFormat
	}
	if _, err := r.ReadAt(rec[:], int64(at)); err != nil || le.Uint32(rec[:]) != 0x06064b50 {
		return 0, 0, 0, errWheelFormat
	}
	return le.Uint64(rec[32:]), le.Uint64(rec[40:]), le.Uint64(rec[48:]), nil
}

// read inflates one entry, at most limit bytes: an entry larger than its directory says, or than limit, is an error.
func (a *wheelArchive) read(e zipEntry, limit int64) ([]byte, error) {
	if e.flags&1 != 0 {
		return nil, errors.New("encrypted")
	}
	if e.usize > uint64(limit) {
		return nil, fmt.Errorf("larger than %d MiB", limit>>20)
	}
	var h [30]byte
	if _, err := a.r.ReadAt(h[:], int64(e.offset)); err != nil {
		return nil, err
	}
	if le.Uint32(h[:]) != 0x04034b50 {
		return nil, errWheelFormat
	}
	start := e.offset + 30 + uint64(le.Uint16(h[26:])) + uint64(le.Uint16(h[28:]))
	if start > e.end || e.end-start < e.csize {
		return nil, errWheelOverlap
	}
	var rd io.Reader = io.NewSectionReader(a.r, int64(start), int64(e.csize))
	switch e.method {
	case 0: // stored
	case 8: // deflated
		fr := flate.NewReader(rd)
		defer func() { _ = fr.Close() }()
		rd = fr
	default:
		return nil, fmt.Errorf("compression method %d is not read", e.method)
	}
	// the directory's size, which limit bounds, sizes the buffer: an entry inflating to more is refused
	buf := make([]byte, e.usize)
	n, err := io.ReadFull(rd, buf)
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF):
		return buf[:n], nil // shorter than its directory says: what is there is read
	case err != nil:
		return nil, err
	}
	if m, _ := rd.Read(make([]byte, 1)); m > 0 {
		return nil, errors.New("larger than its zip directory says")
	}
	return buf, nil
}
