package gitignore

// Git never ignores a file it tracks: an ignore rule only keeps untracked files out. A fresh clone holds tracked
// files only, so without the index every rule-matched file in it (a committed Cargo.lock under a *.lock rule, a
// requirements.txt in an ignored build directory) would be dropped. The index is read here directly rather than by
// running git: git would read the repository's own configuration, which a scanned folder controls (core.fsmonitor
// runs a program).

import (
	"bytes"
	"encoding/binary"
	"path"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// maxIndexSize bounds the index read: one of a repository with a million files is about 100 MiB.
const maxIndexSize = 256 << 20

// readIndex reads the paths a git index tracks (relative to the repository's top, slashed) and every directory
// holding one. nil when there is no index or it cannot be read whole: a version other than 2 to 4, a split index
// (whose entries are partly in another file) or a malformed one. hashLen is the object name's length: 20 for SHA-1,
// 32 for SHA-256.
func readIndex(file string, hashLen int) map[string]bool {
	raw, err := fsread.ReadFile(file, maxIndexSize)
	if err != nil || len(raw) < 12+hashLen || string(raw[:4]) != "DIRC" {
		return nil
	}
	be := binary.BigEndian
	version, count := be.Uint32(raw[4:]), be.Uint32(raw[8:])
	if version < 2 || version > 4 {
		return nil
	}
	body := raw[:len(raw)-hashLen] // the trailing checksum
	fixed := 40 + hashLen + 2      // stat data, object name, flags
	if uint64(count) > uint64(len(body))/uint64(fixed) {
		return nil
	}
	tracked := make(map[string]bool, count)
	pos, prev := 12, ""
	for range count {
		start := pos
		if pos+fixed > len(body) {
			return nil
		}
		flags := be.Uint16(body[pos+40+hashLen:])
		pos += fixed
		if version >= 3 && flags&0x4000 != 0 { // extended flags
			pos += 2
		}
		if pos > len(body) {
			return nil
		}
		var name string
		if version == 4 {
			// the name is the previous one less a varint count of trailing bytes, then a NUL-terminated suffix
			strip, n := indexVarint(body[pos:])
			if n == 0 || strip > uint64(len(prev)) {
				return nil
			}
			pos += n
			end := bytes.IndexByte(body[pos:], 0)
			if end < 0 {
				return nil
			}
			name = prev[:len(prev)-int(strip)] + string(body[pos:pos+end])
			pos += end + 1
		} else {
			end := bytes.IndexByte(body[pos:], 0)
			if end < 0 {
				return nil
			}
			name = string(body[pos : pos+end])
			pos = start + (pos-start+end+8)&^7 // NUL-padded to a multiple of 8
		}
		prev = name
		tracked[name] = true
		for dir := path.Dir(name); dir != "." && dir != "/" && !tracked[dir]; dir = path.Dir(dir) {
			tracked[dir] = true
		}
	}
	// extensions: a split index lists only some entries here
	for pos+8 <= len(body) {
		sig, size := string(body[pos:pos+4]), be.Uint32(body[pos+4:])
		if sig == "link" {
			return nil
		}
		if uint64(size) > uint64(len(body)-pos-8) {
			break
		}
		pos += 8 + int(size)
	}
	return tracked
}

// indexVarint reads the offset varint of an index version 4 entry: its value and length (0 when malformed).
func indexVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	v := uint64(b[0] & 0x7f)
	i := 1
	for c := b[0]; c&0x80 != 0; i++ {
		if i >= len(b) || i > 9 {
			return 0, 0
		}
		c = b[i]
		v = (v+1)<<7 | uint64(c&0x7f)
	}
	return v, i
}
