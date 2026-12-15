package scan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// craftedWheel is a zip of n stored libraries holding body: each its own local file, or, shared, all n directory
// entries pointing at one (the wheel bomb: archive/zip inflates that one block n times).
func craftedWheel(n int, body []byte, shared bool) []byte {
	var out, dir bytes.Buffer
	le := binary.LittleEndian
	local := func(name string) uint32 {
		off := uint32(out.Len())
		h := make([]byte, 30)
		le.PutUint32(h, 0x04034b50)
		le.PutUint32(h[18:], uint32(len(body)))
		le.PutUint32(h[22:], uint32(len(body)))
		le.PutUint16(h[26:], uint16(len(name)))
		out.Write(h)
		out.WriteString(name)
		out.Write(body)
		return off
	}
	var first uint32
	for i := range n {
		name := fmt.Sprintf("pkg/libz%d.so.1.2.%d", i, i)
		off := first
		if !shared || i == 0 {
			off = local(name)
		}
		h := make([]byte, 46)
		le.PutUint32(h, 0x02014b50)
		le.PutUint32(h[20:], uint32(len(body)))
		le.PutUint32(h[24:], uint32(len(body)))
		le.PutUint16(h[28:], uint16(len(name)))
		le.PutUint32(h[42:], off)
		dir.Write(h)
		dir.WriteString(name)
	}
	dirOff := out.Len()
	out.Write(dir.Bytes())
	end := make([]byte, 22)
	le.PutUint32(end, 0x06054b50)
	le.PutUint16(end[8:], uint16(n))
	le.PutUint16(end[10:], uint16(n))
	le.PutUint32(end[12:], uint32(dir.Len()))
	le.PutUint32(end[16:], uint32(dirOff))
	out.Write(end)
	return out.Bytes()
}

// zip64End is an archive that is nothing but a zip64 end record claiming count entries in a directory of dirSize
// bytes: what openWheel must refuse before allocating anything for it.
func zip64End(count, dirSize uint64) []byte {
	le := binary.LittleEndian
	rec := make([]byte, 56)
	le.PutUint32(rec, 0x06064b50)
	le.PutUint64(rec[4:], 44)
	le.PutUint64(rec[24:], count)
	le.PutUint64(rec[32:], count)
	le.PutUint64(rec[40:], dirSize)
	loc := make([]byte, 20)
	le.PutUint32(loc, 0x07064b50)
	le.PutUint64(loc[8:], 0)
	end := make([]byte, 22)
	le.PutUint32(end, 0x06054b50)
	le.PutUint16(end[8:], 0xffff)
	le.PutUint16(end[10:], 0xffff)
	le.PutUint32(end[12:], 0xffffffff)
	le.PutUint32(end[16:], 0xffffffff)
	return append(append(rec, loc...), end...)
}

// TestOpenWheel reads an ordinary wheel's directory, and refuses one whose entries share their data, or whose
// directory claims more entries or bytes than are read, before reading it.
func TestOpenWheel(t *testing.T) {
	ok := craftedWheel(3, []byte("deflate 1.2.11 Copyright"), false)
	a, err := openWheel(bytes.NewReader(ok), int64(len(ok)))
	if err != nil || len(a.entries) != 3 {
		t.Fatalf("an ordinary wheel: %v", err)
	}
	if data, err := a.read(a.entries[1], maxNativeSize); err != nil || string(data) != "deflate 1.2.11 Copyright" {
		t.Errorf("read %q, %v", data, err)
	}
	for name, c := range map[string]struct {
		raw  []byte
		want string
	}{
		"shared":    {craftedWheel(3, []byte("x"), true), "overlap"},
		"entries":   {zip64End(maxWheelEntries+1, 46), fmt.Sprintf("%d files in one wheel, more than", maxWheelEntries+1)},
		"directory": {zip64End(10, maxWheelDirectory+1), "MiB zip directory, more than"},
		"none":      {[]byte("not a zip"), "not a zip"},
	} {
		if _, err := openWheel(bytes.NewReader(c.raw), int64(len(c.raw))); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// an archive comment holding the end record's signature: the real record before it is the one read
	commented := craftedWheel(3, []byte("x"), false)
	comment := []byte("PK\x05\x06 and some more text in the comment")
	binary.LittleEndian.PutUint16(commented[len(commented)-2:], uint16(len(comment)))
	commented = append(commented, comment...)
	if a, err := openWheel(bytes.NewReader(commented), int64(len(commented))); err != nil || len(a.entries) != 3 {
		t.Errorf("a wheel with a comment: %v", err)
	}
}

func folderNotRead(inv Inventory, prefix string) string {
	for _, why := range inv.NotRead {
		if strings.HasPrefix(why, prefix) {
			return why
		}
	}
	return ""
}

// TestFolderWheelBomb: a wheel whose 2000 entries all point at one block is refused at once, with a Not read line,
// instead of inflating that block 2000 times.
func TestFolderWheelBomb(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{"requirements.txt": "flask==2.3.3\n"})
	bomb := craftedWheel(2000, bytes.Repeat([]byte{0}, 1<<20), true)
	if err := os.WriteFile(filepath.Join(root, "vendor", "bomb-1.0-py3-none-any.whl"), bomb, 0o644); err != nil {
		if err = os.MkdirAll(filepath.Join(root, "vendor"), 0o755); err == nil {
			err = os.WriteFile(filepath.Join(root, "vendor", "bomb-1.0-py3-none-any.whl"), bomb, 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
	if why := folderNotRead(inv, "vendor/bomb-1.0-py3-none-any.whl"); !strings.Contains(why, "overlap") {
		t.Errorf("not read %q", inv.NotRead)
	}
	if len(inv.Bundled) != 0 {
		t.Errorf("bundled %+v", inv.Bundled)
	}
}

// TestFolderNativeBudgets: libraries past a wheel's inflate budget, or past the folder's (which bytes read from disk
// count against too), are a Not read line, not read.
func TestFolderNativeBudgets(t *testing.T) {
	fakeHome(t)
	lib := strings.Repeat("deflate 1.2.11 Copyright ", 40) // 1000 bytes
	site := "venv/lib/python3.12/site-packages/"
	root := writeTree(t, map[string]string{
		site + "a.libs/libz.so.1.2.11":   lib,
		site + "b.libs/libpng.so.16.0.0": lib,
	})
	if err := os.WriteFile(filepath.Join(root, "venv", "w-1.0-py3-none-any.whl"), craftedWheel(4, []byte(lib), false), 0o644); err != nil {
		t.Fatal(err)
	}
	wheel, folder := maxWheelBytes, maxNativeBytes
	t.Cleanup(func() { maxWheelBytes, maxNativeBytes = wheel, folder })

	maxWheelBytes, maxNativeBytes = 2500, 1<<20
	inv, err := Folder(t.Context(), filepath.Join(root, "venv"), FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	why := folderNotRead(inv, "w-1.0-py3-none-any.whl!pkg/libz2.so.1.2.2 and the libraries after it in the wheel")
	if !strings.Contains(why, "read from one wheel") {
		t.Errorf("wheel budget: not read %q", inv.NotRead)
	}

	maxWheelBytes, maxNativeBytes = 1<<20, 1500
	inv, err = Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if why := folderNotRead(inv, site+"b.libs/libpng.so.16.0.0 and the bundled libraries after it"); !strings.Contains(why, "a folder scan reads") {
		t.Errorf("folder budget: not read %q", inv.NotRead)
	}
	if len(inv.Bundled) != 1 {
		t.Errorf("bundled %+v", inv.Bundled)
	}
}

// TestFolderWheelTooLarge: a wheel over the size read is a Not read line, not silently passed over.
func TestFolderWheelTooLarge(t *testing.T) {
	fakeHome(t)
	root := t.TempDir()
	f, err := os.Create(filepath.Join(root, "big-1.0-py3-none-any.whl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxWheelSize + 1); err != nil { // sparse
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if why := folderNotRead(inv, "big-1.0-py3-none-any.whl"); !strings.Contains(why, "larger than 256 MiB") {
		t.Errorf("not read %q", inv.NotRead)
	}
}
