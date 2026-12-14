package scan

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// rootFS is how the host reader reaches files. On this machine (a live scan) paths are used as they are. Under a
// mounted root (--root) every path is resolved the way the machine at that root would resolve it: an absolute link
// target starts again at the root and .. stops at it, so no link reaches a file outside the root (an image's
// /usr/local/bin/tool -> /opt/tool/bin/tool is the image's /opt, never this machine's). Within one directory (a
// folder's node_modules or site-packages) a link that leaves the directory is not followed.
type rootFS struct {
	mode fsMode
	base string // the prefix paths are given under: the root, or the directory as named
	top  string // its real path
}

type fsMode int

const (
	fsLive   fsMode = iota // this machine: paths are used as given
	fsChroot               // a mounted root: links resolve inside it
	fsWithin               // one directory: a link that leaves it is not followed
)

// maxLinks bounds the links followed resolving one path, as the kernel does (a loop is an error, not a hang).
const maxLinks = 40

var (
	errOutside  = errors.New("outside the scanned root")
	errLinkLoop = errors.New("too many levels of symbolic links")
)

// chrootFS reads the filesystem mounted at root as that machine sees it; real is root's real path. Paths are given
// under either.
func chrootFS(root, real string) rootFS {
	return rootFS{mode: fsChroot, base: filepath.Clean(root), top: filepath.Clean(real)}
}

// withinFS reads under dir only.
func withinFS(dir string) rootFS {
	dir = filepath.Clean(dir)
	top, err := filepath.EvalSymlinks(dir)
	if err != nil {
		top = dir
	}
	return rootFS{mode: fsWithin, base: dir, top: top}
}

// relUnder is p relative to base, when p is base or under it ("" for base itself).
func relUnder(base, p string) (string, bool) {
	p = filepath.Clean(p)
	if p == base {
		return "", true
	}
	prefix := base
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	if rest, ok := strings.CutPrefix(p, prefix); ok {
		return rest, true
	}
	return "", false
}

// rel is p relative to the root or directory, given under its name or its real path.
func (fs rootFS) rel(p string) (string, bool) {
	if r, ok := relUnder(fs.base, p); ok {
		return r, true
	}
	if fs.top != fs.base {
		return relUnder(fs.top, p)
	}
	return "", false
}

// resolve is p with every link in it resolved, as a path under the root's real path with no link left in it;
// an error when it does not exist, loops, or (within a directory) leaves it. On this machine p is returned as it is.
func (fs rootFS) resolve(p string) (string, error) {
	if fs.mode == fsLive {
		return p, nil
	}
	rel, ok := fs.rel(p)
	if !ok {
		return "", errOutside
	}
	return resolveUnder(fs.top, rel, fs.mode == fsChroot)
}

// resolveUnder walks rel under top one component at a time, never asking the system to follow a link: each link
// is read and its target walked in its place. chroot re-roots an absolute target at top and stops .. at it;
// otherwise both are refused when they leave top.
func resolveUnder(top, rel string, chroot bool) (string, error) {
	todo := splitPath(rel)
	var cur []string
	links := 0
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(cur) == 0 {
				if chroot {
					continue
				}
				return "", errOutside
			}
			cur = cur[:len(cur)-1]
			continue
		}
		next := filepath.Join(top, filepath.Join(cur...), c)
		st, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if st.Mode()&os.ModeSymlink == 0 {
			if !st.IsDir() && remaining(todo) {
				return "", &os.PathError{Op: "lstat", Path: next, Err: syscall.ENOTDIR}
			}
			cur = append(cur, c)
			continue
		}
		if links++; links > maxLinks {
			return "", &os.PathError{Op: "readlink", Path: next, Err: errLinkLoop}
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		target = filepath.ToSlash(target)
		if strings.HasPrefix(target, "/") {
			// a target that names the root's own path on this machine stays inside it; any other absolute target
			// starts again at the root (chroot) or leaves the directory
			if r, ok := relUnder(filepath.ToSlash(top), path.Clean(target)); ok {
				target = r
			} else if !chroot {
				return "", errOutside
			}
			cur = nil
		}
		todo = append(splitPath(target), todo...)
	}
	return filepath.Join(top, filepath.Join(cur...)), nil
}

// remaining is whether components other than "" and "." are left.
func remaining(todo []string) bool {
	for _, c := range todo {
		if c != "" && c != "." {
			return true
		}
	}
	return false
}

func splitPath(p string) []string {
	return strings.Split(filepath.ToSlash(p), "/")
}

// real is p's real path: on this machine filepath.EvalSymlinks, under a root resolve.
func (fs rootFS) real(p string) (string, error) {
	if fs.mode == fsLive {
		return filepath.EvalSymlinks(p)
	}
	return fs.resolve(p)
}

// confined is a path to hand to the system for p: p itself on this machine, else its resolved path ("" and false
// when it cannot be resolved inside the root).
func (fs rootFS) confined(p string) (string, bool) {
	r, err := fs.resolve(p)
	return r, err == nil
}

func (fs rootFS) readFile(p string, limit int64) ([]byte, error) {
	r, err := fs.resolve(p)
	if err != nil {
		return nil, err
	}
	return fsread.ReadFile(r, limit)
}

func (fs rootFS) open(p string) (*os.File, error) {
	r, err := fs.resolve(p)
	if err != nil {
		return nil, err
	}
	return fsread.Open(r)
}

func (fs rootFS) readDir(p string) ([]os.DirEntry, error) {
	r, err := fs.resolve(p)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(r)
}

func (fs rootFS) stat(p string) (os.FileInfo, error) {
	r, err := fs.resolve(p)
	if err != nil {
		return nil, err
	}
	return os.Stat(r)
}

// glob expands patterns (absolute, under the root) to the existing paths they name, each once by its resolved
// path, as the paths were named (a link's own path, not its target's) under the root's real path. On this machine
// it is globAll.
func (fs rootFS) glob(patterns ...string) []string {
	if fs.mode == fsLive {
		return globAll(patterns...)
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range patterns {
		rel, ok := fs.rel(p)
		if !ok {
			continue
		}
		for _, m := range fs.expand("", splitPath(rel)) {
			real, err := resolveUnder(fs.top, m, fs.mode == fsChroot)
			if err != nil || seen[real] {
				continue
			}
			seen[real] = true
			out = append(out, filepath.Join(fs.top, filepath.FromSlash(m)))
		}
	}
	return out
}

// expand matches the pattern components parts below prefix (relative), listing a directory only once resolved.
func (fs rootFS) expand(prefix string, parts []string) []string {
	for len(parts) > 0 && (parts[0] == "" || parts[0] == ".") {
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return []string{prefix}
	}
	part := parts[0]
	if !strings.ContainsAny(part, `*?[\`) {
		return fs.expand(path.Join(prefix, part), parts[1:])
	}
	dir, err := resolveUnder(fs.top, prefix, fs.mode == fsChroot)
	if err != nil {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if ok, _ := filepath.Match(part, e.Name()); ok {
			out = append(out, fs.expand(path.Join(prefix, e.Name()), parts[1:])...)
		}
	}
	return out
}

// lexists is whether p itself is there (a link counts, wherever it points), its directory resolved inside the root.
func (fs rootFS) lexists(p string) bool {
	dir, err := fs.resolve(filepath.Dir(p))
	if err != nil {
		return false
	}
	_, err = os.Lstat(filepath.Join(dir, filepath.Base(p)))
	return err == nil
}

// under is whether p is dir or below it, both named under the root (by its name or its real path).
func (fs rootFS) under(dir, p string) bool {
	if fs.mode == fsLive {
		_, ok := relUnder(filepath.Clean(dir), p)
		return ok
	}
	d, ok1 := fs.rel(dir)
	r, ok2 := fs.rel(p)
	if !ok1 || !ok2 {
		return false
	}
	if d == "" {
		return true
	}
	_, ok := relUnder(d, r)
	return ok
}
