package scan

// Resolving a folder's Java builds with the build tools on this machine (vulnx scan <folder> --offline --resolve):
// what a pom.xml or Gradle build only names through a parent, a BOM or its build scripts, with every transitive
// dependency, as Maven and Gradle themselves resolve it against the package registries the build names. This runs
// the project's build configuration, so it is for a sandbox: only the mvn or gradle found on PATH (never a wrapper
// or a program inside the folder), in a temporary copy of the build files (nothing is written into the folder;
// Maven's .mvn directory, with its extensions and options, is not copied; for Gradle, its scripts, properties,
// version catalogs, lockfiles and build logic, not the project's sources or resources: gradleKeep), each run
// bounded by a timeout. vulnx itself sends nothing.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// DefaultResolveTimeout bounds one build tool run.
const DefaultResolveTimeout = 10 * time.Minute

// Bounds on what a resolution copies and reads.
const (
	resolveOutputCap = 256 << 20 // a build tool's output
	resolveCopyBytes = 1 << 30   // the build files copied for one run
	resolveCopyFiles = 100_000
	resolveFileBytes = 64 << 20 // a file larger than this is not copied
)

// Resolution is one build tool run: where, by what, how many manifests it resolved, and why it failed.
type Resolution struct {
	Tool      string // maven, gradle
	Path      string // the build's directory, relative to the folder
	Manifests int    // the lockfiles and build files it gave a graph to
	Err       string // why it failed; "" when it ran
	Warning   string // what went wrong after it ran (its temporary copy not removed): its result stands
	// NotResolved are the build files and lockfiles the run gave no graph to, each "path: why" (a Gradle project
	// whose dependencies task failed, an included build outside the build's directory)
	NotResolved []string
}

// resolver runs a folder's build tools.
type resolver struct {
	ctx     context.Context
	root    string
	timeout time.Duration
}

// tool finds a build tool on PATH: never one inside the folder (a repository's own bin directory, a wrapper).
// The folder and the tool are each compared as written and with their symlinks resolved, so neither a link in
// the folder's path (/tmp on macOS) nor one on PATH hides where the tool is.
func (rv resolver) tool(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%s is not on PATH", name)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	root, err := filepath.Abs(rv.root)
	if err != nil {
		return "", err
	}
	for _, dir := range []string{root, evalOr(root)} {
		if insideDir(dir, abs) || insideDir(dir, evalOr(abs)) {
			return "", fmt.Errorf("the %s on PATH is inside the folder scanned: not run", name)
		}
	}
	return abs, nil
}

// insideDir is whether path is dir or below it.
func insideDir(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

var (
	// errorPrefix starts a Maven error line; helpRef ends one ("-> [Help 1]")
	errorPrefix = regexp.MustCompile(`^(?:\[(?:ERROR|FATAL)\]\s*)+`)
	helpRef     = regexp.MustCompile(`\s*-> \[Help \d+\]$`)
	// errorNoise are Maven's and Gradle's lines around the cause that say nothing about it
	errorNoise = []string{"Some problems were encountered", "The build could not read", "The project ", "To see the full stack trace",
		"Re-run Maven", "For more information about the errors", "[Help ", "Run with --", "Get more help at", "BUILD FAILED",
		"FAILURE: Build failed", "Try:", "@", "After correcting the problems"}
	// mavenResume is the command Maven's --fail-at-end summary gives to resume the build ("mvn <goals> -rf :b")
	mavenResume = regexp.MustCompile(`\s-rf\s+:\S+$`)
)

// timeoutError is a build tool run that went past its timeout.
type timeoutError struct{ msg string }

func (e timeoutError) Error() string { return e.msg }

// toolError is the cause a failed build tool's output gives: Maven's [ERROR] and [FATAL] lines, or what follows
// Gradle's "* What went wrong:" with its "> " details, without the lines around it that only point elsewhere; at most two, each once.
func toolError(out []byte) string {
	var causes []string
	gradleCause, gradleMore := false, false // after "* What went wrong:": its first line, then its "> " details
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		text := ""
		switch {
		case line == "* What went wrong:":
			gradleCause = true
			continue
		case gradleCause:
			if line == "" {
				continue
			}
			text, gradleCause, gradleMore = line, false, true
		case gradleMore && strings.HasPrefix(line, "> "):
			text = strings.TrimPrefix(line, "> ")
		case errorPrefix.MatchString(line):
			text = errorPrefix.ReplaceAllString(line, "")
		default:
			gradleMore = false
			continue
		}
		text = strings.TrimSpace(helpRef.ReplaceAllString(text, ""))
		if text == "" || slices.ContainsFunc(errorNoise, func(n string) bool { return strings.HasPrefix(text, n) }) ||
			mavenResume.MatchString(text) || slices.Contains(causes, text) {
			continue
		}
		if causes = append(causes, text); len(causes) == 2 {
			break
		}
	}
	return strings.Join(causes, "; ")
}

// run runs a build tool in dir with args, its standard output and error together, bounded by the timeout. A
// failure names the tool's first error line.
func (rv resolver) run(dir, tool string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(rv.ctx, rv.timeout)
	defer cancel()
	cmd := newCommand(ctx, tool, args...)
	cmd.Dir = dir
	out := &cappedBuffer{limit: resolveOutputCap}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return out.Bytes(), timeoutError{fmt.Sprintf("%s timed out after %s", filepath.Base(tool), rv.timeout)}
	case err != nil:
		why := cmp.Or(toolError(out.Bytes()), err.Error())
		if len(why) > 400 {
			why = why[:400] + "..."
		}
		return out.Bytes(), fmt.Errorf("%s failed: %s", filepath.Base(tool), why)
	case out.Truncated():
		return nil, fmt.Errorf("%s: output larger than %d MiB", filepath.Base(tool), resolveOutputCap>>20)
	}
	return out.Bytes(), nil
}

// copySkip are directories a build copy leaves out: version control, build outputs, installed packages, Maven's
// extensions and options, and IDE state.
var copySkip = map[string]bool{".git": true, ".hg": true, ".svn": true, "node_modules": true, "build": true, "target": true,
	".gradle": true, ".mvn": true, ".idea": true}

// copyBuild copies the files keep accepts from src into a new temporary directory (regular files only: links are
// not followed), bounded in files and bytes. cleanup removes the copy; its error is the caller's to report.
func copyBuild(src string, keep func(rel string) bool) (dst string, cleanup func() error, err error) {
	noop := func() error { return nil }
	dst, err = os.MkdirTemp("", "vulnx-resolve-*")
	if err != nil {
		return "", noop, err
	}
	cleanup = func() error { return os.RemoveAll(dst) }
	files, size := 0, int64(0)
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel != "." && copySkip[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !keep(filepath.ToSlash(rel)) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > resolveFileBytes {
			return nil
		}
		if files++; files > resolveCopyFiles {
			return fmt.Errorf("more than %d build files to copy", resolveCopyFiles)
		}
		if size += info.Size(); size > resolveCopyBytes {
			return fmt.Errorf("more than %d MiB of build files to copy", resolveCopyBytes>>20)
		}
		return copyFile(p, filepath.Join(dst, rel))
	})
	if err != nil {
		if cleanErr := cleanup(); cleanErr != nil {
			err = errors.Join(err, fmt.Errorf("the temporary copy %s was not removed: %w", dst, cleanErr))
		}
		return "", noop, err
	}
	return dst, cleanup, nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := fsread.Open(src)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.Join(err, in.Close())
	}
	_, err = io.Copy(out, in)
	// a copy whose source or destination did not close cleanly is not trusted: the run fails with why
	return errors.Join(err, out.Close(), in.Close())
}

// removeCopy removes a run's temporary copy. Failing to is not the run's failure (its result was read, and the
// copy is outside the folder), so it is the run's warning, recorded on what it resolved.
func removeCopy(cleanup func() error, run *Resolution, resolved map[string]lockResult, manifests []string) {
	err := cleanup()
	if err == nil {
		return
	}
	run.Warning = "its temporary copy was not removed: " + err.Error()
	for _, m := range manifests {
		if r, ok := resolved[m]; ok {
			r.resolveWarn = run.Tool + " resolution: " + run.Warning
			resolved[m] = r
		}
	}
}

// buildRoots are the directories among dirs (slashed, relative) with none of the others above them: each is a
// build of its own.
func buildRoots(dirs []string) []string {
	var roots []string
	for _, d := range dirs {
		top := true
		for _, o := range dirs {
			if o != d && (o == "." || strings.HasPrefix(d, o+"/")) {
				top = false
				break
			}
		}
		if top {
			roots = append(roots, d)
		}
	}
	return roots
}
