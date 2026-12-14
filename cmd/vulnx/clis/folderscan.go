package clis

// vulnx scan <folder>: read a directory's lockfiles, SBOMs, installed packages and programs here, check their
// names and versions as --host does, and write what the flags ask for.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/vulnx/v2"
	"github.com/projectdiscovery/vulnx/v2/internal/scan"
	"github.com/projectdiscovery/vulnx/v2/internal/termtext"
	"github.com/projectdiscovery/vulnx/v2/pkg/tools/renderer"
)

// folderArg is the scan's folder: its one argument, when that names a directory.
func folderArg(args []string) (string, bool) {
	if len(args) != 1 || scanList != "" || scanImage != "" || scanHost {
		return "", false
	}
	st, err := os.Stat(args[0])
	return args[0], err == nil && st.IsDir()
}

// runFolderScan scans a folder and writes what the flags ask for. failed is whether a finding a program can
// reach is at or above --fail-on's level.
func runFolderScan(ctx context.Context, dir string, show int) (failed bool, err error) {
	if scanOffline {
		return false, runFolderOffline(ctx, dir)
	}
	if scanReport {
		if err := vulnxClient.StackExpirySupported(ctx); errors.Is(err, vulnx.ErrExpiryUnsupported) {
			return false, errors.New("--report: this SecurityContext API cannot expire a report's link yet, so nothing was scanned or uploaded")
		} else if err != nil {
			return false, fmt.Errorf("--report: %w", err)
		}
	}
	start := time.Now()
	hostProgress("Reading " + dir + " ...")
	inv, err := scan.Folder(ctx, dir, scan.FolderOptions{NoIgnore: scanNoIgnore})
	if err != nil {
		hostProgress("")
		return false, fmt.Errorf("failed to read %s: %w", dir, err)
	}
	res, err := checkInventory(ctx, inv)
	if err == nil && scanImages {
		scanFolderImages(ctx, &inv, &res)
	}
	hostProgress("")
	if err != nil {
		return false, err
	}
	failed = failsOn(scanFailOn, inv, res)
	if scanVEX != "" || jsonOutput || outputFile != "" {
		if scanSBOM != "" && scanSBOM != "auto" {
			if _, _, err := folderSBOM(inv, dir); err != nil {
				return failed, fmt.Errorf("failed to write the SBOM: %w", err)
			}
		}
		if scanVEX != "" || outputFile != "" && isCSVOutput() {
			return failed, writeStackOutput(res, scanVEX, 0)
		}
		data, err := folderJSON(inv, res)
		if err != nil {
			return failed, fmt.Errorf("failed to render output: %w", err)
		}
		return failed, writeData(data)
	}
	c := colorConfig()
	out := &stdoutText{}
	out.print(renderFolder(inv, res, scanSource{input: dir, start: start}, show, c))
	if scanSBOM != "" || scanReport {
		path, cleanup, err := folderSBOM(inv, dir)
		if err != nil {
			return failed, fmt.Errorf("failed to write the SBOM: %w", err)
		}
		defer cleanup()
		if scanSBOM != "" {
			out.print(hostLabel("SBOM") + path + "\n")
		}
		if scanReport {
			if err := shareHostReport(ctx, path, out); err != nil {
				return failed, err
			}
		}
	}
	return failed, out.err
}

// runFolderOffline reads a folder and writes its SBOM and what the flags ask for without any network request:
// nothing is checked, sent or pulled, and the images it names stay names.
func runFolderOffline(ctx context.Context, dir string) error {
	start := time.Now()
	hostProgress("Reading " + dir + " ...")
	if scanResolve {
		hostProgress("Reading " + dir + " and resolving its Maven and Gradle builds ...")
	}
	inv, err := scan.Folder(ctx, dir, scan.FolderOptions{NoIgnore: scanNoIgnore, Resolve: scanResolve, ResolveTimeout: scanResolveT})
	hostProgress("")
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", dir, err)
	}
	sbom := ""
	if scanSBOM == sbomStdout { // the SBOM is the output: -o's file, if any, gets the inventory
		raw, err := sbomBytes(inv, folderName(dir))
		if err != nil {
			return fmt.Errorf("failed to write the SBOM: %w", err)
		}
		if outputFile != "" {
			if err := writeFolderJSON(inv); err != nil {
				return err
			}
		}
		out := &stdoutText{}
		out.print(string(raw) + "\n")
		return out.err
	}
	if scanSBOM != "" {
		path, cleanup, err := folderSBOM(inv, dir)
		if err != nil {
			return fmt.Errorf("failed to write the SBOM: %w", err)
		}
		defer cleanup()
		sbom = path
	}
	if jsonOutput || outputFile != "" {
		if sbom != "" && scanSBOM == "auto" {
			gologger.Info().Msgf("Wrote the SBOM to %s", sbom) // a bare --sbom names no path the caller knows
		}
		return writeFolderJSON(inv)
	}
	out := &stdoutText{}
	out.print(renderFolderOffline(inv, scanSource{input: dir, start: start}, colorConfig()))
	if sbom != "" {
		out.print(hostLabel("SBOM") + sbom + "\n")
	}
	return out.err
}

// writeFolderJSON writes an offline folder scan's inventory as --json or -o asks.
func writeFolderJSON(inv scan.Inventory) error {
	data, err := folderJSON(inv, vulnx.StackResult{})
	if err != nil {
		return fmt.Errorf("failed to render output: %w", err)
	}
	return writeData(data)
}

// renderFolderOffline is an offline folder scan's text output: what each source read, what was not checked, the
// graph's split and the native libraries and images found. Nothing was checked, so no finding is shown.
func renderFolderOffline(inv scan.Inventory, from scanSource, c *renderer.ColorConfig) string {
	var b strings.Builder
	dim := func(t string) string { return c.Colorize(t, renderer.Gray) }
	b.WriteString("\n  " + c.Colorize("Offline", renderer.Bold) + dim(": read here, nothing checked or sent") + "\n\n")
	width := len("SOURCE")
	for _, s := range inv.Sources {
		width = max(width, len(termtext.Line(s.Name)))
	}
	// every source read is a row, one whose packages an earlier file already named too: PACKAGES is what it
	// names, NEW what no earlier source did
	named := sourcePackages(inv)
	b.WriteString("  " + dim(fmt.Sprintf("%-*s  %8s  %8s  %11s", width, "SOURCE", "PACKAGES", "NEW", "NOT CHECKED")) + "\n")
	for _, s := range inv.Sources {
		fmt.Fprintf(&b, "  %-*s  %8s  %8s  %11s\n", width, termtext.Line(s.Name), formatNumber(max(named[s.Name], s.Sent)),
			formatNumber(s.Sent), formatNumber(s.NotAssessed))
	}
	scopes := map[string]int{}
	for _, e := range inv.Entries {
		if d := inv.Deps[e]; d != nil {
			scopes[d.Scope]++
		} else {
			scopes[scan.ScopeUnknown]++
		}
	}
	b.WriteString("\n" + dim(hostLabel("Graph")+fmt.Sprintf("%s direct, %s transitive, %s unknown", formatNumber(scopes[scan.ScopeDirect]),
		formatNumber(scopes[scan.ScopeTransitive]), formatNumber(scopes[scan.ScopeUnknown]))) + "\n")
	if notChecked := distinctComponents(append(slices.Clone(inv.NotAssessed), inv.Kept...)); len(notChecked) > 0 {
		reasons := map[string]int{}
		for _, na := range notChecked {
			reasons[cmp.Or(na.Reason, "no exact identifier")]++
		}
		var parts []string
		for _, r := range sortedByCount(reasons) {
			parts = append(parts, fmt.Sprintf("%d %s", reasons[r], termtext.Line(r)))
		}
		b.WriteString(dim(hostLabel("Not checked")+plural(len(notChecked), "component", "components")+" kept in the SBOM: "+strings.Join(parts, ", ")) + "\n")
	}
	for _, run := range inv.Resolved {
		what := plural(run.Manifests, "manifest", "manifests") + " resolved"
		if run.Err != "" {
			what = "failed: " + run.Err
		} else if run.Warning != "" {
			what += " (" + run.Warning + ")"
		}
		b.WriteString(dim(hostLabel("Resolved")+run.Tool+" in "+termtext.Line(run.Path)+": "+termtext.Line(what)) + "\n")
	}
	if len(inv.Bundled) > 0 {
		var parts []string
		for _, l := range inv.Bundled {
			parts = append(parts, termtext.Line(l.Name+"@"+cmp.Or(l.Version, "?")))
		}
		slices.Sort(parts)
		b.WriteString(dim(hostLabel("Native")+plural(len(inv.Bundled), "bundled library", "bundled libraries")+": "+strings.Join(slices.Compact(parts), ", ")) + "\n")
	}
	if len(inv.Images) > 0 {
		var refs []string
		for _, im := range inv.Images {
			refs = append(refs, termtext.Line(im.Ref))
		}
		b.WriteString(dim(hostLabel("Images")+plural(len(inv.Images), "image", "images")+" named, not scanned: "+strings.Join(refs, ", ")) + "\n")
	}
	for _, why := range inv.NotRead {
		if why != scan.FolderNotRead {
			b.WriteString(dim(hostLabel("Not read")+termtext.Line(why)) + "\n")
		}
	}
	if sk := inv.Skipped; sk != nil {
		b.WriteString(dim(hostLabel("Skipped")+fmt.Sprintf("%s, %s (--no-ignore includes them)", plural(sk.Repositories, "nested repository", "nested repositories"),
			plural(sk.Ignored, "ignored path", "ignored paths"))) + "\n")
	}
	b.WriteString(dim(hostLabel("Scanned")+strings.Join([]string{termtext.Line(from.input), plural(len(inv.Entries), "package", "packages"),
		time.Since(from.start).Round(time.Second).String()}, " · ")) + "\n")
	return b.String()
}

// distinctComponents is each component not checked once, as the SBOM lists it (by Ref): a lockfile copied into
// a worktree names the same dependency again.
func distinctComponents(cs []scan.Component) []scan.Component {
	seen := map[string]bool{}
	var out []scan.Component
	for _, c := range cs {
		if ref := c.Ref(); !seen[ref] {
			seen[ref] = true
			out = append(out, c)
		}
	}
	return out
}

// sourcePackages is, per source, the packages it names: a lockfile or SBOM is where its packages were found.
// Another source (installed packages, programs) is found in its directories, so only what it counted is known.
func sourcePackages(inv scan.Inventory) map[string]int {
	out := map[string]int{}
	for _, places := range inv.FoundIn {
		for _, in := range places {
			out[in]++
		}
	}
	return out
}

// sortedByCount is a count map's keys, the largest count first, then by name.
func sortedByCount(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if d := m[b] - m[a]; d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	return keys
}

// checkInventory checks what a folder holds as --host checks a machine: a part at a time, with each Go advisory's
// affected functions, then the full CVE lists --full and --vex ask for and which programs reach affected code.
func checkInventory(ctx context.Context, inv scan.Inventory) (vulnx.StackResult, error) {
	hostProgress(fmt.Sprintf("Checking %s packages ...", formatNumber(len(inv.Entries))))
	res, err := vulnxClient.CheckManyWith(ctx, inv.Entries, vulnx.CheckOptions{Functions: true, Compact: true, Progress: func(done, total int) {
		if done < total {
			hostProgress(fmt.Sprintf("Checking %s packages: %s done ...", formatNumber(total), formatNumber(done)))
		}
	}})
	if err != nil {
		return res, fmt.Errorf("failed to scan: %w", err)
	}
	inv.DropUnknownProducts(&res)
	if scanFull || scanVEX != "" {
		if err := fillProductCVEs(ctx, &res); err != nil {
			return res, err
		}
	}
	scan.DropOtherSchemes(&res)
	hostProgress("Checking which Go programs reach affected code ...")
	inv.MarkReachability(&res)
	return res, nil
}

// sbomStdout is --sbom=-: an offline folder scan writes its SBOM to stdout instead of its text.
const sbomStdout = "-"

// folderName is a folder's name for its SBOM's metadata component: its base name ("." resolved).
func folderName(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return filepath.Base(dir)
}

// folderSBOM writes the folder's SBOM where --sbom names it, or, for --report alone, to a temporary file that
// cleanup removes. A bare --sbom writes vulnx-folder-<date>.cdx.json in the working directory when that is
// outside the folder; inside it, the next scan would read the SBOM back as part of the folder, so it goes to a
// new file in the temporary directory instead. Either way the path is printed.
func folderSBOM(inv scan.Inventory, dir string) (path string, cleanup func(), err error) {
	cleanup = func() {}
	raw, err := sbomBytes(inv, folderName(dir))
	if err != nil {
		return "", cleanup, err
	}
	switch scanSBOM {
	case "":
		path, err := writeTempSBOM(raw)
		if err != nil {
			return "", cleanup, err
		}
		cleanup = func() {
			if err := os.Remove(path); err != nil {
				gologger.Info().Msgf("could not remove the temporary SBOM %s: %v", path, err)
			}
		}
		return path, cleanup, nil
	case "auto":
		if cwd, err := os.Getwd(); err == nil && !within(cwd, dir) {
			path, err := writeDatedAs("vulnx-folder-", ".cdx.json", raw)
			return path, cleanup, err
		}
		path, err := writeTempSBOM(raw)
		return path, cleanup, err
	}
	path, err = writeNamedSBOM(scanSBOM, raw)
	return path, cleanup, err
}

// writeTempSBOM writes an SBOM to a new file in the temporary directory (readable by its owner only).
func writeTempSBOM(raw []byte) (string, error) {
	f, err := os.CreateTemp("", "vulnx-folder-"+time.Now().Format("2006-01-02")+"-*.cdx.json")
	if err != nil {
		return "", err
	}
	_, err = f.Write(raw)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", errors.Join(err, os.Remove(f.Name()))
	}
	return f.Name(), nil
}

// within is whether path is dir or below it, symlinks resolved (on macOS /tmp is /private/tmp).
func within(path, dir string) bool {
	real := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		return p
	}
	rel, err := filepath.Rel(real(dir), real(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// folderJSON is a folder scan as the stack result with what the folder holds beside it.
func folderJSON(inv scan.Inventory, res vulnx.StackResult) ([]byte, error) {
	return json.MarshalIndent(struct {
		Folder scan.Inventory `json:"folder"`
		vulnx.StackResult
	}{inv, res}, "", "  ")
}

// renderFolder is a folder scan's text output: the host grid with a row per source (a lockfile by its path,
// installed packages by kind, Go and Rust programs), what was not checked or not counted and what was scanned,
// then each package with its CVEs.
func renderFolder(inv scan.Inventory, res vulnx.StackResult, from scanSource, show int, c *renderer.ColorConfig) string {
	var b strings.Builder
	dim := func(t string) string { return c.Colorize(t, renderer.Gray) }
	rows, total, n := hostGrid(inv, res)
	fmt.Fprintf(&b, "\n  %s affected   %s reachable   %s known exploited   %s public exploit\n\n",
		c.Colorize(formatNumber(n.Affected), renderer.Bold), c.Colorize(formatNumber(n.Reachable), renderer.Bold),
		c.Colorize(formatNumber(n.Exploited), renderer.Bold+renderer.BrightRed), c.Colorize(formatNumber(n.PublicExploit), renderer.Bold))
	if len(rows) > 0 {
		renderGrid(&b, "SOURCE", rows, total, c)
		b.WriteString("\n")
	}
	deps := inv
	deps.Sources, deps.NotAssessed = nil, nil
	for _, src := range inv.Sources {
		if src.Name != imagesSource {
			deps.Sources = append(deps.Sources, src)
		}
	}
	var images []scan.Component
	for _, na := range inv.NotAssessed {
		if na.Source == imagesSource {
			images = append(images, na)
		} else {
			deps.NotAssessed = append(deps.NotAssessed, na)
		}
	}
	if n := len(distinctComponents(deps.NotAssessed)); n > 0 {
		b.WriteString(dim(hostLabel("Not checked")+plural(n, "git, local or unpinned dependency",
			"git, local or unpinned dependencies")+": "+notCheckedSources(deps)) + "\n")
	}
	for _, im := range images {
		b.WriteString(dim(hostLabel("Not checked")+"image "+termtext.Line(im.Name)+": "+termtext.Line(im.Reason)) + "\n")
	}
	if !scanImages && len(inv.Images) > 0 {
		b.WriteString(imagesLine(inv.Images, c))
	}
	if n.NotLinked > 0 {
		b.WriteString(dim(hostLabel("Not counted")+notLinkedText(n.NotLinked)) + "\n")
	}
	if res.FunctionsUnavailable {
		b.WriteString(dim(hostLabel("Not checked")+"Go reachability: the API does not serve affected functions yet") + "\n")
	}
	for _, why := range inv.NotRead {
		if why != scan.FolderNotRead {
			b.WriteString(dim(hostLabel("Not read")+termtext.Line(why)) + "\n")
		}
	}
	if sk := inv.Skipped; sk != nil {
		var parts []string
		if sk.Repositories > 0 {
			parts = append(parts, plural(sk.Repositories, "nested repository", "nested repositories"))
		}
		if sk.Ignored > 0 {
			parts = append(parts, plural(sk.Ignored, "ignored path", "ignored paths"))
		}
		b.WriteString(dim(hostLabel("Skipped")+strings.Join(parts, ", ")+" (--no-ignore includes them)") + "\n")
	}
	scanned := []string{termtext.Line(from.input), plural(len(inv.Entries), "package", "packages")}
	if !from.start.IsZero() {
		scanned = append(scanned, time.Since(from.start).Round(time.Second).String())
	}
	b.WriteString(dim(hostLabel("Scanned")+strings.Join(scanned, " · ")) + "\n")
	// a folder holds hundreds of packages: the list names what needs looking at, the rest with --show-all
	listed, quiet := res, 0
	listed.Items = nil
	for _, it := range res.Items {
		if v := verdict(it); !scanShowAll && v != "affected" && v != "undetermined" {
			quiet++
			continue
		}
		it.Input = purlDisplay(it.Input)
		listed.Items = append(listed.Items, it)
	}
	if list := renderStackList(listed, show); list != "" {
		b.WriteString("\n" + list)
	}
	if quiet > 0 {
		b.WriteString(dim(fmt.Sprintf("\n  %s clean or not in the index, not listed (--show-all lists them)", plural(quiet, "package", "packages"))) + "\n")
	}
	b.WriteString(undeterminedLines(res))
	return b.String()
}

// purlDisplay shows a package purl as ecosystem/name@version (pkg:npm/%40babel/core@7.22.0 -> npm/@babel/core@7.22.0);
// an OS package's purl is left for the list's own short form, and anything else is shown as it is.
func purlDisplay(in string) string {
	body, ok := strings.CutPrefix(in, "pkg:")
	if !ok || strings.HasPrefix(body, "deb/") || strings.HasPrefix(body, "rpm/") || strings.HasPrefix(body, "apk/") {
		return in
	}
	body, _, _ = strings.Cut(body, "?")
	if unesc, err := url.PathUnescape(body); err == nil {
		body = unesc
	}
	return body
}

// imagesSource is the source a folder scan counts its images that could not be scanned under.
const imagesSource = "images"

// imageScanParallel is how many images a folder scan has SecurityContext pull at once.
const imageScanParallel = 3

// imagesShown is how many image references the Images line names before "+N more".
const imagesShown = 6

// imagesLine says which images the folder names, unscanned: each reference once, by the first file that names
// it, and how to scan them.
func imagesLine(images []scan.Image, c *renderer.ColorConfig) string {
	var parts, open []string
	shown, resolved := 0, 0
	for i, im := range images {
		if im.Unresolved {
			open = append(open, termtext.Clean(im.Ref)+" ("+termtext.Clean(im.Files[0])+")")
			continue
		}
		resolved++
		if shown == imagesShown {
			continue
		}
		shown++
		part := termtext.Clean(im.Ref)
		// a file is named once, after the last of its references in a row
		if next := i + 1; next >= len(images) || images[next].Unresolved || images[next].Files[0] != im.Files[0] || shown == imagesShown {
			part += " (" + termtext.Clean(im.Files[0]) + ")"
		}
		parts = append(parts, part)
	}
	text := fmt.Sprintf("%s found, not scanned: %s", formatNumber(resolved), strings.Join(parts, ", "))
	if resolved > shown {
		text += fmt.Sprintf(", +%d more", resolved-shown)
	}
	if resolved == 0 {
		text = "none to scan"
	}
	if len(open) > 0 {
		text += fmt.Sprintf("; %d with a variable no file sets: %s", len(open), strings.Join(open, ", "))
	}
	dim := func(t string) string { return c.Colorize(t, renderer.Gray) }
	out := dim(hostLabel("Images")+text) + "\n"
	if resolved > 0 {
		out += dim(hostIndent+"Add --images to scan them (pulled by SecurityContext; can take minutes each)") + "\n"
	}
	return out
}

// scanFolderImages has SecurityContext pull and scan each image the folder names, imageScanParallel at a time:
// an image scanned is a source of its own ("image debian:12-slim") with its packages in the result; one that
// could not be (private, missing, unresolved) is listed as not checked with why. Only image names are sent.
func scanFolderImages(ctx context.Context, inv *scan.Inventory, res *vulnx.StackResult) {
	var refs []string
	notChecked := func(ref, why string) {
		inv.NotAssessed = append(inv.NotAssessed, scan.Component{Name: ref, Source: imagesSource, Reason: why})
	}
	for _, im := range inv.Images {
		if im.Unresolved {
			notChecked(im.Ref, "a variable no file sets")
			continue
		}
		refs = append(refs, im.Ref)
	}
	results := make([]vulnx.StackResult, len(refs))
	errs := make([]error, len(refs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	done := 0
	slots := make(chan struct{}, imageScanParallel)
	hostProgress(fmt.Sprintf("Scanning %s ...", plural(len(refs), "image", "images")))
	for i, ref := range refs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			id, err := vulnxClient.ScanImage(ctx, ref, scanPlat)
			if err == nil {
				results[i], err = vulnxClient.WaitStack(ctx, id, nil)
			}
			errs[i] = err
			mu.Lock()
			done++
			if done < len(refs) {
				hostProgress(fmt.Sprintf("Scanning %s: %d done ...", plural(len(refs), "image", "images"), done))
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	failed := 0
	for i, ref := range refs {
		if errs[i] != nil {
			why := errs[i].Error()
			// the image holds no package database: a static or distroless image, nothing the index can judge
			if strings.Contains(why, "no package with a version was found") {
				why = "no package database in the image (nothing to check)"
			}
			notChecked(ref, why)
			failed++
			continue
		}
		name := "image " + ref
		for _, it := range results[i].Items {
			inv.Entries = append(inv.Entries, it.Input)
			inv.EntrySource[it.Input] = name
		}
		inv.Sources = append(inv.Sources, scan.Source{Name: name, Sent: len(results[i].Items)})
		vulnx.MergeResults(res, results[i])
	}
	if n := failed + len(inv.Images) - len(refs); n > 0 {
		inv.Sources = append(inv.Sources, scan.Source{Name: imagesSource, NotAssessed: n})
	}
}
