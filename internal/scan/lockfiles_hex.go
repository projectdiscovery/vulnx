package scan

// Elixir's mix.lock: one entry per dependency, keyed by its application name, as an Elixir tuple:
//
//	"plug": {:hex, :plug, "1.15.3", "<hash>", [:mix], [{:mime, "~> 1.0 or ~> 2.0", [hex: :mime, repo: "hexpm", optional: false]}], "hexpm", "<hash>"},
//	"phoenix": {:git, "https://github.com/phoenixframework/phoenix.git", "<commit>", [branch: "main"]},
//
// A hex entry is a release on a Hex repository (purl type hex); a git one is not.

import (
	"bufio"
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	// an entry, the first one maybe on the map's opening line: %{"plug": {...},
	mixEntry = regexp.MustCompile(`^\s*(?:%\{\s*)?"([^"]+)"\s*:\s*\{\s*:(\w+)\s*,(.*)$`)
	// a hex entry's package and version: :plug, "1.15.3"
	mixHex = regexp.MustCompile(`^\s*:"?([A-Za-z0-9_.-]+)"?\s*,\s*"([^"]+)"`)
	// a dependency in a hex entry's list: {:mime, "~> 1.0", [...]}
	mixDep = regexp.MustCompile(`\{\s*:"?([A-Za-z0-9_]+)"?\s*,`)
	// a hex entry's repository, before its last checksum: ..., "hexpm", "<hash>"}
	mixRepo = regexp.MustCompile(`,\s*"([^"]+)"\s*,\s*"[0-9a-fA-F]+"\s*\}\s*,?\s*$`)
)

// hexCheckable is whether SecurityContext knows Hex packages. It does not yet, and one purl of a type it does not
// know makes POST /v1/stack refuse the whole list, so mix.lock's releases are listed, not checked, until it does.
const hexCheckable = false

const hexNotChecked = "SecurityContext has no Hex packages yet"

// parseMixLock reads mix.lock: a hex entry is a release, named by its Hex package (a private organization's,
// repo "hexpm:acme", as the purl's namespace); a git entry is not checked. Each hex entry lists what it depends
// on; the file does not say what mix.exs asks for, so one nothing depends on is taken as direct.
func parseMixLock(raw []byte) (lockResult, error) {
	r := lockResult{eco: "hex", graph: newGraph(false, true,
		"mix.lock does not record what mix.exs asks for, so a package another depends on may be direct or transitive")}
	node := map[string]string{} // application name -> its node
	var deps [][2]string        // application, the application it depends on
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		m := mixEntry.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		app, kind, rest := m[1], m[2], m[3]
		switch kind {
		case "hex":
			h := mixHex.FindStringSubmatch(rest)
			if h == nil {
				continue
			}
			name := h[1]
			if repo := mixRepo.FindStringSubmatch(rest); repo != nil {
				if org, ok := strings.CutPrefix(repo[1], "hexpm:"); ok && org != "" {
					name = url.PathEscape(org) + "/" + name
				}
			}
			if hexCheckable {
				node[app] = r.add(fmt.Sprintf("pkg:hex/%s@%s", name, purlVersion(h[2])))
			} else {
				node[app] = r.skip(name, h[2], hexNotChecked)
			}
			for _, d := range mixDep.FindAllStringSubmatch(rest[len(h[0]):], -1) {
				deps = append(deps, [2]string{app, d[1]})
			}
		case "git":
			node[app] = r.skip(app, "", "a git dependency")
		case "path":
			node[app] = r.skip(app, "", "a local path")
		default:
			node[app] = r.skip(app, "", "not from a Hex repository")
		}
	}
	for _, d := range deps {
		r.graph.edge(node[d[0]], node[d[1]])
	}
	return r, sc.Err()
}
