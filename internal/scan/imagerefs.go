package scan

// The container images a folder's Dockerfiles and Compose files name, read here: a folder scan lists them, and
// with --images sends each name to SecurityContext's image scan.

import (
	"bufio"
	"bytes"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/projectdiscovery/vulnx/v2/internal/fsread"
)

// Image is a container image a folder names: its reference and the files that name it (relative paths).
// Unresolved is set when the reference holds a variable with no value given; Ref is then the text as written.
type Image struct {
	Ref        string   `json:"ref"`
	Files      []string `json:"files"`
	Unresolved bool     `json:"unresolved,omitempty"`
}

// imageVar is a variable in a Dockerfile or Compose file: ${NAME}, ${NAME:-default}, ${NAME-default},
// ${NAME:?error}, ${NAME?error}, ${NAME:+alternative}, ${NAME+alternative} or $NAME.
var imageVar = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

var nestedImageVar = regexp.MustCompile(`\$\{[^}]*\$\{`)

// expandImageVars expands the variables in s from vars and the defaults written in s; ok is false when a variable
// has neither.
func expandImageVars(s string, vars map[string]string) (string, bool) {
	if nestedImageVar.MatchString(s) {
		return s, false
	}
	ok := true
	out := imageVar.ReplaceAllStringFunc(s, func(m string) string {
		g := imageVar.FindStringSubmatch(m)
		name := g[1] + g[4]
		v, set := vars[name]
		set = set && (v != "" || !strings.HasPrefix(g[2], ":"))
		switch strings.TrimPrefix(g[2], ":") {
		case "-":
			if set {
				return v
			}
			return expandOperand(g[3], vars, m, &ok)
		case "+":
			if vars == nil {
				ok = false
				return m
			}
			if set {
				return expandOperand(g[3], vars, m, &ok)
			}
			return ""
		}
		if set {
			return v
		}
		ok = false
		return m
	})
	return out, ok
}

func expandOperand(operand string, vars map[string]string, m string, ok *bool) string {
	out, resolved := expandImageVars(operand, vars)
	if !resolved {
		*ok = false
		return m
	}
	return out
}

// dockerfileHeredoc is a here-document's opening at the start of the text (<<EOF, <<-EOF, <<"EOF", <<'123',
// <<'END-OF'), its delimiter the whole word: what the quotes hold (group 2 or 3), else the word up to a space or a
// shell operator (group 4).
var dockerfileHeredoc = regexp.MustCompile(`^<<(-?)(?:"([^"]+)"|'([^']+)'|([^\s"'<>|;&()]+))`)

// skipFlags is an instruction's text after its flags (--mount=..., --chmod=...), each flag ending at the first
// space outside quotes: --mount=type=cache,target="/tmp/my cache" is one flag.
func skipFlags(rest string) string {
	for {
		rest = strings.TrimLeft(rest, " \t")
		if !strings.HasPrefix(rest, "--") {
			return rest
		}
		quote := byte(0)
		i := 0
		for ; i < len(rest); i++ {
			c := rest[i]
			if quote != 0 {
				if c == '\\' && quote == '"' {
					i++
				} else if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
			} else if c == '\\' {
				i++
			} else if c == ' ' || c == '\t' {
				break
			}
		}
		rest = rest[min(i, len(rest)):]
	}
}

// heredocTabs marks a <<- delimiter in heredocDelimiters' list: a byte no delimiter word holds.
const heredocTabs = "\x00"

// heredocDelimiters is the delimiters of the here-documents a RUN, COPY or ADD line opens, given its text after
// the instruction: none in the JSON form (["echo", "<<EOF"] is an argument, as BuildKit reads it), and none inside
// quotes ("<<EOF" is text). A here-string (<<<) is none.
func heredocDelimiters(rest string) []string {
	rest = skipFlags(rest)
	if strings.HasPrefix(rest, "[") {
		return nil
	}
	var out []string
	quote := byte(0)
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '"' || c == '\'':
			quote = c
		case strings.HasPrefix(rest[i:], "<<<"):
			i += 2
		case c == '<' && (i == 0 || rest[i-1] != '<'):
			if m := dockerfileHeredoc.FindStringSubmatch(rest[i:]); m != nil {
				word := m[2] + m[3] + m[4]
				if m[1] == "-" {
					word = heredocTabs + word // <<-: its body's lines, the last too, may start with tabs
				}
				out = append(out, word)
				i += len(m[0]) - 1
			}
		}
	}
	return out
}

// dockerfileLines joins a Dockerfile's continued lines and drops its comments and the bodies of its here-documents
// (a script's or a file's lines, not instructions).
func dockerfileLines(raw []byte) []string {
	var lines, heredocs []string // heredocs: the delimiters still to come, in order
	var cur strings.Builder
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		if len(heredocs) > 0 {
			// the delimiter alone on its line, as written: only <<- lets tabs come before it
			end, text := heredocs[0], strings.TrimSuffix(sc.Text(), "\r")
			if tabs, ok := strings.CutPrefix(end, heredocTabs); ok {
				end, text = tabs, strings.TrimLeft(text, "\t")
			}
			if text == end {
				heredocs = heredocs[1:]
			}
			continue
		}
		line := strings.TrimRight(sc.Text(), " \t\r")
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if body, ok := strings.CutSuffix(line, `\`); ok {
			cur.WriteString(body + " ")
			continue
		}
		cur.WriteString(line)
		if s := strings.TrimSpace(cur.String()); s != "" {
			lines = append(lines, s)
			if f := strings.Fields(s); slices.Contains([]string{"RUN", "COPY", "ADD"}, strings.ToUpper(f[0])) {
				heredocs = append(heredocs, heredocDelimiters(s[len(f[0]):])...)
			}
		}
		cur.Reset()
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		lines = append(lines, s)
	}
	return lines
}

// dockerfileImages reads the images a Dockerfile's FROM lines name: a build stage's name is not an image, scratch
// is none, and an ARG's value fills a variable: the build argument given for it (args, from a Compose service that
// builds the Dockerfile), else its default. Only an ARG before the first FROM is one a FROM can use: one inside a
// stage is that stage's. A build argument the Dockerfile does not declare with ARG is not used, as docker build
// does not.
func dockerfileImages(raw []byte, args map[string]string) (refs, unresolved []string) {
	vars := map[string]string{} // the global ARGs
	stages := map[string]bool{}
	inStage := false
	add := func(list *[]string, s string) {
		if !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, line := range dockerfileLines(raw) {
		fields := strings.Fields(line)
		switch strings.ToUpper(fields[0]) {
		case "ARG":
			if inStage {
				continue
			}
			for _, f := range fields[1:] {
				// ARG NAME with no default leaves NAME to a build argument: unset here when none is given
				name, value, ok := strings.Cut(f, "=")
				if v, given := args[name]; given {
					vars[name] = v
				} else if ok {
					vars[name] = strings.Trim(value, `"'`)
				}
			}
		case "FROM":
			inStage = true
			args := fields[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "--") { // --platform=linux/amd64
				args = args[1:]
			}
			if len(args) == 0 {
				continue
			}
			image := args[0]
			ref, ok := expandImageVars(image, vars)
			switch {
			case !ok:
				add(&unresolved, image)
			case stages[strings.ToLower(ref)] || strings.EqualFold(ref, "scratch"):
				// an earlier stage, or no image at all
			default:
				add(&refs, ref)
			}
			if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
				stages[strings.ToLower(args[2])] = true
			}
		}
	}
	return refs, unresolved
}

// composeService is what a Compose file's service says about its image.
type composeService struct {
	Image      string `yaml:"image"`
	Build      any    `yaml:"build"`
	PullPolicy string `yaml:"pull_policy"`
}

func composeServices(raw []byte) (map[string]composeService, error) {
	var doc struct {
		Services map[string]composeService `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc.Services, nil
}

// composeImages reads the images a Compose file's services run, its variables expanded from env (the .env file
// beside it; nil with none). A service built here (with build:) runs what it builds, its image: only the tag that
// build is given, so it is not an image to pull; nor is another service's image: naming that tag, or one whose
// pull_policy is never or build.
func composeImages(raw []byte, env map[string]string) (refs, unresolved []string, err error) {
	services, err := composeServices(raw)
	if err != nil {
		return nil, nil, err
	}
	built := map[string]bool{}
	for _, s := range services {
		if s.Build != nil && s.Image != "" {
			ref, _ := expandImageVars(s.Image, env)
			built[ref] = true
		}
	}
	for _, name := range sortedKeys(services) {
		s := services[name]
		if s.Image == "" || s.Build != nil || s.PullPolicy == "never" || s.PullPolicy == "build" {
			continue
		}
		ref, ok := expandImageVars(s.Image, env)
		if built[ref] {
			continue
		}
		list := &refs
		if !ok {
			list, ref = &unresolved, s.Image
		}
		if !slices.Contains(*list, ref) {
			*list = append(*list, ref)
		}
	}
	return refs, unresolved, nil
}

// composeBuild is a Dockerfile a Compose service builds, relative to the Compose file's directory, and the build
// arguments it gives.
type composeBuild struct {
	context, dockerfile string
	args                map[string]string
}

// composeBuilds reads the Dockerfiles a Compose file's services build here and their build arguments, expanded
// from env. A remote context (a git or HTTP URL) or an inline Dockerfile builds nothing in the folder.
func composeBuilds(raw []byte, env map[string]string) []composeBuild {
	services, err := composeServices(raw)
	if err != nil {
		return nil
	}
	var out []composeBuild
	for _, name := range sortedKeys(services) {
		b := composeBuild{context: ".", dockerfile: "Dockerfile", args: map[string]string{}}
		switch build := services[name].Build.(type) {
		case string:
			b.context = build
		case map[string]any:
			if _, inline := build["dockerfile_inline"]; inline {
				continue
			}
			if c, ok := build["context"].(string); ok && c != "" {
				b.context = c
			}
			if d, ok := build["dockerfile"].(string); ok && d != "" {
				b.dockerfile = d
			}
			composeArgs(build["args"], env, b.args)
		default:
			continue
		}
		var ok bool
		if b.context, ok = expandImageVars(b.context, env); !ok || strings.Contains(b.context, "://") ||
			strings.HasPrefix(b.context, "git@") {
			continue
		}
		if b.dockerfile, ok = expandImageVars(b.dockerfile, env); !ok {
			continue
		}
		out = append(out, b)
	}
	return out
}

// composeArgs reads a build's args, a mapping or a list of NAME=value; a name with no value takes env's.
func composeArgs(args any, env, out map[string]string) {
	set := func(name string, value any, given bool) {
		v := fmt.Sprint(value)
		if !given || value == nil {
			var ok bool
			if v, ok = env[name]; !ok {
				return
			}
		}
		if v, ok := expandImageVars(v, env); ok {
			out[name] = v
		}
	}
	switch a := args.(type) {
	case map[string]any:
		for name, value := range a {
			set(name, value, true)
		}
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok {
				name, value, given := strings.Cut(s, "=")
				set(name, value, given)
			}
		}
	}
}

// composeEnv reads the .env file beside a Compose file (dir, relative to the folder root), which Compose takes its
// variables from: NAME=value lines, with export, quotes and comments as Compose reads them. nil when there is none,
// or it is a link out of the folder (its values would become image names in the output).
func composeEnv(root, dir string) map[string]string {
	raw, err := readInFolder(root, path.Join(filepath.ToSlash(dir), ".env"), fsread.MaxConfigFile)
	if err != nil {
		return nil
	}
	env := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(cleanText(raw)))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '\'' && strings.IndexByte(value[1:], '\'') >= 0 {
			env[name] = value[1 : 1+strings.IndexByte(value[1:], '\'')] // single quotes: literal
			continue
		}
		if len(value) >= 2 && value[0] == '"' && strings.IndexByte(value[1:], '"') >= 0 {
			value = value[1 : 1+strings.IndexByte(value[1:], '"')]
		} else if i := strings.Index(value, " #"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		// a value may use the variables set above it; one using a variable with no value is left unset
		if v, ok := expandImageVars(value, env); ok {
			env[name] = v
		}
	}
	return env
}

// dockerfileName is whether a file name is a Dockerfile's: Dockerfile, Containerfile, *.Dockerfile, Dockerfile.*.
func dockerfileName(name string) bool {
	n := strings.ToLower(name)
	// Dockerfile.dev as written: dockerfile.go is source code
	return n == "dockerfile" || n == "containerfile" || strings.HasSuffix(n, ".dockerfile") ||
		strings.HasPrefix(name, "Dockerfile.") || strings.HasPrefix(name, "Containerfile.")
}

// composeName is whether a file name is a Compose file's: compose.yaml, compose.*.yaml, docker-compose*.yaml (or
// .yml).
func composeName(name string) bool {
	n := strings.ToLower(name)
	if !strings.HasSuffix(n, ".yaml") && !strings.HasSuffix(n, ".yml") {
		return false
	}
	base := strings.TrimSuffix(strings.TrimSuffix(n, ".yaml"), ".yml")
	return base == "compose" || strings.HasPrefix(base, "compose.") || strings.HasPrefix(base, "docker-compose")
}
