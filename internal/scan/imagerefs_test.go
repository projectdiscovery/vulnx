package scan

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestDockerfileImages reads FROM lines: build stages are not images, scratch is none, --platform is passed over,
// ARG defaults fill variables, a digest stays, and a variable with no value is unresolved.
func TestDockerfileImages(t *testing.T) {
	refs, unresolved := dockerfileImages([]byte(`# syntax=docker/dockerfile:1
ARG GO_VERSION=1.22
ARG BASE="debian:12-slim"
ARG REGISTRY
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS builder
RUN go build -o /app . \
    && echo built
FROM builder AS test
FROM ${BASE}
COPY --from=builder /app /app
FROM scratch AS final
FROM gcr.io/distroless/static@sha256:aa11bb
FROM ${REGISTRY}/tools:1
FROM ${MISSING:-alpine:3.20}
from Builder
`), nil)
	if want := []string{"golang:1.22-alpine", "debian:12-slim", "gcr.io/distroless/static@sha256:aa11bb", "alpine:3.20"}; !slices.Equal(refs, want) {
		t.Errorf("refs %q, want %q", refs, want)
	}
	if want := []string{"${REGISTRY}/tools:1"}; !slices.Equal(unresolved, want) {
		t.Errorf("unresolved %q, want %q", unresolved, want)
	}
}

// TestComposeImages reads services' images, with ${VAR:-default} resolved and a service built here left out.
func TestComposeImages(t *testing.T) {
	refs, unresolved, err := composeImages([]byte(`services:
  db:
    image: postgres:16
  cache:
    image: "redis:${REDIS_TAG:-7}"
  app:
    build: .
    image: myorg/app:dev
  worker:
    build:
      context: ./worker
  private:
    image: ${REGISTRY}/private:1
  web:
    image: nginx:${NGINX-1.27}
  again:
    image: postgres:16
`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"postgres:16", "redis:7", "nginx:1.27"}; !slices.Equal(refs, want) {
		t.Errorf("refs %q, want %q", refs, want)
	}
	if want := []string{"${REGISTRY}/private:1"}; !slices.Equal(unresolved, want) {
		t.Errorf("unresolved %q, want %q", unresolved, want)
	}
	if _, _, err := composeImages([]byte("services: ["), nil); err == nil {
		t.Error("a broken compose file")
	}
}

func TestImageFileNames(t *testing.T) {
	for name, want := range map[string]bool{"Dockerfile": true, "Containerfile": true, "api.Dockerfile": true, "Dockerfile.dev": true,
		"dockerfile.go": false, "Makefile": false} {
		if dockerfileName(name) != want {
			t.Errorf("dockerfile %s", name)
		}
	}
	for name, want := range map[string]bool{"compose.yaml": true, "compose.yml": true, "compose.override.yaml": true,
		"docker-compose.yml": true, "docker-compose.prod.yaml": true, "composer.json": false, "compose.json": false} {
		if composeName(name) != want {
			t.Errorf("compose %s", name)
		}
	}
}

// TestDockerfileCRLF reads a Dockerfile with Windows line endings, continued lines included.
func TestDockerfileCRLF(t *testing.T) {
	refs, _ := dockerfileImages([]byte("ARG V=3.20\r\nFROM alpine:${V} AS b\r\nRUN a \\\r\n  && b\r\nFROM b\r\n"), nil)
	if !slices.Equal(refs, []string{"alpine:3.20"}) {
		t.Errorf("%q", refs)
	}
}

// TestFolderComposeImages: a Compose file's variables come from the .env beside it, a Dockerfile it builds gets its
// build arguments, and an image that a service in it builds, or that is never pulled, is not listed.
func TestFolderComposeImages(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"docker-compose.yml": `services:
  snuba:
    image: $SNUBA_IMAGE
  sentry:
    image: "${SENTRY_IMAGE}"
  clickhouse:
    build:
      context: ./clickhouse
      args:
        BASE_IMAGE: "${CH_BASE:-clickhouse/clickhouse-server:26.8}"
        UNUSED: x
  relay:
    build:
      context: relay
      dockerfile: relay.Dockerfile
      args: ["RELAY_BASE=getsentry/relay:1", "FROM_ENV"]
  base:
    build: .
    image: warehouse:docker-compose
  web:
    image: warehouse:docker-compose
  local:
    image: mine:dev
    pull_policy: never
  db:
    image: postgres:16
`,
		".env":                   "# comment\nSNUBA_IMAGE=ghcr.io/getsentry/snuba:nightly\nexport SENTRY_IMAGE=\"ghcr.io/getsentry/sentry:nightly\" # c\nDEBIAN=debian\nFROM_ENV=${DEBIAN}:12\nLATER=$UNSET/x\n",
		"aaa/Dockerfile":         "FROM ${BASE_IMAGE}\n", // built by nothing: stays unresolved
		"clickhouse/Dockerfile":  "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n",
		"relay/relay.Dockerfile": "ARG RELAY_BASE=wrong:0\nARG FROM_ENV\nFROM ${RELAY_BASE}\nFROM ${FROM_ENV}\n",
		"Dockerfile":             "FROM python:3.12\n",
	})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, im := range inv.Images {
		got[im.Ref] = im.Unresolved
	}
	want := map[string]bool{"${BASE_IMAGE}": true, "clickhouse/clickhouse-server:26.8": false, "getsentry/relay:1": false,
		"debian:12": false, "python:3.12": false, "ghcr.io/getsentry/snuba:nightly": false,
		"ghcr.io/getsentry/sentry:nightly": false, "postgres:16": false}
	if len(got) != len(want) {
		t.Errorf("images %v\nwant %v", got, want)
	}
	for ref, open := range want {
		if o, ok := got[ref]; !ok || o != open {
			t.Errorf("image %s: %v, %v", ref, o, ok)
		}
	}
}

// TestDockerfileHeredocAndStageArgs: a here-document's lines are not instructions, and an ARG inside a stage does not
// change what a later FROM reads (only the ARGs before the first FROM do, a build argument given for one included).
func TestDockerfileHeredocAndStageArgs(t *testing.T) {
	refs, unresolved := dockerfileImages([]byte(`ARG BASE=alpine:3.20
ARG TOOLS
FROM ${BASE} AS build
RUN <<EOF
FROM evil:1
EOF
COPY <<-"A" /a <<B /b
	FROM evil:2
	A
FROM evil:3
B
RUN cat <<<"FROM x" > /dev/null
ARG BASE=ubuntu:24.04
ARG LOCAL=debian:12
FROM ${BASE}
FROM ${LOCAL}
FROM ${TOOLS}
`), map[string]string{"TOOLS": "busybox:1"})
	if want := []string{"alpine:3.20", "busybox:1"}; !slices.Equal(refs, want) {
		t.Errorf("refs %q, want %q", refs, want)
	}
	if want := []string{"${LOCAL}"}; !slices.Equal(unresolved, want) {
		t.Errorf("unresolved %q, want %q", unresolved, want)
	}
}

// TestFolderComposeBuildPaths: a Compose build's Dockerfile is found under an absolute context, and one not named
// like a Dockerfile is read for its images too; a .env linked out of the folder is not read.
func TestFolderComposeBuildPaths(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	outside := writeTree(t, map[string]string{".env": "SECRET=s3cr3t\n"})
	root := writeTree(t, map[string]string{
		"app/Dockerfile":  "ARG BASE\nFROM ${BASE}\n",
		"build/base.txt":  "FROM node:22\n",
		"other/README.md": "FROM not:read\n",
	})
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	compose := "services:\n  app:\n    build:\n      context: " + filepath.Join(real, "app") + "\n      args:\n        BASE: python:3.13\n" +
		"  base:\n    build:\n      context: .\n      dockerfile: build/base.txt\n  leak:\n    image: ${SECRET}\n"
	if err := os.WriteFile(filepath.Join(root, "compose.yaml"), []byte(compose), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, ".env"), filepath.Join(root, ".env")); err != nil {
		t.Fatal(err)
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, im := range inv.Images {
		got[im.Ref] = im.Unresolved
	}
	want := map[string]bool{"python:3.13": false, "node:22": false, "${SECRET}": true}
	if !maps.Equal(got, want) {
		t.Errorf("images %v, want %v", got, want)
	}
}

// TestFolderComposeBuildNotRead: a Compose build's Dockerfile outside the folder is not read and is said so, and so
// is one that does not exist; neither is skipped in silence.
func TestFolderComposeBuildNotRead(t *testing.T) {
	fakeHome(t)
	parent := t.TempDir()
	if err := os.MkdirAll(filepath.Join(parent, "outside"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "outside", "custom.txt"), []byte("FROM secret:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "repo")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	compose := "services:\n  out:\n    build:\n      context: .\n      dockerfile: ../outside/custom.txt\n" +
		"  gone:\n    build:\n      context: .\n      dockerfile: missing.txt\n"
	if err := os.WriteFile(filepath.Join(root, "compose.yaml"), []byte(compose), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Images) != 0 {
		t.Errorf("images %v: nothing outside the folder is read", inv.Images)
	}
	notRead := strings.Join(inv.NotRead, "\n")
	for _, want := range []string{"compose.yaml: the Dockerfile a build names, ../outside/custom.txt, is outside the folder",
		"compose.yaml: the Dockerfile a build names, missing.txt, does not exist"} {
		if !strings.Contains(notRead, want) {
			t.Errorf("not read %q, want %q", inv.NotRead, want)
		}
	}
}

// TestFolderComposeBuildNotReadWhy: a Compose build's Dockerfile that is a link to nothing does not exist (it is
// not outside the folder), and one that cannot be looked at is said with why.
func TestFolderComposeBuildNotReadWhy(t *testing.T) {
	skipOnWindows(t)
	fakeHome(t)
	root := writeTree(t, map[string]string{
		"compose.yaml": "services:\n  gone:\n    build:\n      context: .\n      dockerfile: dangling.txt\n" +
			"  shut:\n    build:\n      context: locked\n      dockerfile: custom.txt\n",
		"locked/custom.txt": "FROM secret:1\n",
	})
	if err := os.Symlink("nowhere.txt", filepath.Join(root, "dangling.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) })
	if _, err := os.Stat(filepath.Join(root, "locked", "custom.txt")); err == nil {
		t.Skip("running as a user a mode 000 directory does not stop")
	}
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	notRead := strings.Join(inv.NotRead, "\n")
	for _, want := range []string{"compose.yaml: the Dockerfile a build names, dangling.txt, does not exist",
		"compose.yaml: the Dockerfile a build names, locked/custom.txt: permission denied"} {
		if !strings.Contains(notRead, want) {
			t.Errorf("not read %q, want %q", inv.NotRead, want)
		}
	}
}

// TestReadImagesCancelled: a scan cancelled after its walk does not read on as if it were not.
func TestReadImagesCancelled(t *testing.T) {
	root := writeTree(t, map[string]string{"Dockerfile": "FROM alpine:3.20\n"})
	w := &folderWalk{h: newHostReader(root, runtime.GOOS), root: root,
		imageFiles: []imageFile{{path: filepath.Join(root, "Dockerfile"), rel: "Dockerfile", dockerfile: true}}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.readImages(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
	if len(w.h.inv.Images) != 0 {
		t.Errorf("images %v", w.h.inv.Images)
	}
}

// TestDockerfileHeredocLiteralText: "<<EOF" in a JSON-form instruction or inside quotes opens no here-document, so
// the lines after it are still read; real here-documents (quoted delimiters, flags, two on a line) still are.
func TestDockerfileHeredocLiteralText(t *testing.T) {
	raw := `FROM alpine:3.20
RUN ["echo", "<<EOF"]
FROM busybox:1
RUN echo "<<EOF" && echo '<<X' && cat <<< "here-string"
FROM debian:12
RUN --mount=type=cache,target=/c <<"ONE" cat <<-TWO
FROM not-an-image:1
ONE
FROM not-an-image:2
TWO
FROM ubuntu:24.04
COPY <<'123' /tmp/Dockerfile
FROM not-an-image:3
123
RUN --mount=type=cache,target="/tmp/my cache" <<EOF
FROM not-an-image:4
EOF
FROM fedora:41
COPY <<'123' /tmp/example
  123
FROM not-an-image:5
123
RUN cat <<-TABS
		FROM not-an-image:6
	TABS
FROM rockylinux:9
COPY <<'END-OF' /tmp/file
END
FROM not-an-image:7
END-OF
RUN cat <<'-x'
FROM not-an-image:8
-x
FROM almalinux:9
`
	refs, _ := dockerfileImages([]byte(raw), nil)
	want := []string{"alpine:3.20", "busybox:1", "debian:12", "ubuntu:24.04", "fedora:41", "rockylinux:9", "almalinux:9"}
	if !slices.Equal(refs, want) {
		t.Errorf("refs %v, want %v", refs, want)
	}
}
