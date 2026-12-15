package scan

import (
	"path/filepath"
	"strings"
	"testing"
)

// bunAgentLock is a trimmed copy of a real bun.lock (bun 1.3, lockfileVersion 1, with configVersion and trailing
// commas): packages nested under the one that needs another version, keyed by their node_modules path. A
// workspace member and a git dependency are added.
const bunAgentLock = `{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "neo-agent",
      "dependencies": {
        "@ai-sdk/amazon-bedrock": "3.0.84",
        "@ai-sdk/anthropic": "3.0.81",
        "@ai-sdk/provider": "3.0.8",
        "gitdep": "github:x/gitdep#abc123",
        "tool": "workspace:*",
      },
    },
    "packages/tool": {
      "name": "tool",
      "version": "0.1.0",
      "dependencies": {
        "json-schema": "^0.4.0",
      },
    },
  },
  "packages": {
    "@ai-sdk/amazon-bedrock": ["@ai-sdk/amazon-bedrock@3.0.84", "", { "dependencies": { "@ai-sdk/anthropic": "2.0.67", "@ai-sdk/provider": "2.0.1", "@ai-sdk/provider-utils": "3.0.21", "@smithy/eventstream-codec": "^4.0.1", "@smithy/util-utf8": "^4.0.0", "aws4fetch": "^1.0.20" }, "peerDependencies": { "zod": "^3.25.76 || ^4.1.8" } }, "sha512-D8ChXSfm2gu2R7dJ19c473jK5MDVrkp1f+D5TJEWv1ipv7Fb94x82M1qFAKgRWnS5/jGBO1IbhM+tBF+51qbCQ=="],
    "@ai-sdk/anthropic": ["@ai-sdk/anthropic@3.0.81", "", { "dependencies": { "@ai-sdk/provider": "3.0.10", "@ai-sdk/provider-utils": "4.0.27" }, "peerDependencies": { "zod": "^3.25.76 || ^4.1.8" } }, "sha512-B1JDd9Ugq9R5AgIaW3674lhGCMMYJcPUxnrZh8fzbGojgg4QvHFRv6eZahGQAUsmGHbcf74G9bdSBDLWQGY2GA=="],
    "@ai-sdk/provider": ["@ai-sdk/provider@3.0.8", "", { "dependencies": { "json-schema": "^0.4.0" } }, "sha512-oGMAgGoQdBXbZqNG0Ze56CHjDZ1IDYOwGYxYjO5KLSlz5HiNQ9udIXsPZ61VWaHGZ5XW/jyjmr6t2xz2jGVwbQ=="],
    "@ai-sdk/provider-utils": ["@ai-sdk/provider-utils@3.0.21", "", { "dependencies": { "@ai-sdk/provider": "2.0.1", "@standard-schema/spec": "^1.0.0", "eventsource-parser": "^3.0.6" }, "peerDependencies": { "zod": "^3.25.76 || ^4.1.8" } }, "sha512-veuMwTLxsgh31Jjn0SnBABnM1f7ebHhRWcV2ZuY3hP3iJDCZ8VXBaYqcHXoOQDqUXTCas08sKQcHyWK+zl882Q=="],
    "json-schema": ["json-schema@0.4.0", "", {}, "sha512-es94M3nTIfsEPisRafak+HDLfHXnKBhV3vU5eqPcS3flIWqcxJWgXHXiey3YrpaNsanY5ei1VoYEbOzijuq9BA=="],
    "@ai-sdk/amazon-bedrock/@ai-sdk/anthropic": ["@ai-sdk/anthropic@2.0.67", "", { "dependencies": { "@ai-sdk/provider": "2.0.1", "@ai-sdk/provider-utils": "3.0.21" }, "peerDependencies": { "zod": "^3.25.76 || ^4.1.8" } }, "sha512-hGtsfU1Dh1r9oBfctZy9+Wb8nSPiD8hBYIVYLGbFSPRrfliyBysJFaenHOGYR0Rd2R8O9ow2dxi05Qk5awerBw=="],
    "@ai-sdk/amazon-bedrock/@ai-sdk/provider": ["@ai-sdk/provider@2.0.1", "", { "dependencies": { "json-schema": "^0.4.0" } }, "sha512-KCUwswvsC5VsW2PWFqF8eJgSCu5Ysj7m1TxiHTVA6g7k360bk0RNQENT8KTMAYEs+8fWPD3Uu4dEmzGHc+jGng=="],
    "@ai-sdk/anthropic/@ai-sdk/provider": ["@ai-sdk/provider@3.0.10", "", { "dependencies": { "json-schema": "^0.4.0" } }, "sha512-Q3BZ27qfpYqnCYGvE3vt+Qi6LGOF9R5Nmzn+9JoM1lCRsD9mYaIhfJLkSunN48nfGXJ6n+XNV0J/XVpqGQl7Dw=="],
    "@ai-sdk/provider-utils/@ai-sdk/provider": ["@ai-sdk/provider@2.0.1", "", { "dependencies": { "json-schema": "^0.4.0" } }, "sha512-KCUwswvsC5VsW2PWFqF8eJgSCu5Ysj7m1TxiHTVA6g7k360bk0RNQENT8KTMAYEs+8fWPD3Uu4dEmzGHc+jGng=="],
    "gitdep": ["gitdep@github:x/gitdep#abc123", {}, "x-gitdep-abc123"],

    "tool": ["tool@workspace:packages/tool"],
  }
}
`

// TestBunLock reads bun.lock: registry packages checked, a git dependency not checked, a workspace member kept, and
// each dependency found where node would find it, nested first.
func TestBunLock(t *testing.T) {
	checkParsed(t, "bun.lock", bunAgentLock, []string{
		"pkg:npm/%40ai-sdk/amazon-bedrock@3.0.84", "pkg:npm/%40ai-sdk/anthropic@3.0.81", "pkg:npm/%40ai-sdk/anthropic@2.0.67",
		"pkg:npm/%40ai-sdk/provider@3.0.8", "pkg:npm/%40ai-sdk/provider@3.0.10", "pkg:npm/%40ai-sdk/provider@2.0.1",
		"pkg:npm/%40ai-sdk/provider-utils@3.0.21", "pkg:npm/json-schema@0.4.0",
	}, []string{"gitdep@: a git dependency"}, []string{"tool@0.1.0: a workspace member of this project"})
	bedrock := "pkg:npm/%40ai-sdk/amazon-bedrock@3.0.84"
	checkGraph(t, map[string]string{"bun.lock": bunAgentLock}, map[string]want{
		bedrock:                              {scope: ScopeDirect},
		"pkg:npm/%40ai-sdk/provider@3.0.8":   {scope: ScopeDirect},
		"pkg:npm/%40ai-sdk/anthropic@2.0.67": {ScopeTransitive, []string{bedrock}, ""},
		// anthropic@3.0.81's own provider-utils is trimmed from this copy, so it finds the top one
		"pkg:npm/%40ai-sdk/provider-utils@3.0.21": {ScopeTransitive, []string{bedrock, "pkg:npm/%40ai-sdk/anthropic@2.0.67",
			"pkg:npm/%40ai-sdk/anthropic@3.0.81"}, ""},
		// the copy nested under amazon-bedrock, for it and for what is nested beside it; provider-utils' own copy
		// is the same version
		"pkg:npm/%40ai-sdk/provider@2.0.1": {ScopeTransitive, []string{bedrock, "pkg:npm/%40ai-sdk/anthropic@2.0.67",
			"pkg:npm/%40ai-sdk/provider-utils@3.0.21"}, ""},
		"pkg:npm/%40ai-sdk/provider@3.0.10": {ScopeTransitive, []string{"pkg:npm/%40ai-sdk/anthropic@3.0.81"}, ""},
		"pkg:npm/json-schema@0.4.0": {ScopeDirect, []string{"pkg:npm/%40ai-sdk/provider@3.0.8", "pkg:npm/%40ai-sdk/provider@3.0.10",
			"pkg:npm/%40ai-sdk/provider@2.0.1", "vulnx:npm/tool@0.1.0"}, ""},
	})
}

// TestBunBinaryLockNotRead: bun.lockb, bun's binary lockfile, is listed as not read, unless bun.lock is beside it.
func TestBunBinaryLockNotRead(t *testing.T) {
	fakeHome(t)
	root := writeTree(t, map[string]string{"a/bun.lockb": "\x00bun-lockfile-format-v0\n", "b/bun.lockb": "\x00",
		"b/bun.lock": `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"ms": "2.1.3"}}}, "packages": {"ms": ["ms@2.1.3", "", {}, "sha512-x"]}}`})
	inv, err := Folder(t.Context(), root, FolderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	notRead := strings.Join(inv.NotRead, "\n")
	if !strings.Contains(notRead, filepath.ToSlash(filepath.Join("a", "bun.lockb"))+": bun's binary lockfile is not read") {
		t.Errorf("not read %q: want a/bun.lockb", inv.NotRead)
	}
	if strings.Contains(notRead, "b/bun.lockb") {
		t.Errorf("not read %q: b/bun.lockb has bun.lock beside it", inv.NotRead)
	}
}

// TestBunLockLocalAndDeep: a local tarball (bun 1.3 writes its path without file:) is not checked, and a key nested
// deeper than any node_modules is refused.
func TestBunLockLocalAndDeep(t *testing.T) {
	checkParsed(t, "bun.lock", `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"foo": "./foo.tgz", "bar": "bar.tgz", "ms": "2.1.3"}}},
		"packages": {"foo": ["foo@./foo.tgz", {}], "bar": ["bar@bar.tgz", {}], "ms": ["ms@2.1.3", "", {}, "sha512-x"],
			"pre": ["pre@1.2.3-build.tgz", "", {}, "sha512-y"], "baz": ["baz@1.0.0.tgz", {}]}}`,
		[]string{"pkg:npm/ms@2.1.3", "pkg:npm/pre@1.2.3-build.tgz"},
		[]string{"bar@: a local path", "baz@: a local path", "foo@: a local path"}, nil)
	deep := strings.Repeat("a/", bunMaxKeyDepth+1) + "a"
	if _, err := parseBunLock([]byte(`{"lockfileVersion": 1, "packages": {"` + deep + `": ["a@1.0.0", "", {}, "x"]}}`)); err == nil {
		t.Error("a key nested deeper than any node_modules was read")
	}
	if _, err := parseBunLock([]byte(`{"lockfileVersion": 1, "packages": {"@s/a/@s/b/c": ["c@1.0.0", "", {}, "x"]}}`)); err != nil {
		t.Errorf("a nested scoped key: %v", err)
	}
}
