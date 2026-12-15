package termtext

import (
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain text":               "plain text",
		"line one\nline\ttwo":      "line one\nline\ttwo",
		"\x1b[31mred\x1b[0m":       "[31mred[0m",
		"bell\a and \r return":     "bell and  return",
		"c1 \u009b control":        "c1  control",
		"evil\u202egnp.exe":        "evilgnp.exe",
		"zero\u200bwidth\u2066iso": "zerowidthiso",
		"café ünïcode 漢字":          "café ünïcode 漢字",
		"invalid \xff utf8":        "invalid  utf8",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestLine keeps a name on its line: a newline in a directory name cannot forge a "Not read" row.
func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		"plain/path":                         "plain/path",
		"x\n  Not read       FAKE: injected": `x\n  Not read       FAKE: injected`,
		"cr\rtab\there":                      `cr\rtab\there`,
		"\x1b[31mred\x1b[0m\u202e":           "[31mred[0m",
	} {
		if got := Line(in); got != want || strings.ContainsAny(got, "\n\r\t") {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}
