package scan

import "testing"

func TestExpandImageVarsOperators(t *testing.T) {
	vars := map[string]string{"SET": "1.0", "EMPTY": ""}
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"app:${TAG:?set TAG}", "app:${TAG:?set TAG}", false},
		{"app:${TAG?set TAG}", "app:${TAG?set TAG}", false},
		{"app:${SET:?set SET}", "app:1.0", true},
		{"app:${SET?set SET}", "app:1.0", true},
		{"app:${EMPTY:?set EMPTY}", "app:${EMPTY:?set EMPTY}", false},
		{"app:${EMPTY?set EMPTY}", "app:", true},
		{"app${TAG:+-debug}", "app", true},
		{"app${SET:+-debug}", "app-debug", true},
		{"app${EMPTY:+-debug}", "app", true},
		{"app${EMPTY+-debug}", "app-debug", true},
		{"app${TAG+-debug}", "app", true},
		{"app:${TAG:-latest}", "app:latest", true},
		{"app:${SET:-latest}", "app:1.0", true},
		{"app:${EMPTY:-latest}", "app:latest", true},
		{"app:${EMPTY-latest}", "app:", true},
		{"app${FLAVOR:+-${TAG}}", "app${FLAVOR:+-${TAG}}", false},
		{"app${SET:+-${SET}}", "app${SET:+-${SET}}", false},
		{"app:${SET:+$SET}", "app:1.0", true},
		{"app:${TAG:-$SET}", "app:1.0", true},
		{"app:${TAG:-$MISSING}", "app:${TAG:-$MISSING}", false},
		{"app:${SET:+$MISSING}", "app:${SET:+$MISSING}", false},
		{"app${FLAVOR:+${TAG}-$SET}", "app${FLAVOR:+${TAG}-$SET}", false},
	} {
		got, ok := expandImageVars(c.in, vars)
		if got != c.want || ok != c.ok {
			t.Errorf("expandImageVars(%q) = %q, %v, want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestExpandImageVarsUnknownEnvironment(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"alpine${FLAVOR:+-debug}", "alpine${FLAVOR:+-debug}", false},
		{"alpine${FLAVOR+-debug}", "alpine${FLAVOR+-debug}", false},
		{"alpine:${TAG:-3.20}", "alpine:3.20", true},
	} {
		got, ok := expandImageVars(c.in, nil)
		if got != c.want || ok != c.ok {
			t.Errorf("expandImageVars(%q, nil) = %q, %v, want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestComposeImagesRequiredVariable(t *testing.T) {
	raw := "services:\n  web:\n    image: registry.example.com/app:${TAG:?set TAG}\n"
	refs, unresolved, err := composeImages([]byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 0 || len(unresolved) != 1 || unresolved[0] != "registry.example.com/app:${TAG:?set TAG}" {
		t.Errorf("refs = %v, unresolved = %v, want the reference unresolved", refs, unresolved)
	}
}
