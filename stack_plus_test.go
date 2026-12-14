package vulnx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An API that echoes %2B as '+' still answers each entry under the input vulnx sent.
func TestCheckManyKeepsSentSpellingOfPlus(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Packages []string `json:"packages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = body.Packages
		items := []map[string]any{}
		for _, p := range body.Packages {
			items = append(items, map[string]any{"input": strings.ReplaceAll(p, "%2B", "+"), "status": "clean", "seen": "version"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total": len(items), "items": items})
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	entries := []string{"pkg:deb/debian/bash@5.2.15-2%2Bb8?arch=arm64&distro=debian-12", "pkg:npm/left-pad@1.3.0"}
	res, err := c.CheckMany(context.Background(), entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != entries[0] {
		t.Fatalf("sent %v", got)
	}
	for i, it := range res.Items {
		if it.Input != entries[i] {
			t.Errorf("item %d input %q, want %q", i, it.Input, entries[i])
		}
	}
}
