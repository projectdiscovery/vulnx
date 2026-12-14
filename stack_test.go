package vulnx

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
)

func TestNormalizeCheckEntry(t *testing.T) {
	cases := map[string]string{
		"apache:tomcat@8.5.62":                             "cpe:2.3:a:apache:tomcat:8.5.62:*:*:*:*:*:*:*",
		"jquery/jquery@1.11.3":                             "cpe:2.3:a:jquery:jquery:1.11.3:*:*:*:*:*:*:*",
		"npm/lodash@4.17.20":                               "npm/lodash@4.17.20",
		"pypi/django@3.2.0":                                "pypi/django@3.2.0",
		"pkg:npm/lodash@4.17.20":                           "pkg:npm/lodash@4.17.20",
		"cpe:2.3:a:x:y:1:*:*:*:*:*:*:*":                    "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*",
		"maven/org.apache.logging.log4j:log4j-core@2.14.1": "maven/org.apache.logging.log4j:log4j-core@2.14.1",
	}
	for in, want := range cases {
		if got := NormalizeCheckEntry(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestSBOMEntries(t *testing.T) {
	cdx := `{"bomFormat":"CycloneDX","components":[
	  {"purl":"pkg:npm/a@1"},
	  {"cpe":"cpe:2.3:a:apache:tomcat:8.5.62:*:*:*:*:*:*:*"},
	  {"purl":"pkg:npm/a@1"},
	  {"name":"nothing"},
	  {"purl":"pkg:maven/g/b@2","components":[{"purl":"pkg:npm/nested@3"}]}]}`
	e, f, ok := SBOMEntries([]byte(cdx))
	if !ok || f != "cyclonedx" || strings.Join(e, ",") != "pkg:npm/a@1,cpe:2.3:a:apache:tomcat:8.5.62:*:*:*:*:*:*:*,pkg:maven/g/b@2,pkg:npm/nested@3" {
		t.Errorf("cyclonedx: %v %s %v", e, f, ok)
	}
	spdx := `{"spdxVersion":"SPDX-2.3","packages":[
	  {"externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"},{"referenceType":"purl","referenceLocator":"pkg:pypi/r@2"}]},
	  {"externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}`
	e, f, ok = SBOMEntries([]byte(spdx))
	if !ok || f != "spdx" || strings.Join(e, ",") != "pkg:pypi/r@2,cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" {
		t.Errorf("spdx: %v %s %v", e, f, ok)
	}
	if _, _, ok := SBOMEntries([]byte(`{"lockfileVersion":3,"packages":{}}`)); ok {
		t.Error("a package-lock.json read as an SBOM")
	}
	if _, _, ok := SBOMEntries([]byte("services:\n  web:\n")); ok {
		t.Error("YAML read as an SBOM")
	}
}

func TestPackageURLAndFixes(t *testing.T) {
	for _, c := range []struct {
		it   StackItem
		want string
	}{
		{StackItem{Input: "npm/lodash@4.17.20", Package: "npm/lodash", Version: "4.17.20"}, "pkg:npm/lodash@4.17.20"},
		{StackItem{Input: "x", Package: "npm/@babel/core", Version: "7.0.0"}, "pkg:npm/%40babel/core@7.0.0"},
		{StackItem{Input: "x", Package: "maven/org.a:b", Version: "1"}, "pkg:maven/org.a/b@1"},
		{StackItem{Input: "x", Package: "go/github.com/a/b", Version: "v1.0.0"}, "pkg:golang/github.com/a/b@v1.0.0"},
		{StackItem{Input: "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*", Package: "cpe/x:y", Version: "1"}, "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"},
	} {
		if got := c.it.PackageURL(); got != c.want {
			t.Errorf("%+v: %s, want %s", c.it, got, c.want)
		}
	}
	if got := fixedVersions([]any{"2.31.0", "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"}); got != "2.31.0" {
		t.Errorf("fixedVersions dropped no commit: %q", got)
	}
	if got := fixedVersions("1.2.6"); got != "1.2.6" {
		t.Errorf("fixedVersions(string): %q", got)
	}
}

// pagingServer answers a list two items a page with a cursor (or, cursorless, cut with none), counting requests;
// staleOnce answers the first cursor with the API's invalid-cursor 400.
func pagingServer(t *testing.T, cursorless, staleOnce bool) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	stale := staleOnce
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		raw, _ := io.ReadAll(r.Body)
		var body struct{ Packages []string }
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Error(err)
		}
		offset := 0
		if c := r.URL.Query().Get("cursor"); c != "" {
			if stale {
				stale = false
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error": "invalid cursor", "field": "cursor"}`))
				return
			}
			_, _ = fmt.Sscan(c, &offset)
		}
		end := min(offset+2, len(body.Packages))
		if cursorless && len(body.Packages) > 2 {
			end = 1 // cut, with no way to the rest
		}
		page := map[string]any{"total": len(body.Packages), "truncated": end < len(body.Packages),
			"summary": map[string]any{"packages": len(body.Packages)}}
		var items []map[string]string
		for _, p := range body.Packages[offset:end] {
			items = append(items, map[string]string{"input": p, "status": "clean"})
		}
		page["items"] = items
		if end < len(body.Packages) && !cursorless {
			page["cursor"] = fmt.Sprint(end)
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestCheckFollowsTheCursor(t *testing.T) {
	entries := []string{"pkg:npm/a@1", "pkg:npm/b@1", "pkg:npm/c@1", "pkg:npm/d@1", "pkg:npm/e@1"}
	for _, c := range []struct {
		name              string
		cursorless, stale bool
		requests          int
	}{
		{"pages", false, false, 3},                // 2 + 2 + 1
		{"stale cursor restarts", false, true, 5}, // page, stale 400, then 3 pages again
		{"no cursor splits", true, false, 5},      // all cut -> [a b] whole, [c d e] cut -> [c], [d e]
	} {
		srv, calls := pagingServer(t, c.cursorless, c.stale)
		cl, err := New(WithBaseURL(srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		res, err := cl.CheckMany(context.Background(), entries)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []string
		for _, it := range res.Items {
			got = append(got, it.Input)
		}
		if strings.Join(got, ",") != strings.Join(entries, ",") || *calls != c.requests {
			t.Errorf("%s: %d requests, items %v", c.name, *calls, got)
		}
		if !c.cursorless && (res.Total != 5 || res.Summary.Packages != 5) {
			t.Errorf("%s: total %d, summary %d: the first page's, once", c.name, res.Total, res.Summary.Packages)
		}
	}
}

// TestCheckCompact sends a gzip body asking for a compact answer and turns its refs back into whole rows.
func TestCheckCompact(t *testing.T) {
	var gotCompact bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") != "gzip" {
			t.Error("no gzip body")
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Packages []string
			Compact  bool
		}
		if err := json.NewDecoder(zr).Decode(&body); err != nil {
			t.Fatal(err)
		}
		gotCompact = body.Compact
		_, _ = w.Write([]byte(`{"total": 3, "summary": {"packages": 3, "affected": 2},
			"items": [
				{"input": "pkg:npm/a@1", "package": "npm/a", "status": "affected", "advisory_rows": [{"ref": "a1", "fixed_in": ["2"]}]},
				{"input": "pkg:npm/a@1.5", "package": "npm/a", "status": "affected", "advisory_rows": [{"ref": "a1", "fixed_in": ["2"], "ranges": ["< 2"]}]},
				{"input": "pkg:npm/b@1", "package": "npm/b", "status": "clean"}],
			"advisories": {"a1": {"advisory_id": "GHSA-x", "cve": "CVE-2026-1", "severity": "high",
				"exploitation": {"known_exploited": true}}}}`))
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]string, 1200) // more than a plain request takes
	for i := range entries {
		entries[i] = fmt.Sprintf("pkg:npm/p%d@1", i)
	}
	res, err := c.CheckManyWith(context.Background(), entries, CheckOptions{Compact: true})
	if err != nil || !gotCompact {
		t.Fatalf("err %v, compact %v", err, gotCompact)
	}
	row := res.Items[1].AdvisoryRows[0]
	if row.Ref != "" || row.AdvisoryID != "GHSA-x" || row.CVE != "CVE-2026-1" || row.Exploit == nil || !row.Exploit.KnownExploited ||
		fmt.Sprint(row.Ranges) != "[< 2]" || fmt.Sprint(res.Items[0].AdvisoryRows[0].Ranges) != "[]" {
		t.Errorf("rows not expanded: %+v / %+v", res.Items[0].AdvisoryRows[0], row)
	}
}

// TestCheckCompactFallback asks the plain way, MaxCheckEntries a request, when the API refuses a compact check.
func TestCheckCompactFallback(t *testing.T) {
	plain := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") == "gzip" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "the body must be JSON", "field": "body"}`))
			return
		}
		plain++
		var body struct{ Packages []string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{"total": len(body.Packages), "items": []map[string]string{}})
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]string, 1200)
	for i := range entries {
		entries[i] = fmt.Sprintf("pkg:npm/p%d@1", i)
	}
	if _, err := c.CheckManyWith(context.Background(), entries, CheckOptions{Compact: true}); err != nil || plain != 3 {
		t.Fatalf("err %v, plain requests %d (want 3 of 500)", err, plain)
	}
}

// TestCheckExtensions reads the removals an API that judges editor extensions answers, and says "not checked",
// with no error, for one that refuses the type.
func TestCheckExtensions(t *testing.T) {
	knows, unavailable := true, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unavailable {
			if _, err := w.Write([]byte(`{"total": 1, "items": [{"input": "pkg:vscode-extension/evil/stealer@1.0.0",
				"status": "undetermined", "reason": "extension_removals_unavailable"}]}`)); err != nil {
				t.Error(err)
			}
			return
		}
		if !knows {
			w.WriteHeader(http.StatusBadRequest)
			if _, err := w.Write([]byte(`{"error": "packages: unknown purl type 'vscode-extension'", "field": "packages"}`)); err != nil {
				t.Error(err)
			}
			return
		}
		if _, err := w.Write([]byte(`{"total": 1, "summary": {"packages": 1, "affected": 1, "malicious": 1}, "items": [
			{"input": "pkg:vscode-extension/evil/stealer@1.0.0", "status": "affected", "malicious": true, "note": "removed",
			 "removed": [{"marketplace": "vs-marketplace", "type": "Malware", "tier": "malicious", "removed_at": "2026-10-02"}]}]}`)); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	entries := []string{"pkg:vscode-extension/evil/stealer@1.0.0"}
	res, checked, err := c.CheckExtensions(context.Background(), entries)
	if err != nil || !checked || len(res.Items) != 1 || !res.Items[0].Malicious ||
		res.Items[0].Removed[0] != (StackRemoval{Marketplace: "vs-marketplace", Type: "Malware", Tier: "malicious", RemovedAt: "2026-10-02"}) {
		t.Fatalf("err %v checked %v res %+v", err, checked, res)
	}
	knows = false
	if res, checked, err = c.CheckExtensions(context.Background(), entries); err != nil || checked || len(res.Items) != 0 {
		t.Fatalf("an API without the type: err %v checked %v", err, checked)
	}
	knows, unavailable = true, true
	if res, checked, err = c.CheckExtensions(context.Background(), entries); err != nil || checked || len(res.Items) != 0 {
		t.Fatalf("an API with no removal lists: err %v checked %v", err, checked)
	}
	if _, checked, err = c.CheckExtensions(context.Background(), nil); err != nil || !checked {
		t.Fatalf("nothing to check: err %v checked %v", err, checked)
	}
}

// TestShareFile uploads with a one-day expiry where the API can expire stacks, and does not send the file where
// it cannot.
func TestShareFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "host.cdx.json")
	if err := os.WriteFile(file, []byte(`{"bomFormat":"CycloneDX","components":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, supported := range []bool{true, false} {
		uploads, specs, field := 0, 0, ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/openapi.json" {
				specs++
				// the JSON body takes expires_in (with save) in both: only the upload's form decides
				json := `{"paths": {"/v1/stack": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"expires_in": {}}}}`
				if supported {
					json += `, "multipart/form-data": {"schema": {"properties": {"file": {}, "expires_in": {}}}}`
				}
				_, _ = w.Write([]byte(json + `}}}}}}`))
				return
			}
			uploads++
			field = r.FormValue("expires_in")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"found": true, "id": "abc", "status": "queued", "expires_at": "2026-11-12T15:00:00Z"}`))
		}))
		c, err := New(WithBaseURL(srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		// as the CLI does: asked before the scan, and again by ShareFile before the upload
		if err := c.StackExpirySupported(context.Background()); (err == nil) != supported {
			t.Errorf("supported %v: %v", supported, err)
		}
		id, expiresAt, err := c.ShareFile(context.Background(), file, 24*time.Hour)
		srv.Close()
		if specs != 1 {
			t.Errorf("the API description was read %d times", specs)
		}
		if supported && (err != nil || id != "abc" || expiresAt != "2026-11-12T15:00:00Z" || field != "86400" || uploads != 1) {
			t.Errorf("supported: id %q expires %q field %q uploads %d err %v", id, expiresAt, field, uploads, err)
		}
		if !supported && (!errors.Is(err, ErrExpiryUnsupported) || uploads != 0) {
			t.Errorf("unsupported: uploads %d err %v", uploads, err)
		}
	}
}

// TestProductsByRepository reads the products per repository, and reports an API without the lookup as unsupported.
func TestProductsByRepository(t *testing.T) {
	old := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if old {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "unknown query parameter(s) ['repository']", "field": "query"}`))
			return
		}
		if r.URL.Query().Get("repository") != "unicode-org/icu,google/brotli" {
			t.Errorf("query %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"items": [
			{"product": "icu-project:international_components_for_unicode", "repositories": ["unicode-org/icu"], "repositories_total": 1},
			{"product": "unicode:international_components_for_unicode", "repositories": ["unicode-org/icu"], "repositories_total": 1},
			{"product": "other:suite", "repositories": ["google/brotli"], "repositories_total": 2},
			{"product": "google:brotli", "repositories": ["google/brotli"], "repositories_total": 1}], "cursor": null}`))
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	products, supported, err := c.ProductsByRepository(context.Background(), []string{"unicode-org/icu", "google/brotli"})
	if err != nil || !supported || len(products["unicode-org/icu"]) != 2 || strings.Join(products["google/brotli"], ",") != "google:brotli" { // not the product that lists two
		t.Errorf("%v %v %v", products, supported, err)
	}
	old = true
	if _, supported, err := c.ProductsByRepository(context.Background(), []string{"a/b"}); err != nil || supported {
		t.Errorf("an API without the lookup: supported %v err %v", supported, err)
	}
}

// TestCheckFunctionsFallback asks for function lists, and on an API that rejects the field answers without them,
// asking for them once: a compact request refused for the field is not taken as a refusal of compact answers.
func TestCheckFunctionsFallback(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err == nil && r.Header.Get("Content-Encoding") == "gzip" {
			var zr *gzip.Reader
			if zr, err = gzip.NewReader(bytes.NewReader(raw)); err == nil {
				raw, err = io.ReadAll(zr)
			}
		}
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		if strings.Contains(string(raw), `"functions"`) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "unknown body field(s) ['functions']", "field": "body"}`))
			return
		}
		_, _ = w.Write([]byte(`{"total": 1, "items": [{"input": "pkg:npm/a@1", "status": "clean"}]}`))
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	for _, compact := range []bool{false, true} {
		mu.Lock()
		bodies = nil
		mu.Unlock()
		res, err := c.CheckManyWith(context.Background(), []string{"pkg:npm/a@1"}, CheckOptions{Functions: true, Compact: compact})
		mu.Lock()
		got := slices.Clone(bodies)
		mu.Unlock()
		if err != nil || !res.FunctionsUnavailable || len(res.Items) != 1 || len(got) != 2 || !strings.Contains(got[1], `"compact"`) == compact {
			t.Fatalf("compact %v: err %v, unavailable %v, items %d, requests %q", compact, err, res.FunctionsUnavailable, len(res.Items), got)
		}
	}
}

// TestWaitStackTransient rides out a 502 and a dropped answer while a stack is read, and stops on a 400.
func TestWaitStackTransient(t *testing.T) {
	var mu sync.Mutex
	calls, refuse := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n, no := calls, refuse
		mu.Unlock()
		switch {
		case no:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "invalid id"}`))
		case n == 1:
			w.WriteHeader(http.StatusBadGateway)
		case n == 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte(`{"id": "abc", "status": "ready", "total": 1, "items": [{"input": "pkg:npm/a@1", "status": "clean"}]}`))
		}
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := c.WaitStack(ctx, "abc", nil)
	if err != nil || len(res.Items) != 1 {
		t.Fatalf("err %v, items %d, calls %d", err, len(res.Items), calls)
	}
	mu.Lock()
	refuse, calls = true, 0
	mu.Unlock()
	if _, err := c.WaitStack(ctx, "abc", nil); !errors.Is(err, ErrBadRequest) || calls != 1 {
		t.Fatalf("a refusal is not retried: err %v, calls %d", err, calls)
	}
}

// TestCountVerdicts counts a package the index has no record of as unseen, not clean as well: the counts are
// disjoint and add up.
func TestCountVerdicts(t *testing.T) {
	res := StackResult{Total: 4, Summary: StackSummary{Packages: 4, Clean: 3, Unseen: 1, Affected: 1}, Items: []StackItem{
		{Status: "clean", Seen: "none"}, {Status: "clean", Seen: "package"}, {Status: "affected", Seen: "version"}, {Status: "unseen"}}}
	countVerdicts(&res)
	if s := res.Summary; s.Packages != 4 || s.Clean != 1 || s.Unseen != 2 || s.Affected != 1 || s.Undetermined != 0 {
		t.Errorf("%+v", s)
	}
	partial := StackResult{Total: 9, Summary: StackSummary{Clean: 7}, Items: []StackItem{{Status: "clean", Seen: "none"}}}
	if countVerdicts(&partial); partial.Summary.Clean != 7 {
		t.Error("a partial result's summary was recounted from a part of its items")
	}
}

// TestWaitStackFailed says why a stored stack failed when the API does.
func TestWaitStackFailed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id": "x", "status": "failed", "error": "the registry refused the image: it is private or does not exist"}`))
	}))
	defer srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.WaitStack(context.Background(), "x", nil)
	if !errors.Is(err, ErrStackFailed) || !strings.Contains(err.Error(), "the registry refused the image") {
		t.Errorf("%v", err)
	}
}

// TestRequestFailedOnce says "request failed" once: the client wraps a failed request, and the stack calls return
// its error as it is.
func TestRequestFailedOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	c, err := New(WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.CheckMany(context.Background(), []string{"npm/a@1"})
	if !errors.Is(err, ErrRequestFailed) || strings.Count(err.Error(), "request failed") != 1 {
		t.Errorf("%v", err)
	}
}

// chunkServer answers a compact check from the entries alone, so one request over a list and several over its parts
// can be compared: every third entry affected (with a Go function list), every third undetermined for one of two
// reasons, the rest clean. It records each request's size and fails the request that holds failOn.
func chunkServer(t *testing.T, failOn string) (*httptest.Server, func() []int) {
	var mu sync.Mutex
	var sizes []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var body struct{ Packages []string }
		if err := json.NewDecoder(zr).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		sizes = append(sizes, len(body.Packages))
		mu.Unlock()
		if slices.Contains(body.Packages, failOn) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		summary := StackSummary{Packages: len(body.Packages), BySeverity: map[string]int{}}
		reasons := map[string]int{}
		var items []StackItem
		functions := GoFunctions{}
		for _, p := range body.Packages {
			var n int
			if _, err := fmt.Sscanf(p, "pkg:golang/example.com/m%d@v1.0.0", &n); err != nil {
				t.Error(err)
				return
			}
			it := StackItem{Input: p, Package: fmt.Sprintf("golang/example.com/m%d", n), Version: "v1.0.0"}
			switch n % 3 {
			case 0:
				it.Status, it.WorstSeverity = "affected", "high"
				it.AdvisoryRows = []StackAdvisory{{AdvisoryID: fmt.Sprintf("GO-%d", n), Severity: "high"}}
				summary.Affected++
				summary.BySeverity["high"]++
				functions[it.Package] = map[string][]AffectedPackage{fmt.Sprintf("GO-%d", n): nil}
			case 1:
				it.Status, it.Reason = "undetermined", fmt.Sprintf("reason%d", n%2)
				summary.Undetermined++
				reasons[it.Reason]++
			default:
				it.Status = "clean"
				summary.Clean++
			}
			items = append(items, it)
		}
		for _, reason := range []string{"reason0", "reason1"} {
			if reasons[reason] > 0 {
				summary.UndeterminedReasons = append(summary.UndeterminedReasons, UndeterminedReason{Reason: reason, Count: reasons[reason], Why: "why " + reason})
			}
		}
		writeJSON(t, w, map[string]any{"total": len(items), "summary": summary, "items": items, "go_functions": functions})
	}))
	return srv, func() []int { mu.Lock(); defer mu.Unlock(); return slices.Clone(sizes) }
}

func moduleEntries(n int) []string {
	entries := make([]string, n)
	for i := range entries {
		entries[i] = fmt.Sprintf("pkg:golang/example.com/m%d@v1.0.0", i)
	}
	return entries
}

// TestCheckCompactChunks checks a large list CompactChunkEntries a request, and merges the parts into the answer
// one request over the whole list gives: items in order, counts, one row per undetermined reason, function lists.
func TestCheckCompactChunks(t *testing.T) {
	for _, c := range []struct {
		entries int
		sizes   []int
	}{
		{CompactChunkEntries, []int{CompactChunkEntries}},
		{CompactChunkEntries + 1, []int{CompactChunkEntries, 1}},
		{2*CompactChunkEntries + 500, []int{CompactChunkEntries, CompactChunkEntries, 500}},
	} {
		srv, sizes := chunkServer(t, "")
		client := newTestClient(t, srv)
		entries := moduleEntries(c.entries)
		var progress []int
		got, err := client.CheckManyWith(context.Background(), entries, CheckOptions{Compact: true, Functions: true,
			Progress: func(done, total int) {
				if total != c.entries {
					t.Errorf("progress total %d", total)
				}
				progress = append(progress, done)
			}})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(sizes(), c.sizes) {
			t.Errorf("%d entries: requests of %v, want %v", c.entries, sizes(), c.sizes)
		}
		if progress[len(progress)-1] != c.entries || len(progress) != len(c.sizes) {
			t.Errorf("%d entries: progress %v", c.entries, progress)
		}
		want, err := client.checkPackages(context.Background(), entries, checkMode{functions: true, compact: true})
		if err != nil {
			t.Fatal(err)
		}
		countVerdicts(&want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%d entries: the merged answer differs from one request's:\n%+v\n%+v", c.entries, got.Summary, want.Summary)
		}
		srv.Close()
	}
}

// TestCheckCompactChunkFails fails the whole check when one part fails, and names which part.
func TestCheckCompactChunkFails(t *testing.T) {
	entries := moduleEntries(2*CompactChunkEntries + 500)
	srv, sizes := chunkServer(t, entries[CompactChunkEntries+3])
	defer srv.Close()
	_, err := newTestClient(t, srv).CheckManyWith(context.Background(), entries, CheckOptions{Compact: true})
	if !errors.Is(err, ErrInternalServerError) || !strings.Contains(err.Error(), "components 1001 to 2000 of 2500") {
		t.Errorf("err %v", err)
	}
	if !slices.Equal(sizes(), []int{CompactChunkEntries, CompactChunkEntries}) {
		t.Errorf("requests %v: the check goes on after a failed part", sizes())
	}
}

// TestPollRetryQuiet waits after a transient polling error without a word at the default log level, and says one
// neutral line for a wait long enough to look hung.
func TestPollRetryQuiet(t *testing.T) {
	logs := &logLines{}
	gologger.DefaultLogger.SetWriter(logs)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	t.Cleanup(func() { gologger.DefaultLogger.SetWriter(writer.NewCLI()) })
	cause := fmt.Errorf("%w (HTTP 503)", ErrServiceUnavailable)
	if err := pollRetry(context.Background(), cause, time.Millisecond); err != nil || len(logs.lines) != 0 {
		t.Fatalf("err %v, logged %q", err, logs.lines)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := pollRetry(ctx, cause, 6*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if len(logs.lines) != 1 || !strings.Contains(logs.lines[0], "waiting 6s for the API") || strings.Contains(logs.lines[0], "503") {
		t.Errorf("logged %q", logs.lines)
	}
}

func TestWithUpstream(t *testing.T) {
	cases := []struct {
		purl  string
		props map[string]string
		want  string
	}{
		{"pkg:deb/debian/libc6@2.36-9%2Bdeb12u14?arch=arm64&distro=debian-12.15",
			map[string]string{"SrcName": "glibc", "SrcVersion": "2.36", "SrcRelease": "9+deb12u14"},
			"pkg:deb/debian/libc6@2.36-9%2Bdeb12u14?arch=arm64&distro=debian-12.15&upstream=glibc%402.36-9%2Bdeb12u14"},
		{"pkg:deb/debian/zlib1g@1.2.13.dfsg-1?distro=debian-12&epoch=1",
			map[string]string{"SrcName": "zlib", "SrcEpoch": "1", "SrcVersion": "1.2.13.dfsg", "SrcRelease": "1"},
			"pkg:deb/debian/zlib1g@1.2.13.dfsg-1?distro=debian-12&epoch=1&upstream=zlib%401%3A1.2.13.dfsg-1"},
		{"pkg:rpm/rocky/curl@7.76.1-26.el9?distro=rocky-9",
			map[string]string{"SrcName": "curl", "SrcVersion": "7.76.1", "SrcRelease": "26.el9"},
			"pkg:rpm/rocky/curl@7.76.1-26.el9?distro=rocky-9&upstream=curl-7.76.1-26.el9.src.rpm"},
		{"pkg:apk/alpine/libcrypto3@3.1.8-r0?distro=alpine-3.19", map[string]string{"SrcName": "openssl"},
			"pkg:apk/alpine/libcrypto3@3.1.8-r0?distro=alpine-3.19&upstream=openssl"},
		{"pkg:deb/debian/x@1?upstream=y", map[string]string{"SrcName": "z"}, "pkg:deb/debian/x@1?upstream=y"},
		{"pkg:npm/a@1", map[string]string{"SrcName": "z"}, "pkg:npm/a@1"},
	}
	for _, c := range cases {
		if got := withUpstream(c.purl, c.props); got != c.want {
			t.Errorf("%s:\n got  %s\n want %s", c.purl, got, c.want)
		}
	}
}
