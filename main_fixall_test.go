package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// TestEnrichInventoryWithBrowseJS is the gap-1 regression test
// (fix-all 2026-12-03): JS bundles a prior browse captured in
// the run dir must reach the hunt's inventory as endpoints —
// including no-.js-suffix bundles — so h16/xss-deep/bugclasses
// fetch real chunks. Enrichment is in-memory only, dedups
// against existing rows, and adds nothing when there is no
// browse output.
func TestEnrichInventoryWithBrowseJS(t *testing.T) {
	dir := t.TempDir()
	requests := strings.Join([]string{
		`{"url":"http://127.0.0.1/_nuxt/a.js","method":"GET"}`,
		`{"url":"http://127.0.0.1/cake/RfByupJa","method":"GET"}`,
		`{"url":"http://127.0.0.1/page","method":"GET"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), []byte(requests), 0o600); err != nil {
		t.Fatal(err)
	}
	jsEndpoints := strings.Join([]string{
		`{"url":"http://127.0.0.1/api/x","source":"js-bundle","confidence":"candidate","bundle_url":"http://127.0.0.1/_nuxt/b.js"}`,
		`{"url":"https://'+e+'/","source":"js-bundle","confidence":"candidate","bundle_url":"http://127.0.0.1/cake/RfByupJa"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "js-endpoints.jsonl"), []byte(jsEndpoints), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/page", URL: "http://127.0.0.1/page"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	got, enr := enrichInventoryWithBrowseJS(inv, dir, scope)
	if enr.Err != nil {
		t.Fatal(enr.Err)
	}
	// a.js + /cake/ + b.js. /page was already an inventory row
	// (and is not JS anyway); the junk row must not add anything.
	if enr.Added != 3 || enr.Total != 3 {
		t.Fatalf("enrichment = %+v, want Added 3 / Total 3", enr)
	}
	if len(got.Endpoints) != 4 {
		t.Fatalf("inventory rows = %d, want 4 (1 original + 3 browse)", len(got.Endpoints))
	}
	added := map[string]discovery.Endpoint{}
	for _, ep := range got.Endpoints[1:] {
		added[ep.URL] = ep
	}
	for _, u := range []string{
		"http://127.0.0.1/_nuxt/a.js",
		"http://127.0.0.1/cake/RfByupJa",
		"http://127.0.0.1/_nuxt/b.js",
	} {
		ep, ok := added[u]
		if !ok {
			t.Fatalf("missing enriched endpoint %s: %+v", u, got.Endpoints)
		}
		if ep.Source != "browse-js" || ep.Kind != "static" || ep.Method != "GET" {
			t.Fatalf("enriched endpoint %s has wrong markers: %+v", u, ep)
		}
	}
	// Idempotent: enriching the enriched inventory adds nothing.
	got2, enr2 := enrichInventoryWithBrowseJS(got, dir, scope)
	if enr2.Added != 0 || len(got2.Endpoints) != 4 {
		t.Fatalf("second enrichment added %d, want 0 (rows %d)", enr2.Added, len(got2.Endpoints))
	}
}

// TestEnrichInventoryWithBrowseJSNoBrowse: no browse files means
// no enrichment and no error.
func TestEnrichInventoryWithBrowseJSNoBrowse(t *testing.T) {
	dir := t.TempDir()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/page", URL: "http://127.0.0.1/page"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	got, enr := enrichInventoryWithBrowseJS(inv, dir, scope)
	if enr.Err != nil {
		t.Fatal(enr.Err)
	}
	if enr.Added != 0 || enr.Total != 0 || len(got.Endpoints) != 1 {
		t.Fatalf("enrichment = %+v rows %d, want no-op", enr, len(got.Endpoints))
	}
}

// TestAppendMergePartialCandidates is the gap-2 regression test
// (fix-all 2026-12-03): deep candidates persisted per runner
// must survive a watchdog timeout — append dedups by ID, merge
// adds only what the hunt does not already have, and a second
// merge adds nothing.
func TestAppendMergePartialCandidates(t *testing.T) {
	dir := t.TempDir()
	mk := func(id string) core.Candidate {
		return core.Candidate{ID: id, Module: "inj_ssti", Title: "t", URL: "http://127.0.0.1/x", Severity: "Low", Confidence: "Low"}
	}
	appendPartialCandidates(dir, []core.Candidate{mk("EV-SSTI-001"), mk("EV-SSTI-002")})
	appendPartialCandidates(dir, []core.Candidate{mk("EV-SSTI-002"), mk("EV-SSTI-003")})
	data, err := os.ReadFile(filepath.Join(dir, "candidates-partial.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("partial file has %d lines, want 3 (dedup by ID): %s", len(lines), data)
	}
	// The hunt already has 001 (merged on the success path) —
	// merging the partial file must add only 002 and 003.
	cands := []core.Candidate{mk("EV-SSTI-001")}
	if n := mergePartialCandidates(dir, &cands); n != 2 {
		t.Fatalf("merge added %d, want 2", n)
	}
	if len(cands) != 3 {
		t.Fatalf("cands = %d, want 3", len(cands))
	}
	if n := mergePartialCandidates(dir, &cands); n != 0 {
		t.Fatalf("second merge added %d, want 0", n)
	}
}

// TestMergePartialCandidatesMissingOrCorrupt: a missing partial
// file adds 0, and a corrupt line is skipped, never fatal.
func TestMergePartialCandidatesMissingOrCorrupt(t *testing.T) {
	dir := t.TempDir()
	cands := []core.Candidate{{ID: "EV-X-001"}}
	if n := mergePartialCandidates(dir, &cands); n != 0 {
		t.Fatalf("missing file merged %d, want 0", n)
	}
	bad := "{not json\n" + `{"id":"EV-SSTI-009","module":"inj_ssti","title":"t","url":"http://127.0.0.1/x","severity":"Low","confidence":"Low"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "candidates-partial.jsonl"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := mergePartialCandidates(dir, &cands); n != 1 {
		t.Fatalf("merge with one corrupt line added %d, want 1", n)
	}
	if len(cands) != 2 || cands[1].ID != "EV-SSTI-009" {
		t.Fatalf("cands = %+v, want EV-X-001 + EV-SSTI-009", cands)
	}
	appendPartialCandidates(dir, []core.Candidate{})
}
