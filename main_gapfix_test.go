package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/checkpoint"
	"shikari/discovery"
	"shikari/modules/external"
)

// Gap-fix regression tests (hunt-coverage §4.1E, browse-zero §6 F6
// lives in core/browser/crawl_test.go). They replay the R6 live-hunt
// incident exactly: a stale 3-row inventory for a subdomain of the
// scope target sits in the CWD while the fresh 475-row inventory
// sits in runs/<id>/.
//
// The scope target is 127.0.0.1 and every inventory URL points at
// a local httptest server, so no test touches the network. The
// stale inventory's target is "hpanel.127.0.0.1": it passes the OLD
// suffix rule (".127.0.0.1") and must fail the NEW exact-target
// guard — the same shape as hpanel.hostinger.com vs hostinger.com.

func gapfixWriteScope(t *testing.T, dir, target string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	yaml := "target: " + target + "\nin_scope:\n  - " + target + "\nrate_limit: 100\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gapfixWriteInventory(t *testing.T, dir string, inv discovery.Inventory) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// gapfix475 builds the replay of the R6 run-dir inventory: 475 rows
// (22 concrete ?s= search URLs with 1 param each + 1 row with 10
// params = 32 params total), all on the local test server.
func gapfix475(t *testing.T, srvURL string) discovery.Inventory {
	t.Helper()
	eps := make([]discovery.Endpoint, 0, 475)
	for i := 0; i < 475; i++ {
		ep := discovery.Endpoint{
			Method: "GET", Path: fmt.Sprintf("/p%03d", i),
			URL:    srvURL + fmt.Sprintf("/p%03d", i),
			Source: "test", Protocol: "rest", Kind: "route",
		}
		switch {
		case i < 22:
			ep.Path = fmt.Sprintf("/search%02d", i)
			ep.URL = srvURL + fmt.Sprintf("/search%02d?s=test", i)
			ep.Params = []string{"s"}
		case i == 22:
			ep.Path = "/wild"
			ep.URL = srvURL + "/wild?e=1&j=2&b=3&m=4&page_id=5&col=6&id=7&brand=8&_bdsid=9&_bd_prev_page=10"
			ep.Params = []string{"e", "j", "b", "m", "page_id", "col", "id", "brand", "_bdsid", "_bd_prev_page"}
		}
		eps = append(eps, ep)
	}
	return discovery.Inventory{
		Target: "127.0.0.1", Generated: time.Now().UTC().Format(time.RFC3339),
		Endpoints: eps,
	}
}

func gapfixStale3() discovery.Inventory {
	return discovery.Inventory{
		Target: "hpanel.127.0.0.1", Generated: "2026-11-24T09:56:45Z",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: "http://hpanel.127.0.0.1/", Source: "test", Protocol: "rest", Kind: "route"},
			{Method: "GET", Path: "/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1", URL: "http://hpanel.127.0.0.1/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?ray=a5f78ba9b836e2c9", Params: []string{"ray"}, Source: "test", Protocol: "rest", Kind: "static"},
			{Method: "GET", Path: "/robots.txt", URL: "http://hpanel.127.0.0.1/robots.txt", Source: "test", Protocol: "rest", Kind: "static"},
		},
	}
}

// gapfixCaptureStdout runs fn with os.Stdout piped and returns what
// it printed. The reader runs concurrently so a large hunt log can
// never block on a full pipe buffer.
func gapfixCaptureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	outCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(r)
		outCh <- b
	}()
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	return string(<-outCh), runErr
}

// plantFakeGF plants a fake gf (echoes stdin) plus dummy pattern
// files, so the hunt's gf step runs hermetically: root TestMain
// isolation hides the operator's real tools, and this test asserts
// the hunt fed gf the run-dir inventory's 475 URLs.
func plantFakeGF(t *testing.T) {
	t.Helper()
	toolsDir := t.TempDir()
	bat := "@echo off\r\nfindstr /R \".\"\r\n"
	if err := os.WriteFile(filepath.Join(toolsDir, "gf.bat"), []byte(bat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolsDir, "gf"), []byte("#!/bin/sh\ncat\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", toolsDir)
	home := t.TempDir()
	patDir := filepath.Join(home, ".config", "gf")
	if err := os.MkdirAll(patDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"xss", "sqli", "ssrf", "redirect"} {
		if err := os.WriteFile(filepath.Join(patDir, p+".json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
}

func TestGapfixHuntRunDir475(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	plantFakeGF(t)
	dir := t.TempDir()
	chdir(t, dir)
	gapfixWriteScope(t, dir, "127.0.0.1")
	// Stale CWD inventory (the 24-Nov file in the incident).
	gapfixWriteInventory(t, dir, gapfixStale3())
	// Fresh run-dir inventory (the 475-row file the hunt never read).
	runDir := filepath.Join(dir, "runs", "gapfix1")
	gapfixWriteInventory(t, runDir, gapfix475(t, srv.URL))
	// Pre-seeded STALE discover done events in the run-dir store:
	// a fresh hunt must drop them, never re-stamp them.
	stale := []checkpoint.Event{
		{Seq: 1, TS: "2026-11-24T09:56:45Z", Step: "discover", Item: "ports", Status: "done", Detail: "STALE-MARKER ports done 7 open port(s)"},
		{Seq: 2, TS: "2026-11-24T09:56:46Z", Step: "live", Item: "subdomains", Status: "done", Detail: "STALE-MARKER live/subdomains done 2 subdomain(s)"},
		{Seq: 3, TS: "2026-11-24T09:56:47Z", Step: "endpoints", Item: "inventory", Status: "done", Detail: "STALE-MARKER endpoints/inventory done 3 endpoint(s)"},
	}
	var sb strings.Builder
	for _, ev := range stale {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(runDir, "checkpoints.jsonl"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := gapfixCaptureStdout(t, func() error {
		return cmdHunt([]string{"--modules", "a01,a05", "--safe", "--run", filepath.Join("runs", "gapfix1")})
	})
	if err != nil {
		t.Fatalf("cmdHunt --run runs/gapfix1: %v\noutput:\n%s", err, out)
	}
	// The hunt must show the RUN-DIR inventory, not the stale CWD one.
	if !strings.Contains(out, "rows=475") || !strings.Contains(out, "params=32") {
		t.Fatalf("hunt output must show the 475-row / 32-param inventory, got:\n%s", out)
	}
	if !strings.Contains(out, "gf 475 input URL(s)") {
		t.Fatalf("hunt output must show gf fed 475 URLs, got:\n%s", out)
	}
	wantInv := "inventory " + filepath.Join("runs", "gapfix1", "inventory.json") + " target=127.0.0.1"
	if !strings.Contains(out, wantInv) {
		t.Fatalf("hunt output must name the loaded inventory %q, got:\n%s", wantInv, out)
	}
	// Artifacts land in the run dir, never in the CWD.
	for _, f := range []string{"candidates.json", "payload-stats.json", "checkpoints.jsonl"} {
		if _, err := os.Stat(filepath.Join(runDir, f)); err != nil {
			t.Fatalf("run-dir artifact missing: %s: %v", f, err)
		}
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Fatalf("artifact leaked into the CWD: %s (hunt must write to --run)", f)
		}
	}
	// The stale discover events must not survive the fresh hunt.
	data, err := os.ReadFile(filepath.Join(runDir, "checkpoints.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "STALE-MARKER") {
		t.Fatalf("stale discover events survived the fresh hunt:\n%s", data)
	}
}

func TestGapfixHuntRefusesSubdomainInventory(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	gapfixWriteScope(t, dir, "127.0.0.1")
	// The exact incident shape: the CWD inventory's target is a
	// subdomain of the scope target — the OLD suffix rule passed
	// it and hunted the wrong host's rows.
	gapfixWriteInventory(t, dir, gapfixStale3())
	err := cmdHunt([]string{"--modules", "a01,a05", "--safe"})
	if err == nil {
		t.Fatal("bare hunt on a subdomain inventory must refuse, got nil error")
	}
	if !strings.Contains(err.Error(), `inventory target "hpanel.127.0.0.1" != scope target "127.0.0.1"`) {
		t.Fatalf("refusal must name both targets, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "candidates.json")); err == nil {
		t.Fatal("a refused hunt must not write candidates.json")
	}
}

func TestGapfixHuntRefusesOtherHostInventory(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	gapfixWriteScope(t, dir, "127.0.0.1")
	inv := gapfixStale3()
	inv.Target = "example.com"
	inv.Endpoints[0].URL = "https://example.com/"
	inv.Endpoints[1].URL = "https://example.com/x?ray=1"
	inv.Endpoints[2].URL = "https://example.com/robots.txt"
	gapfixWriteInventory(t, dir, inv)
	err := cmdHunt([]string{"--modules", "a01,a05", "--safe"})
	if err == nil {
		t.Fatal("bare hunt on a different-host inventory must refuse, got nil error")
	}
	if !strings.Contains(err.Error(), `inventory target "example.com" != scope target "127.0.0.1"`) {
		t.Fatalf("refusal must name both targets, got: %v", err)
	}
}

// TestGapfixDiscoverDoneEventsDropStale pins the §4.1C rule at the
// unit level: only discover-phase done events from the discover run
// that produced this inventory survive.
func TestGapfixDiscoverDoneEventsDropStale(t *testing.T) {
	now := time.Now().UTC()
	gen := now.Format(time.RFC3339)
	inv := discovery.Inventory{Target: "127.0.0.1", Generated: gen}
	evs := []checkpoint.Event{
		{Seq: 1, TS: "2026-11-24T09:56:45Z", Step: "discover", Item: "ports", Status: "done", Detail: "stale"},
		{Seq: 2, TS: now.Add(-2 * time.Minute).Format(time.RFC3339), Step: "endpoints", Item: "inventory", Status: "done", Detail: "fresh"},
		{Seq: 3, TS: now.Add(-2 * time.Minute).Format(time.RFC3339), Step: "hunt", Item: "a01", Status: "done", Detail: "wrong step"},
		{Seq: 4, TS: now.Add(-2 * time.Minute).Format(time.RFC3339), Step: "discover", Item: "live", Status: "running", Detail: "not done"},
		{Seq: 5, TS: "not-a-time", Step: "live", Item: "subdomains", Status: "done", Detail: "unparseable ts"},
	}
	kept := discoverDoneEvents(evs, inv)
	if len(kept) != 1 || kept[0].Detail != "fresh" {
		t.Fatalf("want exactly the fresh endpoints event kept, got %+v", kept)
	}
	// An inventory with no usable Generated drops everything
	// (fail closed — never re-stamp an event we cannot place).
	if kept := discoverDoneEvents(evs, discovery.Inventory{Target: "127.0.0.1"}); len(kept) != 0 {
		t.Fatalf("unparseable inventory Generated must drop all events, got %+v", kept)
	}
}

// TestGapfixWriteInventoryAtomic pins §4.1D at the seam: a write
// leaves a complete inventory.json and no .tmp behind.
func TestGapfixWriteInventoryAtomic(t *testing.T) {
	dir := t.TempDir()
	inv := discovery.Inventory{
		Target: "127.0.0.1", Generated: time.Now().UTC().Format(time.RFC3339),
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: "http://127.0.0.1/", Source: "test", Protocol: "rest"},
		},
	}
	if err := discovery.WriteInventory(dir, inv); err != nil {
		t.Fatalf("WriteInventory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "inventory.json.tmp")); err == nil {
		t.Fatal("inventory.json.tmp left behind after WriteInventory")
	}
	back, err := discovery.LoadInventory(dir)
	if err != nil {
		t.Fatalf("LoadInventory after atomic write: %v", err)
	}
	if len(back.Endpoints) != 1 || back.Target != "127.0.0.1" {
		t.Fatalf("round-trip mismatch: %+v", back)
	}
}

// TestGapfixNucleiTemplatesHomeFallback pins the P1 fallback: with
// no $SHIKARI_TEMPLATES_DIR, no repo checkout and no dist bundle in
// reach, nuclei's own canonical dir (%USERPROFILE%/nuclei-templates)
// is returned — the 1-template bundled dir no longer starves a
// -severity-filtered nuclei run.
func TestGapfixNucleiTemplatesHomeFallback(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	home := filepath.Join(dir, "home")
	tmpl := filepath.Join(home, "nuclei-templates")
	if err := os.MkdirAll(tmpl, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpl, "probe.yaml"), []byte("id: probe\ninfo:\n  severity: high\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_TEMPLATES_DIR", "")
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	got := external.ResolveTemplatesDir()
	if got != tmpl {
		t.Fatalf("ResolveTemplatesDir() = %q, want the canonical home dir %q", got, tmpl)
	}
}
