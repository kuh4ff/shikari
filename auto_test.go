package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/orchestrate"
	"shikari/core/payloads"
	"shikari/core/targets"
	"shikari/twin"
)

// writeAutoScope must write a scope whose target is the hostname
// only: the Scope Guard compares u.Hostname(), so a port in
// `target:` would block every request for a host:port target.
func TestWriteAutoScope(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	e := targets.Entry{Host: "127.0.0.1", Port: 12777, OutOfScope: []string{"evil.example.com"}}
	if err := writeAutoScope(e); err != nil {
		t.Fatal(err)
	}
	s, err := core.LoadScope("config/scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if s.Target != "127.0.0.1" {
		t.Errorf("scope target: got %q, want 127.0.0.1 (no port)", s.Target)
	}
	if !s.HostAllowed("127.0.0.1") {
		t.Error("scope must allow 127.0.0.1 (twin host, port stripped by the guard)")
	}
	if s.HostAllowed("evil.example.com") {
		t.Error("scope must NOT allow the listed out-of-scope host")
	}
	if s.DestructiveTests {
		t.Error("auto scope must have destructive_tests: false")
	}
	if s.RateLimitPerSec != 5 {
		t.Errorf("rate limit: got %d, want 5", s.RateLimitPerSec)
	}
}

// A plain host gets the same shape, with no invented out-of-scope.
func TestWriteAutoScopePlainHost(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	if err := writeAutoScope(targets.Entry{Host: "kuashal.tech"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("config/scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "target: kuashal.tech") {
		t.Errorf("scope.yaml missing target line:\n%s", data)
	}
	if !strings.Contains(string(data), "out_of_scope: []") {
		t.Errorf("scope.yaml should have empty out_of_scope for a plain entry:\n%s", data)
	}
}

func TestAutoSummaryMarkdown(t *testing.T) {
	s := &autoSummary{
		Started:     "2026-11-22T00:00:00Z",
		Finished:    "2026-11-22T00:01:00Z",
		TargetsFile: "targets.txt",
		OutDir:      "/tmp/auto-out",
		Targets: []autoResult{
			{Target: "127.0.0.1:12777", Slug: "127.0.0.1-12777", Status: "done",
				Endpoints: 8, Candidates: 2, Confirmed: 2, AI: "rule-engine", DurationMS: 5000},
			{Target: "kuashal.tech", Slug: "kuashal.tech", Status: "failed",
				Reason: "discover: timeout", AI: "not run", DurationMS: 1000},
		},
	}
	md := autoSummaryMarkdown(s)
	for _, want := range []string{
		"127.0.0.1:12777", "kuashal.tech", "done", "failed",
		"discover: timeout", "rule-engine",
		"Totals: 2 target(s), 1 done, 1 failed, 0 skipped; 8 endpoints, 2 candidates, 2 confirmed findings.",
		"the targets list is the scope",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("summary markdown missing %q:\n%s", want, md)
		}
	}
}

// requireVendorTree env-gates the real-tree assertions below.
// Since the payload-free design (0.162.7: the vendored tree is
// fetched on first run with consent, never bundled — npm's
// scanner flagged the payload lists), a fresh checkout has no
// third_party/ tree and no fetched cache, so there is nothing
// for the resolver to find: genuinely environment-dependent,
// not a resolver bug. Same gate as core/payloads
// TestVendorTreeLoads ("vendored tree not present"). When a
// tree or fetched cache IS present the full assertions run
// unchanged (exact category/line counts included).
func requireVendorTree(t *testing.T) {
	t.Helper()
	if _, err := resolveVendorRoot("."); err != nil {
		t.Skipf("vendored payload tree not present in this payload-free checkout and no fetched cache: %v — run `shikari payloads fetch --yes` or set SHIKARI_PAYLOADS_DIR to a fetched tree", err)
	}
}

func TestResolveVendorRoot(t *testing.T) {
	requireVendorTree(t)
	// go test runs with cwd = the package directory (the repo root),
	// so the working-directory fallback must find the vendored tree.
	repoRoot, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := resolveVendorRoot(repoRoot)
	if err != nil {
		t.Fatalf("vendor root not resolvable from repo root: %v", err)
	}
	// New contract (plan/47): the return IS the tree the loader
	// reads — it holds the category dirs directly, and its parent
	// is what auto symlinks as third_party.
	if st, err := os.Stat(filepath.Join(root, "LDAP Injection")); err != nil || !st.IsDir() {
		t.Errorf("resolved vendor root %q is not the payload tree (no category dir inside)", root)
	}
	if st, err := os.Stat(filepath.Join(filepath.Dir(root), "payloads-all-the-things")); err != nil || !st.IsDir() {
		t.Errorf("parent of resolved vendor root %q is not the third_party dir", root)
	}
	// Plan/81: from a FOREIGN working directory (no third_party/
	// anywhere near it) the resolver must still find the tree via
	// the build-time source tree (runtime.Caller fallback) — the
	// laptop twin run proved the raw relative path loads 0 vendor
	// lines from a scan dir. The old "empty dir errors" contract
	// is gone on purpose: in a repo checkout the source tree is
	// always a valid fallback. The error path survives only for a
	// binary built where no source tree exists.
	foreign := t.TempDir()
	chdir(t, foreign)
	root2, err := resolveVendorRoot(".")
	if err != nil {
		t.Fatalf("vendor root not resolvable from foreign cwd %s: %v", foreign, err)
	}
	if !payloads.VendorAvailable(root2) {
		t.Errorf("resolved vendor root %q from foreign cwd is not an existing payload tree", root2)
	}
	if root2 != root {
		t.Errorf("foreign-cwd resolve %q != repo-root resolve %q", root2, root)
	}
}

func TestResolvedVendorRootFromForeignCwd(t *testing.T) {
	requireVendorTree(t)
	// Plan/81 regression: the helper every payload caller uses
	// must return an existing tree even from a foreign working
	// directory (a scan dir with no third_party/ anywhere near).
	foreign := t.TempDir()
	chdir(t, foreign)
	root := resolvedVendorRoot()
	if !payloads.VendorAvailable(root) {
		t.Fatalf("resolvedVendorRoot() from foreign cwd returned %q, not an existing payload tree", root)
	}
}

func TestCountJSONArray(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	if n := countJSONArray("missing.json"); n != 0 {
		t.Errorf("missing file: got %d, want 0", n)
	}
	if err := os.WriteFile("bad.json", []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := countJSONArray("bad.json"); n != 0 {
		t.Errorf("unparsable file: got %d, want 0", n)
	}
	if err := os.WriteFile("ok.json", []byte(`[{"id":1},{"id":2}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := countJSONArray("ok.json"); n != 2 {
		t.Errorf("ok file: got %d, want 2", n)
	}
}

// TestAutoStoreTarget pins the store identity for auto targets
// (plan/45): the run row must use the inventory host, not
// host:port, or one target shows up as two rows in `db status`.
func TestAutoStoreTarget(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:12777": "127.0.0.1",
		"kuashal.tech":    "kuashal.tech",
		"example.com:443": "example.com",
		"example.com:abc": "example.com:abc",
		"":                "",
	}
	for in, want := range cases {
		if got := autoStoreTarget(in); got != want {
			t.Fatalf("autoStoreTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestResolveVendorRootIsTheTree (plan/47): resolveVendorRoot must
// return the payload TREE itself (the dir the loader reads), not
// its parent. Before the fix it returned <base>/third_party, so
// every hunt-time provision loaded 0 lines with no error — the
// loader's "files missing" path returns nil, and the provisioner
// recorded "0 safe lines loaded" as ready. The prober masked it
// (it passes DefaultVendorRoot directly), so the twin gates still
// passed while the provisioner→loader connection was broken.
func TestResolveVendorRootIsTheTree(t *testing.T) {
	requireVendorTree(t)
	// Tests run from the repo root: the tree is here.
	root, err := resolveVendorRoot(".")
	if err != nil {
		t.Fatalf("resolveVendorRoot(\".\"): %v", err)
	}
	got, _, err := payloads.LoadClass("ldap", root)
	if err != nil {
		t.Fatalf("LoadClass(ldap, %q): %v", root, err)
	}
	if len(got) != 33 {
		t.Fatalf("LoadClass(ldap, resolveVendorRoot(.)) = %d lines, want 33 — the root is not the tree", len(got))
	}
	// Walk-up: from a repo subdirectory the tree must still be
	// found (hunts run from twin-run/ and per-target dirs).
	sub, err := resolveVendorRoot(filepath.Join(".", "twin"))
	if err != nil {
		t.Fatalf("resolveVendorRoot(./twin): %v", err)
	}
	got, _, err = payloads.LoadClass("ssi", sub)
	if err != nil || len(got) != 88 {
		t.Fatalf("LoadClass(ssi, resolveVendorRoot(./twin)) = %d lines err=%v, want 88", len(got), err)
	}
	// Plan/81: a foreign dir (no third_party/ anywhere near it)
	// now resolves via the build-time source tree, not an error —
	// the laptop twin run proved the old error path meant vendor
	// payloads silently loaded 0 lines from scan dirs. The error
	// survives only for a binary built where no source tree exists.
	foreign, err := resolveVendorRoot(t.TempDir())
	if err != nil {
		t.Fatalf("resolveVendorRoot(temp dir): want source-tree fallback, got error: %v", err)
	}
	got, _, err = payloads.LoadClass("ldap", foreign)
	if err != nil || len(got) != 33 {
		t.Fatalf("LoadClass(ldap, resolveVendorRoot(temp dir)) = %d lines err=%v, want 33", len(got), err)
	}
}

// TestRunOrchestratedDiscoverTwinAdapters (plan/62 §6, plan/60):
// the DAG with hunt/validate/report adapters wired runs against a
// live twin on a free loopback port. It proves the adapters are
// wired and invoked (hunters step runs, not skipped; the bridge
// writes inventory.json/graph.json/coverage.json) and, when the
// DAG's inventory yields candidates, that validate + report
// adapters ran too (findings.json + reports exist). The DAG
// inventory on the twin is small (js-chunk-parse only), so
// candidates are not guaranteed — the conditional assertions below
// record exactly what ran instead of assuming a count.
func TestRunOrchestratedDiscoverTwinAdapters(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	// Free loopback port (never the 12777 default — a sibling
	// agent may hold it; never kill another agent's process).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err := twin.Setup(".", port); err != nil {
		t.Fatal(err)
	}
	srv := twin.New(port)
	_, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	e := targets.Entry{Host: "127.0.0.1", Port: port}
	res, err := runOrchestratedDiscover(e, targets.DefaultModules, false, false, true, nil, nil)
	if err != nil {
		t.Fatalf("runOrchestratedDiscover (adapters wired): %v", err)
	}
	if !res.OK {
		t.Fatalf("DAG run not OK: %s", res.Err)
	}
	var hunters *orchestrate.StepResult
	for i := range res.Steps {
		if res.Steps[i].ID == orchestrate.StepHunters {
			hunters = &res.Steps[i]
		}
	}
	if hunters == nil {
		t.Fatal("no hunters step in DAG result")
	}
	if hunters.Status == orchestrate.StatusSkipped {
		t.Fatalf("hunters adapter skipped — not wired (status %s)", hunters.Status)
	}
	for _, f := range []string{"inventory.json", "candidates.json", "graph.json", "coverage.json"} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("want %s written by the orchestrated run: %v", f, err)
		}
	}
	if n := countJSONArray("candidates.json"); n > 0 {
		t.Logf("DAG inventory yielded %d candidate(s) — validate/report adapters must have run", n)
		for _, f := range []string{"findings.json", "reports/report.md"} {
			if _, err := os.Stat(f); err != nil {
				t.Fatalf("want %s with %d candidate(s): %v", f, n, err)
			}
		}
	} else {
		t.Logf("DAG inventory yielded 0 candidates — validate/report skipped by the input gate (correct for a clean surface)")
	}
}
