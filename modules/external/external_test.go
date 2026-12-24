package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net/http/httptest"

	"shikari/discovery"
	"shikari/tools"
	"shikari/twin"
)

func TestResolveTemplatesDir(t *testing.T) {
	dir := ResolveTemplatesDir()
	if dir == "" {
		t.Fatal("templates dir did not resolve in the repo")
	}
	if _, err := FindTemplate(dir, "shikari-git-head"); err != nil {
		t.Fatalf("bundled template not found: %v", err)
	}
}

func twinInventory(t *testing.T) (*httptest.Server, discovery.Inventory) {
	t.Helper()
	srv := httptest.NewServer(twin.New(0).Handler())
	t.Cleanup(srv.Close)
	inv := discovery.Inventory{Target: srv.URL, Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/search", URL: srv.URL + "/api/search?q=test", Params: []string{"q"}, Kind: "api"},
		{Method: "GET", Path: "/api/public", URL: srv.URL + "/api/public", Kind: "api"},
	}}
	return srv, inv
}

func TestRunNucleiTwin(t *testing.T) {
	if _, _, ok := tools.Resolve("nuclei"); !ok {
		t.Skip("nuclei not installed")
	}
	_, inv := twinInventory(t)
	cands, skip, err := RunNuclei(inv, "")
	if err != nil {
		t.Fatalf("RunNuclei: %v", err)
	}
	// skip may carry the 1-template coverage WARNING note returned
	// WITH candidates (phase374 reconcile); only a skip with no
	// candidates, or one that is not that warning, is a real skip.
	if skip != "" && (len(cands) == 0 || !strings.Contains(skip, "WARNING bundled 1-template")) {
		t.Fatalf("RunNuclei skipped: %s", skip)
	}
	for _, c := range cands {
		if c.Module == "tools_nuclei" && strings.Contains(c.URL, "/.git/HEAD") &&
			strings.Contains(c.Proof, "template: shikari-git-head") {
			return
		}
	}
	t.Fatalf("want a tools_nuclei candidate on /.git/HEAD, got %d candidate(s)", len(cands))
}

func TestRunDalfoxTwin(t *testing.T) {
	if _, _, ok := tools.Resolve("dalfox"); !ok {
		t.Skip("dalfox not installed")
	}
	// /page-style is the twin's reflection point (the style param
	// is echoed verbatim inside a <style> block — BC05 seed);
	// /api/search is deliberately clean and must yield nothing.
	srv, _ := twinInventory(t)
	inv := discovery.Inventory{Target: srv.URL, Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/page-style", URL: srv.URL + "/page-style?style=test", Params: []string{"style"}, Kind: "api"},
		{Method: "GET", Path: "/api/search", URL: srv.URL + "/api/search?q=test", Params: []string{"q"}, Kind: "api"},
	}}
	cands, skip, err := RunDalfox(inv, true, "", nil)
	if err != nil {
		t.Fatalf("RunDalfox: %v", err)
	}
	if skip != "" {
		t.Fatalf("RunDalfox skipped: %s", skip)
	}
	for _, c := range cands {
		if c.Module == "tools_dalfox" && strings.Contains(c.URL, "/page-style") {
			return
		}
	}
	t.Fatalf("want a tools_dalfox candidate on /page-style, got %d candidate(s)", len(cands))
}

func TestRunDalfoxNeedsPayloads(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/search", URL: "http://127.0.0.1:1/api/search?q=test", Params: []string{"q"}, Kind: "api"},
	}}
	_, skip, err := RunDalfox(inv, false, "", nil)
	if err != nil {
		t.Fatalf("RunDalfox: %v", err)
	}
	if skip == "" {
		t.Fatal("want a skip reason when payloads are off")
	}
}

// Regression (tools lane, 2026-11-27): a partial dalfox failure
// with zero findings was silent - Juice reviews timed out after
// 60s while search ran clean, and RunDalfox returned (nil, "", nil).
// The failure must surface as the skip note.
func TestRunDalfoxPartialFailureSurfaced(t *testing.T) {
	if _, _, ok := tools.Resolve("dalfox"); !ok {
		t.Skip("dalfox not installed")
	}
	srv, _ := twinInventory(t)
	inv := discovery.Inventory{Target: srv.URL, Endpoints: []discovery.Endpoint{
		// Dead port: dalfox fails fast (connection refused).
		{Method: "GET", Path: "/api/search", URL: "http://127.0.0.1:1/api/search?q=test", Params: []string{"q"}, Kind: "api"},
		// Clean twin point: dalfox runs, finds nothing.
		{Method: "GET", Path: "/api/search", URL: srv.URL + "/api/search?q=test", Params: []string{"q"}, Kind: "api"},
	}}
	cands, skip, err := RunDalfox(inv, true, "", nil)
	if err != nil {
		t.Fatalf("RunDalfox: %v", err)
	}
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates, got %d", len(cands))
	}
	if skip == "" {
		t.Fatal("want the partial dalfox failure surfaced as a skip note")
	}
	if !strings.Contains(skip, "127.0.0.1:1") {
		t.Fatalf("skip = %q, want it to name the failed URL", skip)
	}
}

func TestRunNucleiNoURLs(t *testing.T) {
	_, skip, err := RunNuclei(discovery.Inventory{}, "")
	if err != nil {
		t.Fatalf("RunNuclei: %v", err)
	}
	if skip == "" {
		t.Fatal("want a skip reason for an empty inventory")
	}
}

func TestRunDalfoxNoParams(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/public", URL: "http://127.0.0.1:1/api/public", Kind: "api"},
	}}
	_, skip, err := RunDalfox(inv, true, "", nil)
	if err != nil {
		t.Fatalf("RunDalfox: %v", err)
	}
	if skip == "" {
		t.Fatal("want a skip reason when no param URL exists")
	}
}

// TestResolveTemplatesDirIgnoresStrayCheckout (plan/84): a
// tools/nuclei-templates dir WITHOUT a go.mod next to it is a stray
// full checkout (e.g. D:\tools\nuclei-templates, 14,745 files), not
// the bundled set. The resolver must not return it — otherwise nuclei
// loads all 14k templates and hits the 5m ctx (TestHuntResume took
// 600s for a 1-template scan). A bundled dir WITH a go.mod next to it
// (the SHIKARI repo) must still resolve.
func TestResolveTemplatesDirIgnoresStrayCheckout(t *testing.T) {
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// Create BOTH temp dirs first: their RemoveAll cleanups register
	// before the chdir-restore below, so the restore runs FIRST
	// (Cleanup is LIFO) — otherwise Windows refuses to delete a dir
	// that is still the process cwd and the test fails on cleanup.
	stray := t.TempDir()
	repo := t.TempDir()
	t.Cleanup(func() { _ = os.Chdir(orig) })

	strayTpl := filepath.Join(stray, "tools", "nuclei-templates")
	if err := os.MkdirAll(strayTpl, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(strayTpl, "x.yaml"), []byte("id: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(stray, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(sub); err != nil {
		t.Fatal(err)
	}
	// No go.mod anywhere up the chain (the stray dir has none, and the
	// temp root has none) — the resolver must not return the stray dir.
	// (It may return "" here; on a machine with a stray checkout at a
	// higher ancestor it must still not return that stray dir.)
	if got := ResolveTemplatesDir(); got == strayTpl {
		t.Fatalf("ResolveTemplatesDir() = %q, want it to ignore a stray checkout without go.mod", got)
	}

	// With a go.mod next to the templates dir, it IS the bundled set.
	repoTpl := filepath.Join(repo, "tools", "nuclei-templates")
	if err := os.MkdirAll(repoTpl, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoTpl, "x.yaml"), []byte("id: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module shikari\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repoSub := filepath.Join(repo, "sub")
	if err := os.MkdirAll(repoSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repoSub); err != nil {
		t.Fatal(err)
	}
	if got := ResolveTemplatesDir(); got != repoTpl {
		t.Fatalf("ResolveTemplatesDir() = %q, want %q (bundled dir with go.mod)", got, repoTpl)
	}
}
