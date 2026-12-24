package detect

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/intercept"
)

// writeRunDir writes a minimal R1 run dir with one recorded GET
// request per URL in urls (each with one query param "id=1").
func writeRunDir(t *testing.T, urls []string) string {
	t.Helper()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for i, u := range urls {
		rec := intercept.RecordedRequest{
			ID: "req-test-" + string(rune('0'+i)), Method: "GET",
			URL: u, Host: "127.0.0.1", Path: "/item",
			Query: map[string][]string{"id": {"1"}},
		}
		if err := enc.Encode(rec); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runDetector(t *testing.T, runDir, outDir string, opts Options) *Summary {
	t.Helper()
	opts.RunDir = runDir
	opts.OutDir = outDir
	if opts.Scope == nil {
		opts.Scope = testScope()
	}
	if opts.Client == nil {
		opts.Client = core.NewClient(testScope())
	}
	d := NewDetector(opts)
	sum, err := d.Run()
	if err != nil {
		t.Fatalf("detector Run: %v", err)
	}
	return sum
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestDriverBooleanPlusErrorOracleConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.Contains(id, "1 AND 1=1"):
			w.Write([]byte("row: baseline"))
		case strings.Contains(id, "1 AND 1=2"):
			w.Write([]byte("row: empty\nYou have an error in your SQL syntax near 'x'"))
		default:
			w.Write([]byte("row: baseline"))
		}
	}))
	defer srv.Close()
	outDir := t.TempDir()
	sum := runDetector(t, writeRunDir(t, []string{srv.URL + "/item?id=1"}), outDir, Options{ThinkTime: 0})
	if sum.Candidates != 1 {
		t.Fatalf("candidates %d, want 1 (boolean-pair + error-oracle)", sum.Candidates)
	}
	if sum.ByKind["boolean-blind"] != 1 {
		t.Fatalf("by_kind %v, want boolean-blind=1", sum.ByKind)
	}
	if sum.NeedsReview != 0 {
		t.Fatalf("needs-review %d, want 0", sum.NeedsReview)
	}
	if sum.SecretHits != 0 {
		t.Fatalf("secret hits %d, want 0", sum.SecretHits)
	}
	diffs := readFile(t, filepath.Join(outDir, "diffs.jsonl"))
	if !strings.Contains(diffs, "boolean-blind") || !strings.Contains(diffs, "confirmed") {
		t.Fatalf("diffs.jsonl does not record the confirmed boolean-blind row:\n%s", diffs)
	}
	cands := readFile(t, filepath.Join(outDir, "diff-candidates.md"))
	if !strings.Contains(cands, "boolean-blind") || !strings.Contains(cands, "boolean-pair") || !strings.Contains(cands, "error-oracle") {
		t.Fatalf("diff-candidates.md does not name both signals:\n%s", cands)
	}
	if sum.Dedup == "" {
		t.Fatal("summary dedup rule is empty")
	}
}

func TestDriverNonInjectableZeroCandidates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("row: baseline"))
	}))
	defer srv.Close()
	outDir := t.TempDir()
	sum := runDetector(t, writeRunDir(t, []string{srv.URL + "/item?id=1"}), outDir, Options{ThinkTime: 0})
	if sum.Candidates != 0 {
		t.Fatalf("candidates %d, want 0", sum.Candidates)
	}
	if sum.NeedsReview != 0 {
		t.Fatalf("needs-review %d, want 0 (every arm recorded none)", sum.NeedsReview)
	}
	if sum.Tests == 0 {
		t.Fatal("no differential tests recorded — the arms never ran")
	}
	// 4 boolean pairs (one "none" row each) + 1 timing "none" row.
	if sum.Tests != 5 {
		t.Fatalf("tests %d, want 5 (4 boolean none + 1 timing none)", sum.Tests)
	}
}

func TestDriverDryRunSendsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("row: baseline"))
	}))
	defer srv.Close()
	outDir := t.TempDir()
	sum := runDetector(t, writeRunDir(t, []string{srv.URL + "/item?id=1"}), outDir, Options{DryRun: true, ThinkTime: 0})
	if !sum.DryRun {
		t.Fatal("dry-run summary not marked dry_run")
	}
	if sum.Points != 1 {
		t.Fatalf("dry-run points %d, want 1", sum.Points)
	}
	if hits.Load() != 0 {
		t.Fatalf("dry-run sent %d request(s), want 0", hits.Load())
	}
	if _, err := os.Stat(filepath.Join(outDir, "summary.json")); err != nil {
		t.Fatalf("dry-run summary.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "diffs.jsonl")); !os.IsNotExist(err) {
		t.Fatal("dry-run must not write diffs.jsonl")
	}
	plan := DryRunPlan(sum.Points, DryRunEndpoints([]intercept.RecordedRequest{{Method: "GET", Path: "/item"}}))
	if !strings.Contains(plan, "ISO-8601") {
		t.Fatalf("dry-run plan does not print the normalisation list:\n%s", plan)
	}
}

func TestDriverGatedArmsRefusedWithoutApprove(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("row: baseline"))
	}))
	defer srv.Close()
	outDir := t.TempDir()
	sum := runDetector(t, writeRunDir(t, []string{srv.URL + "/item?id=1"}), outDir, Options{
		Stored: true, ParamMine: true, CachePoison: true, OAST: true,
		Approved: false, ThinkTime: 0,
	})
	joined := strings.Join(sum.Skipped, "\n")
	for _, want := range []string{"stored-XSS", "hidden-param", "cache-poisoning", "OAST"} {
		if !strings.Contains(joined, want) {
			t.Errorf("skipped notes do not mention %q:\n%s", want, joined)
		}
	}
	if sum.StoredPlants != 0 || sum.HiddenLeads != 0 {
		t.Fatalf("gated arms ran without --approve: plants=%d leads=%d", sum.StoredPlants, sum.HiddenLeads)
	}
	if got := readFile(t, filepath.Join(outDir, "stored-xss.jsonl")); strings.TrimSpace(got) != "" {
		t.Fatalf("stored-xss.jsonl not empty without --approve: %q", got)
	}
	if got := readFile(t, filepath.Join(outDir, "hidden-params.jsonl")); strings.TrimSpace(got) != "" {
		t.Fatalf("hidden-params.jsonl not empty without --approve: %q", got)
	}
	// The ungated arms still ran (boolean + timing + XSS probes).
	if hits.Load() == 0 {
		t.Fatal("ungated arms sent nothing — the run did not probe at all")
	}
}

func TestDriverTimingCandidateWithoutReflectionNeedsReview(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "SLEEP(5)") {
			// The fixture sleeps 2.2s, not 5s: the arm's
			// absolute floor is 2s, so the verdict is the
			// same while the test stays fast.
			time.Sleep(2200 * time.Millisecond)
		}
		w.Write([]byte("row: baseline"))
	}))
	defer srv.Close()
	outDir := t.TempDir()
	sum := runDetector(t, writeRunDir(t, []string{srv.URL + "/item?id=1"}), outDir, Options{ThinkTime: 0})
	if sum.Candidates != 0 {
		t.Fatalf("candidates %d, want 0 (timing alone is one signal)", sum.Candidates)
	}
	if sum.NeedsReview < 1 {
		t.Fatalf("needs-review %d, want >= 1 (timing candidate without reflection)", sum.NeedsReview)
	}
	if sum.ByKind["time-based"] != 0 {
		t.Fatalf("by_kind %v, want no confirmed time-based", sum.ByKind)
	}
	diffs := readFile(t, filepath.Join(outDir, "diffs.jsonl"))
	if !strings.Contains(diffs, "time-based") {
		t.Fatalf("diffs.jsonl has no time-based row:\n%s", diffs)
	}
}

func TestDriverCorruptLinesSkipped(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("this is not json\n")
	enc := json.NewEncoder(f)
	enc.Encode(intercept.RecordedRequest{Method: "GET", URL: "http://127.0.0.1/item?id=1", Path: "/item", Query: map[string][]string{"id": {"1"}}})
	f.Close()
	outDir := t.TempDir()
	sum := runDetector(t, dir, outDir, Options{ThinkTime: 0})
	if sum.Requests != 1 {
		t.Fatalf("requests %d, want 1 (corrupt line skipped)", sum.Requests)
	}
	if !strings.Contains(strings.Join(sum.Skipped, "\n"), "corrupt") {
		t.Fatalf("skipped notes %v do not mention the corrupt line", sum.Skipped)
	}
}

func TestDriverMissingRunDir(t *testing.T) {
	d := NewDetector(Options{Scope: testScope(), Client: core.NewClient(testScope())})
	if _, err := d.Run(); err == nil {
		t.Fatal("Run without --run-dir must fail")
	}
	d2 := NewDetector(Options{RunDir: t.TempDir(), Scope: testScope(), Client: core.NewClient(testScope())})
	if _, err := d2.Run(); err == nil {
		t.Fatal("Run on a dir without requests.jsonl must fail")
	}
}
