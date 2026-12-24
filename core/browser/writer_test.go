package browser

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core/intercept"
)

func mustWriter(t *testing.T) (*RunWriter, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "run")
	w, err := NewRunWriter(dir, "r6w1", "browser-r6w1", []string{"https://example.test/"}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	return w, dir
}

// TestWriterSummaryCounts: summary.json/md state the counts with
// the dedup rule, and the split "N recorded, of which M from
// proxy, K from browser" is present with M = 0 in a browse-only
// run dir.
func TestWriterSummaryCounts(t *testing.T) {
	w, dir := mustWriter(t)
	rec := &intercept.RecordedRequest{Method: "GET", URL: "https://example.test/", Host: "example.test", Path: "/"}
	w.RecordRequest(rec)
	w.RecordRoute("example.test", "/")
	w.RecordXHR("GET", "example.test", "/api/items")
	w.RecordXHR("GET", "example.test", "/api/items") // duplicate: dedups
	w.RecordSink(SourceSinkPair{Source: "location.hash", Sink: "innerHTML", PageURL: "https://example.test/"})
	w.RecordSink(SourceSinkPair{Source: "location.hash", Sink: "innerHTML", PageURL: "https://example.test/"}) // duplicate
	w.RecordJSEndpoint(CandidateEndpoint{URL: "https://example.test/api/items", Source: "js-bundle", Confidence: "candidate", BundleURL: "https://example.test/app.js"})
	w.RecordJSEndpoint(CandidateEndpoint{URL: "https://example.test/api/items", Source: "js-bundle", Confidence: "candidate", BundleURL: "https://example.test/app.js"}) // duplicate
	w.CountSkipped()
	if err := w.WriteSummary(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sum Summary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.RequestsRecorded != 1 || sum.BrowserRecorded != 1 || sum.ProxyRecorded != 0 {
		t.Fatalf("split = %d / proxy %d / browser %d, want 1 / 0 / 1", sum.RequestsRecorded, sum.ProxyRecorded, sum.BrowserRecorded)
	}
	if sum.DistinctRoutes != 1 || sum.DistinctXHREndpoints != 1 || sum.DistinctSinks != 1 || sum.DistinctJSCandidates != 1 {
		t.Fatalf("distinct counts = routes %d xhr %d sinks %d js %d, want 1/1/1/1", sum.DistinctRoutes, sum.DistinctXHREndpoints, sum.DistinctSinks, sum.DistinctJSCandidates)
	}
	if sum.SkippedOutOfScope != 1 {
		t.Fatalf("skipped = %d, want 1", sum.SkippedOutOfScope)
	}
	if sum.Dedup == "" || !strings.Contains(sum.Dedup, "distinct rows by ID") {
		t.Fatalf("dedup rule missing from summary.json: %q", sum.Dedup)
	}
	md, err := os.ReadFile(filepath.Join(dir, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "of which 0 from proxy, 1 from browser") {
		t.Fatalf("summary.md missing the split line:\n%s", md)
	}
	if !strings.Contains(string(md), "Dedup:") {
		t.Fatalf("summary.md missing the dedup rule:\n%s", md)
	}
	// The files are 0600 (Windows has no Unix permission bits
	// — the assertion is gated, per the R-program Windows
	// traps).
	if runtime.GOOS != "windows" {
		for _, name := range []string{"requests.jsonl", "sinks.jsonl", "js-endpoints.jsonl", "summary.json", "summary.md"} {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %o, want 0600", name, fi.Mode().Perm())
			}
		}
	}
}

// TestWriterIDsMonotonic: IDs are monotonic and distinct per run.
func TestWriterIDsMonotonic(t *testing.T) {
	w, dir := mustWriter(t)
	ids := []string{}
	for i := 0; i < 3; i++ {
		ids = append(ids, w.RecordRequest(&intercept.RecordedRequest{Method: "GET", URL: "https://example.test/", Host: "example.test", Path: "/"}))
	}
	if ids[0] != "req-r6w1-000001" || ids[1] != "req-r6w1-000002" || ids[2] != "req-r6w1-000003" {
		t.Fatalf("ids = %v", ids)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if len(strings.Split(strings.TrimSpace(string(data)), "\n")) != 3 {
		t.Fatalf("requests.jsonl should hold 3 rows:\n%s", data)
	}
}

// TestWriterResponseUnknownID: a response for an unknown row ID
// is dropped, never invented.
func TestWriterResponseUnknownID(t *testing.T) {
	w, dir := mustWriter(t)
	w.RecordResponse("req-r6w1-999999", 200)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "responses.jsonl"))
	if len(strings.TrimSpace(string(data))) != 0 {
		t.Fatalf("responses.jsonl should be empty, got %q", data)
	}
}

// TestWriterStreamCutFlag: the stream-cut flag survives into the
// summary (the run ends with what was captured, and says so).
func TestWriterStreamCutFlag(t *testing.T) {
	w, dir := mustWriter(t)
	w.SetStreamCut()
	if err := w.WriteSummary(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	md, _ := os.ReadFile(filepath.Join(dir, "summary.md"))
	if !strings.Contains(string(md), "stream ended early") {
		t.Fatalf("summary.md should record the stream cut:\n%s", md)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "summary.json"))
	var sum Summary
	_ = json.Unmarshal(data, &sum)
	if !sum.StreamCut {
		t.Fatal("summary.json stream_cut should be true")
	}
}
