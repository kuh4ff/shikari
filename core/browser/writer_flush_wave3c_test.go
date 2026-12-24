package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/intercept"
)

// wave3c: browser run-writer rows must be readable before
// Close/WriteSummary (same buffered-until-shutdown class as the
// intercept recorder).
func TestWave3CWriterFlushPerRecord(t *testing.T) {
	w, dir := mustWriter(t)
	defer w.Close()
	id := w.RecordRequest(&intercept.RecordedRequest{Method: "GET", URL: "https://example.test/", Host: "example.test", Path: "/"})
	w.RecordResponse(id, 200)
	w.RecordSink(SourceSinkPair{Source: "location.hash", Sink: "innerHTML", PageURL: "https://example.test/"})
	w.RecordJSEndpoint(CandidateEndpoint{URL: "https://example.test/api/items", Source: "js-bundle", Confidence: "candidate", BundleURL: "https://example.test/app.js"})
	for name, want := range map[string]string{
		"requests.jsonl":     "example.test",
		"responses.jsonl":    "200",
		"sinks.jsonl":        "innerHTML",
		"js-endpoints.jsonl": "/api/items",
	} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(data) == 0 || !strings.Contains(string(data), want) {
			t.Fatalf("%s not flushed per-record before shutdown: %q", name, data)
		}
	}
}
