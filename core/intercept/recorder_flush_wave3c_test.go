package intercept

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// wave3c: a recorded request/response must be readable from the
// JSONL files BEFORE shutdown/Close/Flush, so a force-killed
// proxy does not lose the capture (live defect 2026-12-15:
// requests/responses.jsonl stayed 0B 17s after a verified 200).
func TestWave3CRecorderFlushPerRecord(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(dir, "wave3c", "wave3c")
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	req := httptest.NewRequest("GET", "http://127.0.0.1:8080/api/item?id=42", nil)
	recordOne(t, rec, req, nil, &ResponseSummary{Status: 200, LengthBytes: 12})
	// No Flush, no Close: read straight from disk.
	reqData, err := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(reqData) == 0 || !strings.Contains(string(reqData), "/api/item") {
		t.Fatalf("requests.jsonl not flushed per-record before shutdown: %q", reqData)
	}
	respData, err := os.ReadFile(filepath.Join(dir, "responses.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(respData) == 0 || !strings.Contains(string(respData), "200") {
		t.Fatalf("responses.jsonl not flushed per-record before shutdown: %q", respData)
	}
}

// wave3c: summary.json must exist as a periodic snapshot while
// the proxy is still running (every 25 records), not only on
// graceful Shutdown, so a force-kill keeps counts too.
func TestWave3CProxySummarySnapshotWhileRunning(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(filepath.Join(dir, "config"), false)
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "run")
	rec, err := NewRecorder(outDir, "wave3c", "wave3c")
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 10000, AllowedMethods: []string{"GET", "HEAD"}}
	px := NewProxy(scope, ca, rec, nil, "wave3c", "wave3c", "127.0.0.1:0", outDir, "", "", nil)
	proxySrv := httptest.NewServer(px)
	defer proxySrv.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	for i := 0; i < 25; i++ {
		resp, err := client.Get(upstream.URL + "/")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("request %d status = %d", i, resp.StatusCode)
		}
	}
	data, err := os.ReadFile(filepath.Join(outDir, "summary.json"))
	if err != nil {
		t.Fatalf("summary.json missing while proxy still running (no Shutdown yet): %v", err)
	}
	if !strings.Contains(string(data), "\"total_recorded\": 25") {
		t.Fatalf("summary snapshot should show total_recorded 25, got %s", data)
	}
}
