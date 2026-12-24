package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Live capture proof: a real request through core.Client lands in
// exchanges.jsonl redacted, with label attribution.
func TestCaptureLiveHTTPExchange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=CANARY_COOKIE_9f3a")
		w.WriteHeader(403)
		_, _ = w.Write([]byte("blocked token=CANARY_QTOKEN_08aa"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer StopCapture()
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET", "HEAD", "POST"}})
	c.CaptureLabel = "h07_ssrf"
	res, err := c.GetWithCookie(srv.URL+"/fetch?token=CANARY_QTOKEN_08aa", "session=CANARY_COOKIE_9f3a")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 403 {
		t.Fatalf("status %d", res.Status)
	}
	StopCapture()
	data, err := os.ReadFile(filepath.Join(dir, "exchanges.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, canary := range []string{"CANARY_QTOKEN_08aa", "CANARY_COOKIE_9f3a"} {
		if strings.Contains(s, canary) {
			t.Fatalf("canary leaked into captured exchange: %s", s)
		}
	}
	for _, want := range []string{`"label":"h07_ssrf"`, `"status":403`, `"retained":true`, "ex-000001"} {
		if !strings.Contains(s, want) {
			t.Fatalf("captured exchange missing %s: %s", want, s)
		}
	}
}
