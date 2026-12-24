package core

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureRedactsAndPersists(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer StopCapture()
	SetCaptureLabel("h07_ssrf")
	RecordExchange(Exchange{
		Method: "GET",
		URL:    "https://lab.example.test/fetch?url=x&token=CANARY_QTOKEN_08aa",
		Status: 403,
		ReqHeaders: map[string]string{
			"Cookie":        "[REDACTED]",
			"Authorization": "[REDACTED]",
		},
		ReqBody:  "api_key=CANARY_APIKEY_71bc",
		RespBody: "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart cookie=CANARY_COOKIE_9f3a",
	})
	RecordToolRun(ToolRun{
		Tool: "katana", Argv: []string{"katana", "-H", "Cookie: CANARY_COOKIE_9f3a"},
		ExitCode: 0, StdoutBytes: 10, StdoutExcerpt: "ok token=CANARY_QTOKEN_08aa",
	})
	StopCapture()
	for _, name := range []string{"exchanges.jsonl", "toolruns.jsonl"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, canary := range []string{"CANARY_QTOKEN_08aa", "CANARY_APIKEY_71bc", "CANARY_COOKIE_9f3a", "eyJhbGciOiJIUzI1NiJ9"} {
			if strings.Contains(string(data), canary) {
				t.Fatalf("canary %s leaked into %s: %s", canary, name, data)
			}
		}
		if !strings.Contains(string(data), "ex-000001") && name == "exchanges.jsonl" {
			t.Fatalf("exchange id missing: %s", data)
		}
		if name == "exchanges.jsonl" && !strings.Contains(string(data), `"retained":true`) {
			t.Fatalf("403 exchange must be retained: %s", data)
		}
	}
}

func TestCaptureHeadersSensitive(t *testing.T) {
	h := http.Header{}
	h.Set("Cookie", "session=abc")
	h.Set("X-Api-Key", "xyz")
	h.Set("User-Agent", "SHIKARI/test")
	out := CaptureHeaders(h)
	if out["Cookie"] != "[REDACTED]" || out["X-Api-Key"] != "[REDACTED]" {
		t.Fatalf("sensitive headers not redacted: %v", out)
	}
	if out["User-Agent"] == "" {
		t.Fatal("benign header dropped")
	}
}

func TestCaptureOffIsNoop(t *testing.T) {
	StopCapture()
	RecordExchange(Exchange{Method: "GET", URL: "https://x.test/"})
	RecordToolRun(ToolRun{Tool: "nmap"})
	if CaptureActive() {
		t.Fatal("capture should be off")
	}
}
