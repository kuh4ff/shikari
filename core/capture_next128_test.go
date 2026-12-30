package core

// NEXT128 probe: capture resync must be amortized O(1) per
// record, not O(file size). NEXT122 lab: exchanges.jsonl
// 162MB, every RecordExchange re-read the whole file
// (countLines os.ReadFile), validate throughput fell from
// 10,172 req/5min to 4,748 req/5min as the file grew.
// Duplicate-ID protection (external writer appends between
// records) must survive the fix exactly.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNext128CaptureResyncAmortized(t *testing.T) {
	dir := t.TempDir()
	// Seed a large exchanges.jsonl: 120k lines x ~300B = ~36MB,
	// the shape of a resumed hunt/validate run dir.
	line := `{"id":"ex-seed","seq":0,"ts":"2026-12-28T00:00:00Z","method":"GET","url":"http://127.0.0.1/api/` +
		strings.Repeat("x", 180) + `","status":200,"duration_ms":1}` + "\n"
	var b strings.Builder
	for i := 0; i < 120000; i++ {
		b.WriteString(line)
	}
	seedPath := filepath.Join(dir, "exchanges.jsonl")
	if err := os.WriteFile(seedPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer StopCapture()
	start := time.Now()
	for i := 0; i < 100; i++ {
		RecordExchange(Exchange{Method: "GET", URL: "http://127.0.0.1/api/chats", Status: 200})
	}
	elapsed := time.Since(start)
	t.Logf("NEXT128 capture: 100 records on 36MB exchanges.jsonl took %s", elapsed)
	if elapsed > 250*time.Millisecond {
		t.Fatalf("capture resync is O(file) per record: 100 records took %s on a 36MB file (want amortized O(1), <250ms)", elapsed)
	}
	// Seq continued from the seed, no reuse.
	data, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"id":"ex-120100"`) {
		t.Fatalf("last exchange id ex-120100 missing (seq did not continue from 120000 seed)")
	}
	// External writer appends 5 lines behind our back: the
	// next record must skip past them, never mint a duplicate.
	f, err := os.OpenFile(seedPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		fmt.Fprintf(f, "{\"id\":\"ex-ext-%d\"}\n", i)
	}
	_ = f.Close()
	RecordExchange(Exchange{Method: "GET", URL: "http://127.0.0.1/api/chats", Status: 200})
	data, err = os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"id":"ex-120106"`) {
		t.Fatalf("external append not honoured: want next id ex-120106 after 120100+5 external lines")
	}
	// Partial last line (crashed writer, no trailing newline)
	// counts as a line, same as the old countLines semantics.
	f, err = os.OpenFile(seedPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"id":"ex-partial"}`)
	_ = f.Close()
	RecordExchange(Exchange{Method: "GET", URL: "http://127.0.0.1/api/chats", Status: 200})
	data, err = os.ReadFile(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"id":"ex-120108"`) {
		t.Fatalf("partial-line semantics changed: want ex-120108 (120106 + partial line + this record)")
	}
}
