package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestOpenEmitReadAll(t *testing.T) {
	dir := t.TempDir()
	e, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	SetCurrent(e)
	defer func() { _ = e.Close(); SetCurrent(nil) }()
	SetStep("hunt")

	// One event of every type (the twin proof asserts all of them
	// appear in a real run; here the constructors + round-trip are
	// what is under test).
	exit := 0
	evs := []Event{
		Phase("hunt", "", "running", "hunt started"),
		HunterStart("a01"),
		HunterDone("a01", 2, true, 120),
		ToolStart([]string{"subfinder", "-d", "example.com"}),
		ToolDone([]string{"subfinder", "-d", "example.com"}, exit, 300, "ran OK"),
		Payload("H16", "q", "xss.txt:3", "vendored", "https://example.com/?q=marker", 200, 45),
		Request("GET", "https://example.com/api", 200, 120),
		Verdict("validate", "EV-A01-R001", "confirmed", ""),
		Verdict("validate", "EV-H16-001", "rejected", "reflection is not proof"),
		Rule("correlate", "R9", "api surface exposed"),
	}
	for _, ev := range evs {
		Emit(ev)
	}
	if err := e.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	SetCurrent(nil)

	// The file must be valid JSONL, one event per line, in order.
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != len(evs) {
		t.Fatalf("got %d lines, want %d", len(lines), len(evs))
	}
	got, err := ReadAll(dir)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != len(evs) {
		t.Fatalf("ReadAll returned %d events, want %d", len(got), len(evs))
	}
	wantTypes := []string{TypePhase, TypeHunterStart, TypeHunterDone, TypeToolStart, TypeToolDone,
		TypePayloadSent, TypeRequestSent, TypeValidateVerdict, TypeValidateVerdict, TypeCorrelateRule}
	for i, want := range wantTypes {
		if got[i].Type != want {
			t.Errorf("event %d: type %q, want %q", i, got[i].Type, want)
		}
		if got[i].Ts.IsZero() {
			t.Errorf("event %d: zero timestamp", i)
		}
	}
	if got[5].Generator != "H16" || got[5].Param != "q" || got[5].Ref != "xss.txt:3" {
		t.Errorf("payload event: %+v", got[5])
	}
	if got[4].Exit == nil || *got[4].Exit != 0 {
		t.Errorf("tool_done exit: %+v", got[4])
	}
	if got[7].Verdict != "confirmed" || got[8].Verdict != "rejected" {
		t.Errorf("verdicts: %q %q", got[7].Verdict, got[8].Verdict)
	}
	if got[9].Rule != "R9" {
		t.Errorf("rule event: %+v", got[9])
	}
}

func TestEmitNoCurrentIsNoop(t *testing.T) {
	SetCurrent(nil)
	// Must not panic and must not write anywhere.
	Emit(Request("GET", "https://example.com/", 200, 1))
	Emit(Phase("hunt", "", "done", "x"))
}

func TestResetKeepsOnlyListedSteps(t *testing.T) {
	dir := t.TempDir()
	e, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer e.Close()
	SetCurrent(e)
	defer SetCurrent(nil)
	SetStep("discover")
	Emit(Request("GET", "https://example.com/a", 200, 10))
	SetStep("hunt")
	Emit(Request("GET", "https://example.com/b", 200, 10))
	Emit(HunterStart("a01"))
	SetStep("validate")
	Emit(Verdict("validate", "EV-1", "confirmed", ""))

	// A fresh hunt keeps the discover phase and drops the rest —
	// the same shape as the checkpoint log's discoverDoneEvents.
	if err := e.Reset("discover", "live", "endpoints", "fingerprint"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	got, err := ReadAll(dir)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("after Reset: %d events, want 1 (the discover request)", len(got))
	}
	if got[0].Step != "discover" || got[0].URL != "https://example.com/a" {
		t.Errorf("kept event: %+v", got[0])
	}

	// Emits still work after a reset.
	Emit(HunterStart("a05"))
	got, _ = ReadAll(dir)
	if len(got) != 2 {
		t.Fatalf("after post-reset emit: %d events, want 2", len(got))
	}

	// Empty keep drops everything.
	if err := e.Reset(); err != nil {
		t.Fatalf("Reset(): %v", err)
	}
	got, _ = ReadAll(dir)
	if len(got) != 0 {
		t.Fatalf("after Reset(): %d events, want 0", len(got))
	}
}

func TestConcurrentEmitsStayValidJSONL(t *testing.T) {
	dir := t.TempDir()
	e, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	SetCurrent(e)
	defer func() { _ = e.Close(); SetCurrent(nil) }()

	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				Emit(Request("GET", "https://example.com/x", 200, int64(g)))
			}
		}(g)
	}
	wg.Wait()
	if err := e.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	SetCurrent(nil)

	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1000 {
		t.Fatalf("got %d lines, want 1000", len(lines))
	}
	for i, line := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d is not valid JSON: %v", i, err)
		}
	}
}

func TestTruncateURL(t *testing.T) {
	short := "https://example.com/a"
	if got := TruncateURL(short); got != short {
		t.Errorf("short URL changed: %q", got)
	}
	long := "https://example.com/" + strings.Repeat("x", 300)
	got := TruncateURL(long)
	if len(got) > MaxURLLen+len("…(truncated)") {
		t.Errorf("long URL not truncated: len %d", len(got))
	}
	if !strings.HasSuffix(got, "…(truncated)") {
		t.Errorf("truncated URL missing marker: %q", got)
	}
}
