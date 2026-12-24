// Brain v2 Phase C (C4, DESIGN.md §7.1/§8): the two strategy
// event constructors produce the exact JSONL lines the TUI
// parser expects (round-trip through Open / Emit / ReadAll).
package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStrategyEvents(t *testing.T) {
	dir := t.TempDir()
	e, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	SetCurrent(e)
	SetStep("hunt")
	defer func() { _ = e.Close(); SetCurrent(nil) }()

	evs := []Event{
		StrategySelected("nuclei", []string{"S96", "S97", "sev-critical"}, "a3f9c21e", 1, 3, "exact"),
		StrategyOutcome("nuclei", "a3f9c21e9d8c7b6a5", "confirmed"),
		StrategySelected("dalfox", []string{"S15"}, "0123456789abcdef", 2, 3, "none"),
		StrategyOutcome("dalfox", "0123456789abcdef", "empty"),
	}
	for _, ev := range evs {
		Emit(ev)
	}
	if err := e.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	SetCurrent(nil)

	// The raw lines carry the exact Detail strings the TUI
	// parser (parseStrategyDetail) splits on, and the
	// history_source field only on the selected events.
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != len(evs) {
		t.Fatalf("got %d lines, want %d", len(lines), len(evs))
	}
	var raw []map[string]any
	for _, ln := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("line is not JSON: %v", err)
		}
		raw = append(raw, m)
	}
	if raw[0]["detail"] != "S96+S97+sev-critical · seed a3f9c21e · budget 1/3" {
		t.Errorf("selected Detail: %q", raw[0]["detail"])
	}
	if raw[0]["history_source"] != "exact" {
		t.Errorf("selected history_source: %v", raw[0]["history_source"])
	}
	if _, ok := raw[1]["history_source"]; ok {
		t.Errorf("outcome event must not carry history_source: %v", raw[1])
	}
	if raw[1]["detail"] != "a3f9c21e… · confirmed" {
		t.Errorf("outcome Detail: %q", raw[1]["detail"])
	}
	if raw[2]["detail"] != "S15 · seed 0123456789abcdef · budget 2/3" {
		t.Errorf("selected Detail: %q", raw[2]["detail"])
	}
	if raw[3]["detail"] != "01234567… · empty" {
		t.Errorf("outcome Detail: %q", raw[3]["detail"])
	}

	got, err := ReadAll(dir)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != len(evs) {
		t.Fatalf("ReadAll returned %d events, want %d", len(got), len(evs))
	}
	wantTypes := []string{TypeStrategySelected, TypeStrategyOutcome, TypeStrategySelected, TypeStrategyOutcome}
	for i, want := range wantTypes {
		if got[i].Type != want {
			t.Errorf("event %d: type %q, want %q", i, got[i].Type, want)
		}
		if got[i].Ts.IsZero() {
			t.Errorf("event %d: zero timestamp", i)
		}
	}
	if got[0].Item != "nuclei" || got[0].Verdict != "" {
		t.Errorf("selected event: item %q verdict %q (want nuclei, pending)", got[0].Item, got[0].Verdict)
	}
	if got[0].HistorySource != "exact" || got[2].HistorySource != "none" {
		t.Errorf("history sources: %q %q", got[0].HistorySource, got[2].HistorySource)
	}
	if got[1].Item != "nuclei" || got[1].Verdict != "confirmed" {
		t.Errorf("outcome event: %+v", got[1])
	}
	if got[3].Verdict != "empty" {
		t.Errorf("outcome event: %+v", got[3])
	}

	// The Phase A event rule holds for the new constructors
	// too: Emit with no emitter set drops silently, never
	// panics.
	Emit(StrategySelected("nuclei", []string{"S96"}, "a3f9c21e", 1, 3, "none"))
	Emit(StrategyOutcome("nuclei", "a3f9c21e9d8c7b6a5", "confirmed"))
}
