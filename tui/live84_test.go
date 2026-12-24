package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/events"
)

// writeLive84Registry writes a 4-brain registry and points
// SHIKARI_BRAINS at it (the live model loads the registry in its
// constructor, so the env var must be set first).
func writeLive84Registry(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "brains.json")
	data := `{"hunters": [
  {"id": "H01", "slug": "a01", "name": "BOLA Hunter", "module": "a01"},
  {"id": "H07", "slug": "h07_ssrf", "name": "SSRF Correlator", "module": "pack-inventory"},
  {"id": "BC01", "slug": "xxe-injection", "name": "XXE Injection", "module": "bugclasses"},
  {"id": "H17", "slug": "h17_llm", "name": "LLM Surface", "module": "ai-pack"}
]}`
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_BRAINS", p)
}

// writeLive84Events writes hunter verdicts: H01 done with 2
// candidates, H07 skipped (no collaborator), BC01 done with 0,
// a bugclasses module event (not a hunter row), H17 still running.
func writeLive84Events(t *testing.T, dir string) {
	t.Helper()
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	defer func() { _ = e.Close(); events.SetCurrent(nil) }()
	events.Emit(events.HunterStart("H01"))
	events.Emit(events.HunterResult("H01", 2, true, 120, ""))
	events.Emit(events.HunterStart("H07"))
	events.Emit(events.HunterResult("H07", 0, false, 0, "no collaborator configured - sink stays Info"))
	events.Emit(events.HunterStart("BC01"))
	events.Emit(events.HunterResult("BC01", 0, true, 40, ""))
	events.Emit(events.HunterStart("bugclasses"))
	events.Emit(events.HunterDone("bugclasses", 0, true, 900))
	events.Emit(events.HunterStart("H17"))
}

// The hunters board: one row per brain, status from the events,
// counts line, Tab reaches it, Enter drills into the hunter
// inspector (plan/86: the inspector lives in the center panel,
// the left rail keeps the hunters list for navigation).
func TestLiveModelHuntersBoard(t *testing.T) {
	writeLive84Registry(t)
	dir := fixtureDir(t)
	writeLive84Events(t, dir)
	m := NewLiveModel(dir, nil)
	rows := m.hunterRows()
	if len(rows) != 4 {
		t.Fatalf("want 4 hunter rows, got %d: %+v", len(rows), rows)
	}
	byID := map[string]hunterRow{}
	for _, r := range rows {
		byID[r.id] = r
	}
	if r := byID["H01"]; r.status != "done" || r.cands != 2 {
		t.Fatalf("H01 must be done with 2 candidates: %+v", r)
	}
	if r := byID["H07"]; r.status != "skipped" || !strings.Contains(r.detail, "no collaborator") {
		t.Fatalf("H07 must be skipped with the collaborator reason: %+v", r)
	}
	if r := byID["BC01"]; r.status != "done" || r.cands != 0 {
		t.Fatalf("BC01 must be done with 0 candidates: %+v", r)
	}
	if r := byID["H17"]; r.status != "running" {
		t.Fatalf("H17 must be running: %+v", r)
	}
	v := m.View().Content
	for _, want := range []string{"hunters (every brain):", "2 done (1 with candidates)", "1 skipped · 1 running", "0 not run", "H01 BOLA Hunter"} {
		if !strings.Contains(v, want) {
			t.Fatalf("view missing %q:\n%s", want, v)
		}
	}
	if strings.Contains(v, "bugclasses (unregistered)") {
		t.Fatalf("module events must not become hunter rows:\n%s", v)
	}
	updated, _ := m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	if got := m.View().Content; !strings.Contains(got, "hunters (every brain):") || !strings.Contains(got, "▸ hunters") {
		t.Fatalf("tab must move focus to hunters:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	got := stripANSI(m.View().Content)
	if !strings.Contains(got, "hunt > H01") || !strings.Contains(got, "H01 — BOLA HUNTER") {
		t.Fatalf("enter must open the H01 inspector:\n%s", got)
	}
	if !strings.Contains(got, "status: done") {
		t.Fatalf("inspector must show the hunter status:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	m = updated.(LiveModel)
	if got := m.View().Content; !strings.Contains(got, "hunt > H07") || !strings.Contains(got, "no collaborator configured") {
		t.Fatalf("moving down must switch the inspector to H07 with its skip reason:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if got := m.View().Content; strings.Contains(got, "hunt > H07") || !strings.Contains(got, "[CONFIRMED]") {
		t.Fatalf("esc must go back to the findings table:\n%s", got)
	}
}

// The compact log tail shows the last 10 checkpoints (was 6).
func TestLiveModelLogTail10(t *testing.T) {
	dir := fixtureDir(t)
	var sb strings.Builder
	for i := 1; i <= 12; i++ {
		sb.WriteString(`{"seq":` + itoa(i) + `,"ts":"x","step":"hunt","item":"a01","status":"done","detail":"` + itoa(i) + `"}` + "\n")
	}
	writeFile(t, dir, "checkpoints.jsonl", sb.String())
	m := NewLiveModel(dir, nil)
	tail := m.LogTail()
	if len(tail) != 10 {
		t.Fatalf("LogTail must return 10 lines, got %d: %v", len(tail), tail)
	}
	if !strings.Contains(tail[0], "— 3") || !strings.Contains(tail[9], "— 12") {
		t.Fatalf("LogTail must be lines 3..12: %v", tail)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	digits := []byte{}
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}

// A per-hunter verdict with ms=0 must not print a fake "0ms".
func TestFormatEventHunterDoneNoMs(t *testing.T) {
	line := formatEvent(events.HunterResult("H07", 0, false, 0, "no collaborator"))
	if strings.Contains(line, "0ms") {
		t.Fatalf("0ms must be omitted: %q", line)
	}
	if !strings.Contains(line, "no collaborator") || !strings.Contains(line, "skipped") {
		t.Fatalf("skip reason must survive: %q", line)
	}
	line = formatEvent(events.HunterDone("a01", 1, true, 120))
	if !strings.Contains(line, "120ms") {
		t.Fatalf("real ms must be shown: %q", line)
	}
}
