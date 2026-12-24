package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/events"
)

// writeLive86Registry writes a 3-brain registry (H01, BC01, H17)
// and points SHIKARI_BRAINS at it. full adds the registry detail
// Phase 2 shows in the hunter inspector: ceiling, CWE, mode,
// summary, steps, payload generator, validation and skips.
func writeLive86Registry(t *testing.T, full bool) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "brains.json")
	data := `{"hunters": [
  {"id": "H01", "slug": "a01", "name": "BOLA Hunter", "module": "a01"},
  {"id": "BC01", "slug": "xxe-injection", "name": "XXE Injection", "module": "bugclasses"},
  {"id": "H17", "slug": "h17_llm", "name": "LLM Surface", "module": "ai-pack"}
]}`
	if full {
		data = `{"hunters": [
  {"id": "H01", "slug": "a01", "name": "BOLA Hunter", "module": "a01", "family": "H", "cwe": "CWE-639", "ceiling": "High", "mode": "probe", "summary": "Object IDs -> cross-account replay candidate.", "steps": ["Select auth-gated inventory endpoints.", "Guest probe each gated path.", "Extract object IDs first; never guess."], "payloads": {"generator": null, "encodings": [], "mutation": "none", "detector_wired": false}, "validation": {"method": "control + re-probe twice", "control": "unprobed baseline"}, "skips": [{"code": "no-two-live-sessions", "reason": "Fewer than 2 live sessions."}]},
  {"id": "BC01", "slug": "xxe-injection", "name": "XXE Injection", "module": "bugclasses"},
  {"id": "H17", "slug": "h17_llm", "name": "LLM Surface", "module": "ai-pack"}
]}`
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_BRAINS", p)
}

// writeLive86Events writes windowed hunter runs: H01 runs with 2
// payloads + 1 request, BC01 with 1 payload, H17 still running,
// katana still running, nmap finished. Payloads emitted between a
// hunter's start and done belong to that hunter's window.
func writeLive86Events(t *testing.T, dir string) {
	t.Helper()
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	defer func() { _ = e.Close(); events.SetCurrent(nil) }()
	events.Emit(events.HunterStart("H01"))
	events.Emit(events.Payload("sqli", "q", "magic:sqli", "magic", "https://example.test/api/h01-a", 200, 45))
	events.Emit(events.Payload("sqli", "q", "magic:sqli", "magic", "https://example.test/api/h01-b", 200, 45))
	events.Emit(events.Request("GET", "https://example.test/api/h01-c", 200, 45))
	events.Emit(events.HunterResult("H01", 2, true, 120, ""))
	events.Emit(events.HunterStart("BC01"))
	events.Emit(events.Payload("xss", "q", "magic:xss", "magic", "https://example.test/api/bc01-a", 200, 45))
	events.Emit(events.HunterResult("BC01", 0, true, 40, ""))
	events.Emit(events.HunterStart("H17"))
	events.Emit(events.ToolStart([]string{"katana", "-u", "https://example.test"}))
	exit := 0
	events.Emit(events.ToolDone([]string{"nmap", "-sV", "example.test"}, exit, 900, ""))
}

func nowStripLine(t *testing.T, view string) string {
	t.Helper()
	for _, ln := range strings.Split(view, "\n") {
		if strings.Contains(ln, "NOW ▸") {
			return ln
		}
	}
	t.Fatalf("view has no NOW strip:\n%s", view)
	return ""
}

const miniDotFrames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

// The NOW strip shows the running hunter AND the running tool
// (two segments) with a spinner frame, the probed URL and the
// stopwatch elapsed — never a dead-looking row.
func TestNowStripRunningHunterAndTool(t *testing.T) {
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	writeLive86Events(t, dir)
	m := NewLiveModel(dir, nil)
	v := m.View().Content
	if !strings.Contains(v, "elapsed 00:00") {
		t.Fatalf("header must show the stopwatch elapsed:\n%s", v)
	}
	now := nowStripLine(t, v)
	for _, want := range []string{"H17", "katana"} {
		if !strings.Contains(now, want) {
			t.Fatalf("NOW strip missing %q:\n%s", want, now)
		}
	}
	// Dedupe (re-skin): elapsed lives in the header once,
	// not repeated in the NOW strip.
	if strings.Contains(now, "00:00") {
		t.Fatalf("NOW strip must not repeat header elapsed:\n%s", now)
	}
	if !strings.ContainsAny(now, miniDotFrames) {
		t.Fatalf("NOW strip must show a MiniDot spinner frame:\n%s", now)
	}
}

// The LIVE tail follows new events: after appending an event and
// one 100ms tick, the tail shows it. g releases follow, G jumps
// back to live.
func TestLiveTailFollowsEvents(t *testing.T) {
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	writeLive86Events(t, dir)
	m := NewLiveModelVerbose(dir, nil, true)
	if !m.logFollow {
		t.Fatal("tail must follow by default")
	}
	updated, _ := m.Update(tickMsg{})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); strings.Contains(got, "api/second") {
		t.Fatalf("tail must not show the second event before it exists:\n%s", got)
	}
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	events.Emit(events.Payload("sqli", "q", "magic:sqli", "magic", "https://example.test/api/second", 200, 45))
	_ = e.Close()
	events.SetCurrent(nil)
	updated, _ = m.Update(tickMsg{})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); !strings.Contains(got, "api/second") {
		t.Fatalf("tail must follow the new event after one tick:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "g"})
	m = updated.(LiveModel)
	if m.logFollow {
		t.Fatal("g must release follow")
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "G"})
	m = updated.(LiveModel)
	if !m.logFollow {
		t.Fatal("G must jump back to live (follow)")
	}
}

// A running hunter row shows a spinner (not blank); a done
// hunter with zero results shows "0 new candidate(s)".
func TestRunningHunterRowSpinner(t *testing.T) {
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	writeLive86Events(t, dir)
	m := NewLiveModel(dir, nil)
	lines, _ := m.displayedHunterRows(10)
	var h17, bc01 string
	for _, ln := range lines {
		if strings.Contains(ln, "H17") {
			h17 = ln
		}
		if strings.Contains(ln, "BC01") {
			bc01 = ln
		}
	}
	if h17 == "" || bc01 == "" {
		t.Fatalf("hunter rows must show H17 + BC01: %v", lines)
	}
	if !strings.ContainsAny(h17, miniDotFrames) || !strings.Contains(h17, "running") {
		t.Fatalf("running hunter row must show a spinner, not a blank: %q", h17)
	}
	if !strings.Contains(bc01, "0 new candidate(s)") {
		t.Fatalf("done hunter with zero results must say 0, not blank: %q", bc01)
	}
}

// Per-hunter attribution counts probes for the right hunter:
// H01's window holds 2 payloads + 1 request, BC01's holds 1
// payload, and the H01 inspector shows its split + current URL.
func TestPerHunterAttribution(t *testing.T) {
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	writeLive86Events(t, dir)
	m := NewLiveModel(dir, nil)
	byID := map[string]hunterRow{}
	for _, r := range m.hunterRows() {
		byID[r.id] = r
	}
	st := m.hunterProbeStatsFor(byID["H01"])
	if st.payloads != 2 || st.requests != 1 {
		t.Fatalf("H01 must attribute 2 payloads + 1 request, got %+v", st)
	}
	if st.currentURL != "https://example.test/api/h01-c" {
		t.Fatalf("H01 current URL must be the latest attributed probe, got %q", st.currentURL)
	}
	stBC := m.hunterProbeStatsFor(byID["BC01"])
	if stBC.payloads != 1 || stBC.requests != 0 {
		t.Fatalf("BC01 must attribute 1 payload + 0 requests, got %+v", stBC)
	}
	if line := m.hunterProgressLine(byID["H01"]); !strings.Contains(line, "2 payloads") || !strings.Contains(line, "1 reqs") {
		t.Fatalf("H01 progress line must show its attributed probes: %q", line)
	}
	// Open the H01 inspector (tab to hunters, enter).
	updated, _ := m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	got := stripANSI(m.View().Content)
	for _, want := range []string{"hunt > H01", "payloads: 2 sent of 3 hunt-wide", "current URL:", "example.test/api/h01-c"} {
		if !strings.Contains(got, want) {
			t.Fatalf("H01 inspector missing %q:\n%s", want, got)
		}
	}
}

// The hunter inspector shows exactly what brains.json records:
// ceiling + CWE + mode, summary, steps, detector method/control,
// payload generator, skip reasons — no invented fields.
func TestHunterInspectorRegistryDetail(t *testing.T) {
	writeLive86Registry(t, true)
	dir := fixtureDir(t)
	writeLive86Events(t, dir)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	got := stripANSI(m.View().Content)
	for _, want := range []string{
		"ceiling: High · CWE-639 · mode probe",
		"summary: Object IDs", "cross-account replay", "candidate.",
		"steps (3):",
		"1. Select auth-gated inventory endpoints.",
		"detector: control + re-probe twice",
		"control: unprobed baseline",
		"payloads: generator none · detector wired: false",
		"no-two-live-sessions: Fewer than 2 live sessions.",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("H01 inspector missing %q:\n%s", want, got)
		}
	}
}

// The tool inspector streams the tool's raw output file into
// its tail, counts nuclei templates from the resolver, and
// maps findings by module.
func TestToolInspectorStreamedTail(t *testing.T) {
	dir := fixtureDir(t)
	writeLive83Events(t, dir)
	writeFile(t, dir, "discovery/raw/katana.out", "katana line one\nkatana line two\nkatana line three\n")
	tplDir := t.TempDir()
	for _, f := range []string{"a.yaml", "b.yml", "c.txt"} {
		if err := os.WriteFile(filepath.Join(tplDir, f), []byte("id: x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SHIKARI_TEMPLATES_DIR", tplDir)
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	exit := 0
	events.Emit(events.ToolStart([]string{"nuclei", "-t", tplDir}))
	events.Emit(events.ToolDone([]string{"nuclei", "-t", tplDir}, exit, 500, "nuclei: 1 finding(s)"))
	_ = e.Close()
	events.SetCurrent(nil)
	m := NewLiveModel(dir, nil)
	// Newest finished tool first: nuclei.
	updated, _ := m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	got := stripANSI(m.View().Content)
	for _, want := range []string{
		"tools > nuclei",
		"templates/rules loaded: 2 templates",
		"findings mapped: none recorded for this run",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("nuclei inspector missing %q:\n%s", want, got)
		}
	}
	// The templates line carries the full temp-dir path, so it
	// wraps in the center panel — the view shows the count, the
	// full string is the data.
	if line := m.toolTemplatesLine("nuclei"); line != "templates/rules loaded: 2 templates ("+tplDir+")" {
		t.Fatalf("nuclei templates line must be the full string, got %q", line)
	}
	// Down twice: nmap, then katana with its streamed tail.
	updated, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	m = updated.(LiveModel)
	got = stripANSI(m.View().Content)
	for _, want := range []string{
		"tools > katana",
		"katana line one",
		"katana line three",
		"templates/rules loaded: n/a for katana — not a",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("katana inspector missing %q:\n%s", want, got)
		}
	}
	if line := m.toolTemplatesLine("katana"); line != "templates/rules loaded: n/a for katana — not a template-driven tool" {
		t.Fatalf("katana templates line must be the full string, got %q", line)
	}
}

// The phase progress bar is the done-phase count: the fixture
// has 1 of 7 phases done (only a hunt done checkpoint; counts
// and inventory are detail, not ticks - fixwave P1-1). Honest progress
// (3 Dec 2026): the bar is a COUNT, never a percent — the old
// assertion pinned "85%", a phase-count percent that reads as
// work done.
func TestPhaseProgressBar(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	done, total := m.phaseProgress()
	if done != 1 || total != 7 {
		t.Fatalf("fixture progress must be 1/7 (checkpoint only), got %d/%d", done, total)
	}
	got := stripANSI(m.View().Content)
	if !strings.Contains(got, "1/7 phases") {
		t.Fatalf("left rail must show the progress bar:\n%s", got)
	}
	if strings.Contains(got, "85%") {
		t.Fatalf("left rail must not render a percent:\n%s", got)
	}
}

// WAF note: a high 403 share among payload probes surfaces as
// the count + "probes eaten"; a lone 4xx stays a question.
func TestWAFSignal(t *testing.T) {
	dir := fixtureDir(t)
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	for i := 0; i < 4; i++ {
		events.Emit(events.Payload("sqli", "q", "magic:sqli", "magic", "https://example.test/api/x", 403, 10))
	}
	events.Emit(events.Payload("sqli", "q", "magic:sqli", "magic", "https://example.test/api/x", 200, 10))
	_ = e.Close()
	events.SetCurrent(nil)
	m := NewLiveModel(dir, nil)
	// The WAF line (55 chars) wraps in the 28-col sidebar, so
	// the verdict is asserted by its wrapped segments, not as
	// one unbroken string — the count and "probes eaten" must
	// both survive the wrap.
	if got := stripANSI(m.View().Content); !strings.Contains(got, "WAF?: 4x 403 of 5 payload") || !strings.Contains(got, "probes (>=50%) — probes") || !strings.Contains(got, "eaten") {
		t.Fatalf("high payload-403 share must surface the WAF signal:\n%s", got)
	}

	dir2 := fixtureDir(t)
	e, err = events.Open(dir2)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	events.Emit(events.Request("GET", "https://example.test/api/x", 404, 10))
	_ = e.Close()
	events.SetCurrent(nil)
	m2 := NewLiveModel(dir2, nil)
	got := m2.View().Content
	if !strings.Contains(got, "WAF?: 1x 4xx — probes") || !strings.Contains(got, "blocked") {
		t.Fatalf("lone 4xx must stay a question:\n%s", got)
	}
	if strings.Contains(got, "probes eaten") {
		t.Fatalf("lone 4xx must not claim probes eaten:\n%s", got)
	}
}
