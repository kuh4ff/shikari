package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/gate"
)

// TUI crash fix + advanced dashboard (2026-11-29): the crash
// was an unrecovered panic in the background scan goroutine
// (cmd_tui.go runScanGuarded now recovers it); the dashboard
// strip, finding-detail scroll, display pause and finished
// summary are the redesign the user asked for. These tests pin
// the new behaviour — they never weaken an existing test.

func TestLiveModelRendersSmallTerminal(t *testing.T) {
	for _, size := range []struct{ w, h int }{{59, 15}, {80, 24}, {120, 40}} {
		dir := fixtureDir(t)
		m := NewLiveModel(dir, nil)
		updated, _ := m.Update(tea.WindowSizeMsg{Width: size.w, Height: size.h})
		m = updated.(LiveModel)
		v := stripANSI(m.View().Content) // must not panic on any size
		if size.w == 59 {
			if !strings.Contains(v, "too small") {
				t.Fatalf("59x15 view must say too small:\n%s", v)
			}
			continue
		}
		// The dashboard strip renders on every usable size.
		if !strings.Contains(v, "phase") {
			t.Fatalf("%dx%d view must show the dashboard strip:\n%s", size.w, size.h, v)
		}
	}
}

// The Tick/poll paths are the ones the crash screenshot pointed
// at (Tick.func1 → handleCommands): a Tick, a poll, a space
// (display pause) and a wheel event must never panic Update,
// on a fresh model with no files at all.
func TestLiveTickDoesNotPanic(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(LiveModel)
	for _, msg := range []tea.Msg{
		tickMsg(time.Now()),
		pollMsg(time.Now()),
		tea.KeyPressMsg{Code: tea.KeySpace},
		tea.MouseWheelMsg{Button: tea.MouseWheelDown},
		tickMsg(time.Now()),
		pollMsg(time.Now()),
	} {
		updated, _ := m.Update(msg)
		m = updated.(LiveModel)
	}
	_ = m.View().Content
}

func TestProofHash(t *testing.T) {
	hex64 := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name  string
		proof string
		want  string
	}{
		{"plain", "magic:sqli sha256:" + hex64 + " param=q", "sha256:" + hex64},
		{"none", "magic:sqli param=q (no hash)", ""},
		{"short", "sha256:abc123", ""},
		{"uppercase", "sha256:" + strings.ToUpper(hex64), "sha256:" + hex64},
		{"second", "sha256:zz sha256:" + hex64, "sha256:" + hex64},
		{"empty", "", ""},
	} {
		if got := proofHash(tc.proof); got != tc.want {
			t.Fatalf("%s: proofHash = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func longProofFinding() core.Candidate {
	hex64 := strings.Repeat("a", 64)
	proof := "magic:sqli sha256:" + hex64 + " param=q\n" + strings.Repeat("line of proof text\n", 30)
	return core.Candidate{
		ID: "EV-A01-R001", Module: "a01", Title: "SQLi candidate",
		URL:      "https://example.test/api/search?q=marker",
		Severity: "Medium", Confidence: "Medium",
		OWASP: "A03", CWE: "CWE-89", Proof: proof,
	}
}

func TestFindingDetailScroll(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(LiveModel)
	m.sum = Summary{Target: "example.test", CandidatesArr: []core.Candidate{longProofFinding()}}
	m.sum.Candidates = 1
	m.navFinding("EV-A01-R001")
	g := m.liveGeom()
	// The proof hash is its own line, and the detail shows the
	// first lines at scroll 0.
	_, _, first := m.findingCenter(g, 10)
	joined := strings.Join(first, "\n")
	// Markdown detail wraps the long hash at pane width (lane D);
	// the full hash must still be present across the wrap.
	flat := strings.ReplaceAll(strings.ReplaceAll(stripANSI(joined), " ", ""), "\u00a0", "")
	flat = strings.ReplaceAll(flat, "\n", "")
	if !strings.Contains(flat, "proofsha256:sha256:"+strings.Repeat("a", 64)) {
		t.Fatalf("detail must show the proof sha256 line:\n%s", joined)
	}
	if len(first) == 0 || !strings.Contains(first[0], "EV-A01-R001") {
		t.Fatalf("detail at scroll 0 must start with the finding title:\n%s", joined)
	}
	// Scrolling down shifts the window — the title leaves the
	// top and proof lines take its place.
	m.detailScroll = 5
	_, _, scrolled := m.findingCenter(g, 10)
	if len(scrolled) == 0 || strings.Contains(scrolled[0], "EV-A01-R001") {
		t.Fatalf("detail at scroll 5 must have shifted:\n%s", strings.Join(scrolled, "\n"))
	}
	// A huge offset clamps to the last page — never a panic,
	// never a blank page, never more rows than maxContent.
	m.detailScroll = 1 << 30
	_, _, clamped := m.findingCenter(g, 10)
	if len(clamped) == 0 || len(clamped) > 10 {
		t.Fatalf("detail at a huge scroll must clamp to a full page, got %d rows", len(clamped))
	}
	if !strings.Contains(strings.Join(clamped, "\n"), "line of proof text") {
		t.Fatalf("clamped detail must show the tail of the proof:\n%s", strings.Join(clamped, "\n"))
	}
	// The wheel scrolls the detail (and the keys do too).
	m.detailScroll = 0
	updated, _ = m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	m = updated.(LiveModel)
	if m.detailScroll == 0 {
		t.Fatal("wheel down in the finding detail must scroll it")
	}
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	m = updated.(LiveModel)
	if m.detailScroll < 10 {
		t.Fatalf("pgdn must scroll the detail further, offset = %d", m.detailScroll)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyHome})
	m = updated.(LiveModel)
	if m.detailScroll != 0 {
		t.Fatalf("home must scroll the detail to the top, offset = %d", m.detailScroll)
	}
}

func TestDashboardLine(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	m.sum = Summary{Endpoints: 12, Candidates: 5, Confirmed: 2, Rejected: 3}
	m.evReq, m.evPay = 100, 42
	m.scopeRate, m.scopeHosts = 5, 6
	line := m.dashboardLine(200)
	for _, want := range []string{"phase", "endpoints 12", "candidates 5", "confirmed 2", "rejected 3", "reqs 100", "payloads 42", "scope 6 hosts", "5/s"} {
		if !strings.Contains(line, want) {
			t.Fatalf("dashboard strip missing %q:\n%s", want, line)
		}
	}
	m.frozen = true
	if !strings.Contains(m.dashboardLine(200), "FROZEN") {
		t.Fatal("dashboard strip must show FROZEN while the display is paused")
	}
	m.frozen = false
	m.finished = true
	m.crashLog = "/tmp/x/crash.log"
	if line := m.dashboardLine(200); !strings.Contains(line, "CRASH") || !strings.Contains(line, "crash.log") {
		t.Fatalf("dashboard strip must show the crash log path when finished after a crash:\n%s", line)
	}
}

func TestLivePauseToggle(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(LiveModel)
	// space pauses the display
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	m = updated.(LiveModel)
	if !m.frozen {
		t.Fatal("space must pause the live display")
	}
	// A poll while frozen must not re-read the summary — the
	// screen stays exactly as it was.
	m.sum = Summary{Endpoints: 99}
	updated, _ = m.Update(pollMsg(time.Now()))
	m = updated.(LiveModel)
	if m.sum.Endpoints != 99 {
		t.Fatalf("poll while frozen must not re-read the summary, got %d endpoints", m.sum.Endpoints)
	}
	// space again resumes and re-reads (the fixture dir's
	// summary has LoadSummary(dir).Endpoints endpoints — the
	// re-read must land on the file's value, not the frozen 99).
	wantEndpoints := LoadSummary(dir).Endpoints
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	m = updated.(LiveModel)
	if m.frozen {
		t.Fatal("space again must resume the live display")
	}
	if m.sum.Endpoints != wantEndpoints {
		t.Fatalf("resume must re-read the summary, got %d endpoints, want %d", m.sum.Endpoints, wantEndpoints)
	}
	// The NOW strip shows the frozen mark while paused.
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	m = updated.(LiveModel)
	if v := m.View().Content; !strings.Contains(v, "FROZEN") {
		t.Fatalf("frozen view must show FROZEN:\n%s", v)
	}
	// :pause / :resume do the same as space (runCommand is
	// the function the `:` path calls) — resume first so
	// :pause is tested from the unfrozen state.
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeySpace})
	m = updated.(LiveModel)
	if m.frozen {
		t.Fatal("space must resume the live display here")
	}
	m.runCommand("pause", nil)
	if !m.frozen {
		t.Fatal(":pause must pause the live display")
	}
	m.runCommand("resume", nil)
	if m.frozen {
		t.Fatal(":resume must resume the live display")
	}
}

func TestLiveGeomTopRows(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(LiveModel)
	// Shell re-skin (default): header + crumbs/run-tabs +
	// NOW + dashboard = 4 (tabs ride the crumbs row).
	if got := m.liveTopRows(); got != 4 {
		t.Fatalf("shell liveTopRows = %d, want 4", got)
	}
	if g := m.liveGeom(); g.bodyTop != m.liveTopRows() {
		t.Fatalf("shell bodyTop %d != liveTopRows %d", g.bodyTop, m.liveTopRows())
	}
	// Classic opt-out: same 4 top rows.
	m.redesignedTUI = false
	if got := m.liveTopRows(); got != 4 {
		t.Fatalf("classic liveTopRows = %d, want 4", got)
	}
	if g := m.liveGeom(); g.bodyTop != m.liveTopRows() {
		t.Fatalf("classic bodyTop %d != liveTopRows %d", g.bodyTop, m.liveTopRows())
	}
	m.redesignedTUI = true
	// A gate pause adds its banner row in both layouts.
	m.SetGatePaused(testGateCard(), "allowed this run: none", func(d gate.Decision) {})
	if got := m.liveTopRows(); got != 5 {
		t.Fatalf("shell+paused liveTopRows = %d, want 5", got)
	}
	if g := m.liveGeom(); g.bodyTop != m.liveTopRows() {
		t.Fatalf("shell+paused bodyTop %d != liveTopRows %d", g.bodyTop, m.liveTopRows())
	}
}

func TestFindingsCenterFinishedSummary(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(LiveModel)
	m.sum = Summary{Target: "example.test", Endpoints: 12, CandidatesArr: []core.Candidate{longProofFinding()}}
	m.sum.Candidates = 1
	m.finished = true
	v := m.View().Content
	if !strings.Contains(v, "HUNT FINISHED") {
		t.Fatalf("finished view must show the hunt summary:\n%s", v)
	}
	if !strings.Contains(v, "endpoints 12") {
		t.Fatalf("finished summary must show the counts:\n%s", v)
	}
	// A crash log is named in the summary when the scan died.
	m.crashLog = "/tmp/x/crash.log"
	v = stripANSI(m.View().Content)
	if !strings.Contains(v, "crash log: /tmp/x/crash.log") {
		t.Fatalf("finished summary must name the crash log:\n%s", v)
	}
}

func TestNavFindingResetsDetailScroll(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	m.detailScroll = 10
	m.navFinding("EV-A01-R001")
	if m.detailScroll != 0 {
		t.Fatalf("navFinding must reset the detail scroll, got %d", m.detailScroll)
	}
	// The crumbs[:2] slice in the inspector case used to panic
	// on a short crumbs slice — a fresh model has crumbs of
	// length 1 ("live").
	m.viewMode = modeHunter
	m.crumbs = []string{"live"}
	m.detailScroll = 7
	m.navFinding("EV-A01-R001") // must not panic
	if m.detailScroll != 0 {
		t.Fatalf("navFinding from an inspector must reset the detail scroll, got %d", m.detailScroll)
	}
	if len(m.crumbs) != 2 || m.crumbs[1] != "EV-A01-R001" {
		t.Fatalf("navFinding from an inspector with short crumbs must rebuild them, got %v", m.crumbs)
	}
	// An event arriving while the display is paused is dropped
	// the same way as while a gate pause is showing (the
	// display freeze must not let the counts move under it).
	m.frozen = true
	before := m.evReq
	m.applyEvent(events.Event{Type: events.TypeRequestSent, Status: 200})
	if m.evReq != before {
		t.Fatalf("applyEvent while frozen changed evReq %d -> %d", before, m.evReq)
	}
}

// Resilience Phase B: a waf_bypass event counts attempts and
// worked outcomes, renders as a log line, and the dashboard
// strip shows "waf-bypass N attempts / M worked" only once a
// bypass has fired (a quiet hunt shows nothing).
func TestWAFBypassEventAndDashboard(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	if strings.Contains(m.dashboardLine(200), "waf-bypass") {
		t.Fatal("dashboard strip must not show waf-bypass before any bypass fires")
	}
	m.applyEvent(events.WAFBypass("sqli-deep", "http://example.com/?id", "double-encode", "waf-block", "blocked", 403))
	m.applyEvent(events.WAFBypass("sqli-deep", "http://example.com/?id", "comment-spaces", "not-blocked", "worked", 200))
	if m.evWAFBypass != 2 {
		t.Fatalf("evWAFBypass = %d, want 2", m.evWAFBypass)
	}
	if m.evWAFWorked != 1 {
		t.Fatalf("evWAFWorked = %d, want 1", m.evWAFWorked)
	}
	line := m.dashboardLine(200)
	if !strings.Contains(line, "waf-bypass 2 attempts / 1 worked") {
		t.Fatalf("dashboard strip must show the bypass counter:\\n%s", line)
	}
	// The event renders as a log line (variant id + outcome,
	// never the payload text).
	rendered := formatEvent(events.WAFBypass("sqli-deep", "http://example.com/?id", "double-encode", "waf-block", "blocked", 403))
	if !strings.Contains(rendered, "waf_bypass") || !strings.Contains(rendered, "double-encode") || !strings.Contains(rendered, "blocked") {
		t.Fatalf("waf_bypass event must render with variant + outcome: %q", rendered)
	}
}
