package tui

// Remaining TUI lane (17 Dec 2026, post-0.132): post-hunt
// dashboard exact shell, verbose filter chips, parallel
// multi-target tab driver. Mouse-sim + unit proof only;
// interactive parakh is the user's first run.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core"
	"shikari/core/events"
)

func TestDashboardShellExactLayoutAndClick(t *testing.T) {
	m := NewDashboardModel(fixtureDir(t))
	if !m.dashboardShell() {
		t.Fatal("post-hunt dashboard must default to exact shell")
	}
	m.width, m.height = 160, 45
	frame := stripANSI(m.View().Content)
	lines := strings.Split(frame, "\n")
	if len(lines) != 45 {
		t.Fatalf("dashboard lines=%d want 45:\n%s", len(lines), frame)
	}
	for i, ln := range lines {
		if w := lipgloss.Width(ln); w > 160 {
			t.Fatalf("line %d width %d > 160: %q", i, w, ln)
		}
	}
	for _, want := range []string{
		"NAV · PHASES/TOOLS", "MAIN · FINDINGS", "INSPECTOR · SESSION",
		"Results — Confirmed", "[*results]", "[1]Stats", "[2]Findings",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("dashboard shell missing %q:\n%s", want, frame)
		}
	}
	// Title sits IN the top border, not on its own row.
	if !strings.Contains(lines[3], "NAV · PHASES/TOOLS") {
		t.Fatalf("body top border row = %q", lines[3])
	}
	// Finding row click opens detail (row mapping shell offset).
	clicked := false
	for _, r := range m.hits.Regions() {
		if strings.HasPrefix(r.Action, "finding:") {
			upd, _ := m.Update(tea.MouseClickMsg{X: r.Rect.X + 2, Y: r.Rect.Y, Button: tea.MouseLeft})
			m = upd.(DashboardModel)
			clicked = true
			break
		}
	}
	if !clicked || m.detail == nil {
		t.Fatalf("finding row click detail=%v clicked=%v", m.detail, clicked)
	}
	if f := stripANSI(m.View().Content); !strings.Contains(f, "MAIN · FINDING") {
		t.Fatalf("detail shell title missing:\n%s", f)
	}
}

func TestDashboardShellAlignmentSizes(t *testing.T) {
	for _, size := range [][2]int{{56, 24}, {80, 24}, {120, 36}, {200, 50}} {
		m := NewDashboardModel(fixtureDir(t))
		m.width, m.height = size[0], size[1]
		frame := stripANSI(m.View().Content)
		lines := strings.Split(frame, "\n")
		if len(lines) != size[1] {
			t.Fatalf("%v dashboard lines=%d want %d:\n%s", size, len(lines), size[1], frame)
		}
		for i, ln := range lines {
			if w := lipgloss.Width(ln); w > size[0] {
				t.Fatalf("%v line %d width %d: %q", size, i, w, ln)
			}
		}
		if !strings.Contains(frame, "MAIN · FINDINGS") && !strings.Contains(frame, "NAV · PHASES") {
			t.Fatalf("%v shell pane missing:\n%s", size, frame)
		}
	}
	// Live chips fit an 80-col tail without overflowing.
	lm := NewLiveModel(t.TempDir(), nil)
	lm.width, lm.height = 80, 24
	frame := stripANSI(lm.View().Content)
	if !strings.Contains(frame, "filter: [*all]") {
		t.Fatalf("80-col chip row missing:\n%s", frame)
	}
	for i, ln := range strings.Split(frame, "\n") {
		if w := lipgloss.Width(ln); w > 80 {
			t.Fatalf("live 80 line %d width %d: %q", i, w, ln)
		}
	}
}

func TestDashboardClassicOptOutAndEmptyHonest(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "experimental.yaml"),
		[]byte("experimental:\n  redesigned_tui: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewDashboardModel(dir)
	if m.dashboardShell() {
		t.Fatal("explicit redesigned_tui: false must keep classic dashboard")
	}
	m.width, m.height = 120, 36
	if f := stripANSI(m.View().Content); strings.Contains(f, "NAV · PHASES") || strings.Contains(f, "[*results]") {
		t.Fatalf("classic opt-out leaked shell:\n%s", f)
	}
	// Empty shell dashboard states the empty result honestly.
	e := NewDashboardModel(t.TempDir())
	e.width, e.height = 120, 36
	f := stripANSI(e.View().Content)
	if !strings.Contains(f, "no confirmed findings, candidates or rejected rows") ||
		!strings.Contains(f, "confirmed 0 distinct") {
		t.Fatalf("empty dashboard not honest:\n%s", f)
	}
}

func TestVerboseFilterChipsFunctional(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	m.width, m.height = 160, 45
	exit1 := 1
	m.events = []events.Event{
		{Type: events.TypeHunterStart, Item: "a01"},
		{Type: events.TypeToolDone, Item: "katana", Exit: &exit1},
		{Type: events.TypeRequestSent, Method: "GET", URL: "https://example.test/a", Status: 429},
		{Type: events.TypeRequestSent, Method: "GET", URL: "https://example.test/b", Status: 200},
		{Type: events.TypePayloadSent, Generator: "sqli", Param: "q", URL: "https://example.test/c", Status: 500},
	}
	m.verboseLevel, m.verboseLevelSet, m.verbose, m.verboseSynced = VerboseV3, true, true, true
	m.refreshLogViewport()
	press := func(mm LiveModel, key string) LiveModel {
		upd, _ := mm.Update(tea.KeyPressMsg{Text: key})
		return upd.(LiveModel)
	}
	// Chip row renders with active marker; footer carries [f].
	frame := stripANSI(m.View().Content)
	if !strings.Contains(frame, "filter: [*all] [hunter] [tool] [errors] [429]") {
		t.Fatalf("chip row missing:\n%s", frame)
	}
	if _, ok := m.hintSpans["f"]; !ok {
		t.Fatalf("footer [f] filter span missing: %v", m.hintSpans)
	}
	// f cycles hunter -> tool -> errors -> 429 -> all, stream follows.
	m = press(m, "f")
	if m.VerboseFilter() != VerboseFilterHunter ||
		!strings.Contains(strings.Join(m.EventLines(50), "\n"), "hunter_start") ||
		strings.Contains(strings.Join(m.EventLines(50), "\n"), "tool_done") {
		t.Fatalf("hunter filter wrong: %s %v", m.VerboseFilter(), m.EventLines(50))
	}
	m = press(m, "f")
	if m.VerboseFilter() != VerboseFilterTool ||
		!strings.Contains(strings.Join(m.EventLines(50), "\n"), "tool_done") {
		t.Fatalf("tool filter wrong: %v", m.EventLines(50))
	}
	m = press(m, "f")
	joined := strings.Join(m.EventLines(50), "\n")
	if m.VerboseFilter() != VerboseFilterErrors ||
		!strings.Contains(joined, "429") || !strings.Contains(joined, "500") ||
		strings.Contains(joined, "/b 200") {
		t.Fatalf("errors filter wrong:\n%s", joined)
	}
	m = press(m, "f")
	joined = strings.Join(m.EventLines(50), "\n")
	if m.VerboseFilter() != VerboseFilter429 || strings.Contains(joined, "500") ||
		!strings.Contains(joined, "429") {
		t.Fatalf("429 filter wrong:\n%s", joined)
	}
	// Chip click sets that filter directly (errors chip).
	_ = m.View()
	span, ok := m.filterSpans[VerboseFilterErrors]
	if !ok {
		t.Fatalf("filter spans missing: %v", m.filterSpans)
	}
	g := m.liveGeom()
	chipY := g.bodyTop + g.bodyH + m.contentOffset()
	m.clickAt(span[0]+2, chipY)
	if m.VerboseFilter() != VerboseFilterErrors {
		t.Fatalf("chip click filter=%s want errors", m.VerboseFilter())
	}
	// Empty filter is honest, never blank.
	m.events = nil
	joined = strings.Join(m.EventLines(50), "\n")
	if !strings.Contains(joined, "filter errors — no matching events yet") {
		t.Fatalf("empty filter not honest: %q", joined)
	}
}

func TestRunParallelTabsIsolationAndRefusals(t *testing.T) {
	mgr := core.NewTargetManager()
	mk := func(id, host string) *core.TargetCtx {
		c, err := core.NewTargetCtx(id,
			&core.Scope{Target: host, InScope: []string{host}, RateLimitPerSec: 5},
			filepath.Join(t.TempDir(), id), 50)
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.Open(c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := mk("tab-a", "a.example.test")
	b := mk("tab-b", "b.example.test")
	entered := make(chan string, 2)
	release := make(chan struct{})
	done := make(chan map[string]error, 1)
	go func() {
		done <- RunParallelTabs(mgr, map[string]TabHuntFunc{
			"tab-a": func(ctx *core.TargetCtx) error {
				entered <- ctx.ID
				<-release
				if err := ctx.AddCandidate(core.Candidate{ID: "CA", URL: "https://a.example.test/x"}); err != nil {
					return err
				}
				return errors.New("tab-a hunt failed")
			},
			"tab-b": func(ctx *core.TargetCtx) error {
				entered <- ctx.ID
				<-release
				// Other target's evidence must be refused here.
				if err := ctx.AddCandidate(core.Candidate{ID: "CX", URL: "https://a.example.test/x"}); err == nil {
					return errors.New("cross-target candidate accepted")
				}
				return ctx.AddCandidate(core.Candidate{ID: "CB", URL: "https://b.example.test/y"})
			},
			"tab-ghost": func(ctx *core.TargetCtx) error { return nil },
		})
	}()
	// Both tabs entered before either finished: truly parallel.
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case id := <-entered:
			seen[id] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("parallel tabs did not both start: %v", seen)
		}
	}
	close(release)
	var res map[string]error
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("parallel tabs did not finish")
	}
	if res["tab-a"] == nil || res["tab-b"] != nil || res["tab-ghost"] == nil {
		t.Fatalf("per-tab results wrong: %v", res)
	}
	if st, _ := a.State(); st != core.TargetBlocked {
		t.Fatalf("tab-a state=%s want blocked (its own failure)", st)
	}
	if st, _ := b.State(); st != core.TargetDone {
		t.Fatalf("tab-b state=%s want done (unaffected by tab-a)", st)
	}
	if a.Counts().Candidates != 1 || b.Counts().Candidates != 1 {
		t.Fatalf("counts crossed: a=%+v b=%+v", a.Counts(), b.Counts())
	}
	// Missing hunt func = BLOCKED + error, never a fake run.
	res = RunParallelTabs(mgr, map[string]TabHuntFunc{
		"tab-a": func(ctx *core.TargetCtx) error { return nil },
	})
	if res["tab-b"] == nil {
		t.Fatalf("missing hunt func must error: %v", res)
	}
	if st, _ := b.State(); st != core.TargetBlocked {
		t.Fatalf("tab-b state=%s want blocked (no hunt bound)", st)
	}
	// Screen states the honest engine boundary.
	st := MultiTargetState(TargetRowsFromManager(mgr), 0)
	if !strings.Contains(strings.Join(st.Rows, "\n"), "engine hunts stay sequential") {
		t.Fatalf("multi-target honest limit missing:\n%s", strings.Join(st.Rows, "\n"))
	}
}
