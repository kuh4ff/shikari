// Live-hunt shell re-skin tests (17 Dec 2026): graduated
// default-on design, dedupe, one footer band, V0-V3 cycle,
// phase-aware center, overflow labelling, shell panel titles.
package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func TestLiveShellDefaultOnAndOptOut(t *testing.T) {
	// No config anywhere: shell design is the default.
	m := NewLiveModel(t.TempDir(), nil)
	if !m.RedesignedTUI() {
		t.Fatal("live hunt must default to the shell re-skin")
	}
	// Explicit false in the BASE config opts out, even when
	// the session dir has no config (base-first resolution).
	base := t.TempDir()
	dir := filepath.Join(base, "sessions", "s1")
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "config", "experimental.yaml"),
		[]byte("experimental:\n  redesigned_tui: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m2 := NewLiveModelVerboseWithBase(dir, base, nil, false)
	if m2.RedesignedTUI() {
		t.Fatal("explicit redesigned_tui: false in base config must opt out")
	}
}

func TestLiveShellDedupeAIHeaderCounts(t *testing.T) {
	m := NewLiveModel(fixtureDir(t), nil)
	m.width, m.height = 160, 45
	updated, _ := m.Update(AIProbeMsg{Line: "AI: OFF — no key. fallback: deterministic rule engine + lexical RAG."})
	m = updated.(LiveModel)
	frame := stripANSI(m.View().Content)
	// AI fallback said once as detail + once as NOW chip,
	// never the old 3x inspector restatement.
	if n := strings.Count(frame, "fallback:"); n != 1 {
		t.Fatalf("AI fallback count=%d want 1:\\n%s", n, frame)
	}
	if strings.Contains(frame, "AI off — hunting continues") {
		t.Fatalf("aiPlainLine restatement must be gone:\\n%s", frame)
	}
	if !strings.Contains(frame, "AI OFF (rule engine)") {
		t.Fatalf("NOW AI chip missing:\\n%s", frame)
	}
	// Header hints gone (footer owns them); header carries V chip.
	head := strings.Split(frame, "\n")[0]
	if strings.Contains(head, "[1]Log") || strings.Contains(head, "[?]help") {
		t.Fatalf("header must not duplicate footer hints: %q", head)
	}
	if !strings.Contains(head, "[V1]") || !strings.Contains(head, "LIVE") {
		t.Fatalf("header must carry LIVE + V chip: %q", head)
	}
	// Inspector does not repeat target / confirmed counts.
	if strings.Contains(frame, "Target   example.test") || strings.Contains(frame, "confirmed: 1") {
		t.Fatalf("inspector duplicates header/dashboard:\\n%s", frame)
	}
	// Professional shell pane titles in the top border.
	for _, want := range []string{"NAV · PHASES/TOOLS", "INSPECTOR · SESSION", "MAIN · FINDINGS", "LIVE ·"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("shell pane title %q missing:\\n%s", want, frame)
		}
	}
}

func TestLiveShellFooterOneBandPauseExportStop(t *testing.T) {
	m := NewLiveModel(fixtureDir(t), nil)
	m.width, m.height = 160, 45
	frame := stripANSI(m.View().Content)
	lines := strings.Split(frame, "\n")
	foot := lines[len(lines)-1]
	for _, want := range []string{"[space] Pause", "[Export]", "[?] Help", "[q] Detach", "[Stop hunt]"} {
		if !strings.Contains(foot, want) {
			t.Fatalf("footer band missing %q: %q", want, foot)
		}
	}
	// No second buttons line, no disabled Validate/Reject
	// reasons during a hunt.
	if strings.Contains(frame, "Validate: hunt running") {
		t.Fatalf("disabled context buttons must not clutter the band:\\n%s", frame)
	}
	// Click Pause: same effect as the space key.
	span, ok := m.hintSpans["space"]
	if !ok {
		t.Fatalf("pause hint span missing: %v", m.hintSpans)
	}
	g := m.liveGeom()
	footY := g.bodyTop + g.bodyH + tailHeightFor(g.height)
	if footY != len(lines)-1 {
		t.Fatalf("footer band y=%d, frame last line=%d", footY, len(lines)-1)
	}
	m.clickAt(span[0]+1, footY)
	if !m.frozen {
		t.Fatal("footer [space] Pause click must freeze the display")
	}
	// Export button span registered in the same band.
	if _, ok := m.btnSpans["Export"]; !ok {
		t.Fatalf("export button span missing: %v", m.btnSpans)
	}
	if _, ok := m.btnSpans["Stop hunt"]; !ok {
		t.Fatalf("stop button span missing: %v", m.btnSpans)
	}
}

func TestLiveVerboseCycleV0V3(t *testing.T) {
	dir := fixtureDir(t)
	writeLive83Events(t, dir)
	m := NewLiveModelVerbose(dir, nil, false)
	if m.VerboseLevel() != VerboseV1 {
		t.Fatalf("default verbose=%s want V1", m.VerboseLevel())
	}
	press := func(mm LiveModel, key string) LiveModel {
		upd, _ := mm.Update(tea.KeyPressMsg{Text: key})
		return upd.(LiveModel)
	}
	m = press(m, "v")
	if m.VerboseLevel() != VerboseV2 || !m.verbose {
		t.Fatalf("v once: level=%s verbose=%v want V2/true", m.VerboseLevel(), m.verbose)
	}
	joined := strings.Join(m.EventLines(50), "\n")
	if !strings.Contains(joined, "payload_sent") || strings.Contains(joined, "tool_done") {
		t.Fatalf("V2 must show request/payload lines only:\\n%s", joined)
	}
	m = press(m, "v")
	if m.VerboseLevel() != VerboseV3 {
		t.Fatalf("v twice: level=%s want V3", m.VerboseLevel())
	}
	joined = strings.Join(m.EventLines(50), "\n")
	if !strings.Contains(joined, "tool_done") {
		t.Fatalf("V3 raw must show all events:\\n%s", joined)
	}
	m = press(m, "v")
	if m.VerboseLevel() != VerboseV0 || m.verbose {
		t.Fatalf("v thrice: level=%s verbose=%v want V0/false", m.VerboseLevel(), m.verbose)
	}
	joined = strings.Join(m.EventLines(50), "\n")
	if !strings.Contains(joined, "V0 summary") {
		t.Fatalf("V0 must be summary only:\\n%s", joined)
	}
	m = press(m, "v")
	if m.VerboseLevel() != VerboseV1 {
		t.Fatalf("v cycle must wrap to V1, got %s", m.VerboseLevel())
	}
	// --verbose constructor starts at V3 raw (legacy full).
	if full := NewLiveModelVerbose(dir, nil, true); full.VerboseLevel() != VerboseV3 {
		t.Fatalf("--verbose level=%s want V3", full.VerboseLevel())
	}
}

func TestLivePhaseAwareCenterEmpty(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "inventory.json", `{"target":"example.test","endpoints":[{"method":"GET","path":"/","url":"https://example.test/","params":["id"],"forms":[]}]}`)
	writeFile(t, dir, "candidates.json", `[]`)
	writeFile(t, dir, "findings.json", `[]`)
	writeFile(t, dir, "rejected.json", `[]`)
	m := NewLiveModel(dir, nil)
	m.width, m.height = 160, 45
	frame := stripANSI(m.View().Content)
	for _, want := range []string{
		"no findings or candidates yet",
		"endpoints: 1",
		"candidates: 0",
		"[space] Pause",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("phase-aware empty center missing %q:\\n%s", want, frame)
		}
	}
	if !strings.Contains(frame, "Recon live") && !strings.Contains(frame, "live —") {
		t.Fatalf("empty center must name the live phase:\\n%s", frame)
	}
}

func TestLiveLeftRailOverflowMoreLine(t *testing.T) {
	m := NewLiveModel(fixtureDir(t), nil)
	m.width, m.height = 120, 40
	for i := 0; i < 20; i++ {
		m.evTools = append(m.evTools, toolDone{name: fmt.Sprintf("tool%02d", i), exit: 0, ms: 10})
	}
	frame := stripANSI(m.View().Content)
	if !strings.Contains(frame, "more tools") {
		t.Fatalf("left rail overflow must be labelled:\\n%s", frame)
	}
	// Frame stays exactly within the terminal.
	for i, ln := range strings.Split(frame, "\n") {
		if w := lipgloss.Width(ln); w > 120 {
			t.Fatalf("line %d width %d > 120: %q", i, w, ln)
		}
	}
}

func TestPanelBoxShellTitleBorderScrollbar(t *testing.T) {
	lines := make([]string, 20)
	for i := range lines {
		lines[i] = fmt.Sprintf("row %d", i)
	}
	box := panelBoxShell("NAV · PHASES/TOOLS", true, 30, 8, lines, 20)
	plain := stripANSI(box)
	rows := strings.Split(plain, "\n")
	if len(rows) != 8 {
		t.Fatalf("shell box rows=%d want 8:\\n%s", len(rows), plain)
	}
	if !strings.Contains(rows[0], "▸ NAV · PHASES/TOOLS") {
		t.Fatalf("title must sit in the top border: %q", rows[0])
	}
	if !strings.Contains(plain, "█") {
		t.Fatalf("overflow must draw a scrollbar thumb:\\n%s", plain)
	}
	for _, ln := range rows {
		if w := lipgloss.Width(ln); w != 30 {
			t.Fatalf("shell box line width=%d want 30: %q", w, ln)
		}
	}
	// No overflow: no thumb.
	box = panelBoxShell("MAIN · Findings", false, 30, 8, lines[:3], 3)
	if strings.Contains(stripANSI(box), "█") {
		t.Fatalf("no-overflow box must not draw a thumb:\\n%s", stripANSI(box))
	}
}
