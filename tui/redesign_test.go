// Batch 10 (cred-lane) tests — P7 sidebar + tabs +
// breakpoints, P9 experiments gate.
package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// --- P7 breakpoints ---

func TestLayoutModeFor(t *testing.T) {
	cases := []struct {
		width int
		want  LayoutMode
	}{
		{40, LayoutSinglePanel},
		{56, LayoutSinglePanel},
		{57, LayoutDrawer},
		{84, LayoutDrawer},
		{85, LayoutWide},
		{120, LayoutWide},
	}
	for _, tc := range cases {
		if got := LayoutModeFor(tc.width); got != tc.want {
			t.Fatalf("LayoutModeFor(%d) = %v, want %v", tc.width, got, tc.want)
		}
	}
}

// --- P7 run tabs ---

func TestRenderRunTabsCompactAndWide(t *testing.T) {
	tabs := BuildRunTabs("live", []string{"live", "validate"})
	if len(tabs) != 2 || !tabs[0].Active || tabs[1].Active {
		t.Fatalf("BuildRunTabs must mark only the current tab active: %+v", tabs)
	}
	// Narrow: labels truncate to the compact width (5).
	narrow := RenderRunTabs(tabs, 56)
	if lipgloss.Width(narrow) > 56 {
		t.Fatalf("narrow tabs must fit 56 cols: %q (%d)", narrow, lipgloss.Width(narrow))
	}
	if strings.Contains(narrow, "validate") {
		t.Fatalf("a narrow tab label must truncate to %d runes: %q", RunTabCompactWidth, narrow)
	}
	if !strings.Contains(narrow, "[*live]") {
		t.Fatalf("the active tab must be marked: %q", narrow)
	}
	// Wide: full labels survive.
	wide := RenderRunTabs(tabs, 120)
	if !strings.Contains(wide, "[*live]") || !strings.Contains(wide, "[ validate]") {
		t.Fatalf("wide tabs must show full labels: %q", wide)
	}
	if lipgloss.Width(wide) > 120 {
		t.Fatalf("wide tabs must fit 120 cols: %q", wide)
	}
}

// --- P7 session sidebar (42) ---

func TestRenderSessionSidebarWidth42(t *testing.T) {
	entries := []SessionEntry{
		{ID: "20261128-000000-example.com", Target: "example.com", Status: "done"},
		{ID: "20261127-120000-other.com", Target: "other.com", Status: "running"},
	}
	box := RenderSessionSidebar(entries, 42, 0, 8)
	for _, ln := range strings.Split(strings.TrimRight(stripANSI(box), "\n"), "\n") {
		if lipgloss.Width(ln) > SessionSidebarWidth {
			t.Fatalf("a sidebar line exceeds %d cols: %q (%d)", SessionSidebarWidth, ln, lipgloss.Width(ln))
		}
	}
	if !strings.Contains(box, "SESSIONS") || !strings.Contains(box, "20261128-000000-example.com") {
		t.Fatalf("the sidebar must list the sessions:\n%s", box)
	}
	if !strings.Contains(box, "▸ ") {
		t.Fatal("the selected session row must be marked")
	}
}

// --- P9 experiments gate ---

func TestParseExperimentalConfig(t *testing.T) {
	cfg, err := ParseExperimentalConfig([]byte("experimental:\n  redesigned_tui: true\n"))
	if err != nil || !cfg.RedesignedTUI {
		t.Fatalf("a true gate must parse on: %+v, err %v", cfg, err)
	}
	cfg, err = ParseExperimentalConfig([]byte("redesigned_tui: false\n"))
	if err != nil || cfg.RedesignedTUI {
		t.Fatalf("a false gate must parse off: %+v, err %v", cfg, err)
	}
	cfg, err = ParseExperimentalConfig([]byte("# nothing here\n"))
	if err != nil || !cfg.RedesignedTUI {
		t.Fatalf("an empty config must parse ON (P9 graduated): %+v, err %v", cfg, err)
	}
	if _, err := ParseExperimentalConfig([]byte("experimental:\n  redesigned_tui: maybe\n")); err == nil {
		t.Fatal("a malformed boolean must be an error, never a silent on/off")
	}
}

func TestLoadExperimentalConfigMissingIsOn(t *testing.T) {
	cfg, err := LoadExperimentalConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.RedesignedTUIEnabled() {
		t.Fatal("a missing experimental.yaml must mean the graduated shell design is ON")
	}
}

func TestLoadExperimentalConfigFromFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "experimental.yaml"),
		[]byte("experimental:\n  redesigned_tui: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadExperimentalConfig(dir)
	if err != nil || !cfg.RedesignedTUIEnabled() {
		t.Fatalf("a true gate file must load on: %+v, err %v", cfg, err)
	}
	// The constructor reads the same file.
	m := NewLiveModel(dir, nil)
	if !m.RedesignedTUI() {
		t.Fatal("NewLiveModel must pick the gate up from <dir>/config/experimental.yaml")
	}
}

// --- P7 geometry: redesigned vs classic ---

func TestLiveGeomShellDefault(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	m.width, m.height = 120, 40
	m.sidebarOpen = true
	// Classic opt-out: 30-col session sidebar, bodyTop 4.
	m.SetRedesignedTUI(false)
	g := m.liveGeom()
	if g.rightW != rightSidebarWidth || g.bodyTop != 4 {
		t.Fatalf("classic geometry: rightW=%d bodyTop=%d, want 30/4", g.rightW, g.bodyTop)
	}
	classicBodyH := g.bodyH
	// Shell re-skin (default): same pane x-regions at 120
	// (NAV 30 / main 60 / INSPECTOR 30), tabs ride the crumbs
	// row so bodyTop stays 4, and the one footer band gives
	// the body one extra row.
	m.SetRedesignedTUI(true)
	g = m.liveGeom()
	if g.rightW != rightSidebarWidth || g.bodyTop != 4 {
		t.Fatalf("shell geometry: rightW=%d bodyTop=%d, want 30/4", g.rightW, g.bodyTop)
	}
	if g.centerW != 60 {
		t.Fatalf("shell geometry: centerW=%d, want 60", g.centerW)
	}
	if g.bodyH != classicBodyH+1 {
		t.Fatalf("shell bodyH=%d, want classic+1 (%d) from the one footer band", g.bodyH, classicBodyH+1)
	}
	// Wide terminals get the 42-col inspector.
	m.width = 180
	if g = m.liveGeom(); g.rightW != SessionSidebarWidth {
		t.Fatalf("wide shell geometry: rightW=%d, want %d", g.rightW, SessionSidebarWidth)
	}
}

// --- P7 narrow terminal: single panel, no overflow ---

func TestRedesignedNarrowViewNoOverflow(t *testing.T) {
	m := finishedModel(t, 2)
	m.SetRedesignedTUI(true)
	m.width, m.height = 50, 30
	v := m.View()
	frame := stripANSI(v.Content)
	for i, ln := range strings.Split(frame, "\n") {
		if w := lipgloss.Width(ln); w > 50 {
			t.Fatalf("narrow redesigned line %d exceeds 50 cols (%d): %q", i, w, ln)
		}
	}
	if strings.Contains(frame, "too small") {
		t.Fatalf("a 50-col redesigned view must render a panel, not the too-small screen:\n%s", frame)
	}
	// The tabs strip is present, and the focused panel takes
	// over the screen (findings table at full width).
	if !strings.Contains(frame, "[*live]") {
		t.Fatalf("the redesigned narrow view must show the run tabs:\n%s", frame)
	}
}

func TestClassicNarrowViewStillTooSmall(t *testing.T) {
	m := finishedModel(t, 2)
	m.SetRedesignedTUI(false) // explicit classic opt-out
	m.width, m.height = 50, 30
	v := m.View()
	if !strings.Contains(stripANSI(v.Content), "too small") {
		t.Fatal("the classic layout must still show too-small below 60 cols")
	}
}

func TestRedesignedWideViewShowsTabsAndSidebar(t *testing.T) {
	m := finishedModel(t, 2)
	m.SetRedesignedTUI(true)
	m.width, m.height = 120, 40
	frame := stripANSI(m.View().Content)
	if !strings.Contains(frame, "[*live]") {
		t.Fatalf("the redesigned wide view must show the run tabs:\n%s", frame)
	}
	if !strings.Contains(frame, "INSPECTOR · SESSION") {
		t.Fatalf("the redesigned wide view must keep the inspector sidebar:\n%s", frame)
	}
	// Tab switches the panel in single-panel mode: the
	// focused panel is the one that takes over.
	updated, _ := m.Update(tea.KeyPressMsg{Text: "tab"})
	m = updated.(LiveModel)
	m.width, m.height = 50, 30
	frame = stripANSI(m.View().Content)
	if strings.Contains(frame, "too small") {
		t.Fatal("tabbing panels in single-panel mode must keep rendering")
	}
}

// --- Gate graduation has no bypass ---

func TestRedesignedDefaultOnNoConfig(t *testing.T) {
	// P9 graduated: no experimental.yaml anywhere — the
	// shell re-skin is the default live hunt.
	m := NewLiveModel(t.TempDir(), nil)
	if !m.RedesignedTUI() {
		t.Fatal("the shell re-skin must be ON by default without experimental.yaml")
	}
}
