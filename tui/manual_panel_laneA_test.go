package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func key(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	default:
		return tea.KeyPressMsg{Code: rune(s[0]), Text: s}
	}
}

func typeText(p *ManualPanel, s string) {
	for _, r := range s {
		p.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func newTestPanel(t *testing.T) *ManualPanel {
	t.Helper()
	return NewManualPanel(t.TempDir(), "example.com", func(h string) bool { return h == "example.com" })
}

func TestManualPanelListSearchFilterLaneA(t *testing.T) {
	p := newTestPanel(t)
	// Census: 37 flows / 25 tools (NEXT116 massdns ke baad;
	// tools pin waisa hi, NEXT134 freeze me ye stale 38/26
	// pin sach par laya gaya -- entries gin kar 37).
	if len(p.entries) != 37 {
		t.Fatalf("entries = %d, want 37", len(p.entries))
	}
	view := stripANSI(p.View(116, 40))
	if !strings.Contains(view, "37") || !strings.Contains(view, "25") {
		t.Fatalf("list header missing counts:\n%s", view)
	}
	// Search narrows.
	p.Update(key("/"))
	typeText(p, "metasploit")
	p.Update(key("enter"))
	if len(p.visible()) == 0 || len(p.visible()) >= 37 {
		t.Fatalf("search visible = %d", len(p.visible()))
	}
	for _, e := range p.visible() {
		if !strings.Contains(strings.ToLower(e.Tool+e.Flow.ID), "metasploit") {
			t.Fatalf("search leaked %s", e.Flow.ID)
		}
	}
	// Reason filter cycles to a single reason.
	p2 := newTestPanel(t)
	p2.Update(key("f"))
	vis := p2.visible()
	if len(vis) == 0 || len(vis) >= 37 {
		t.Fatalf("reason filter visible = %d", len(vis))
	}
	for _, e := range vis {
		if e.ReasonHead != vis[0].ReasonHead {
			t.Fatal("reason filter mixes reasons")
		}
	}
}

func TestManualPanelDetailAndOOSLaneA(t *testing.T) {
	p := newTestPanel(t)
	p.Update(key("down"))
	p.Update(key("enter"))
	if p.view != manualViewDetail {
		t.Fatal("enter did not open detail window")
	}
	view := stripANSI(p.View(116, 44))
	for _, want := range []string{"why manual", "steps", "status"} {
		if !strings.Contains(strings.ToLower(view), want) {
			t.Fatalf("detail missing %q:\n%s", want, view)
		}
	}
	// Edit target to OOS: command must be blocked, never shown.
	p.Update(key("e")) // edit target field
	for range 30 {
		p.Update(key("backspace"))
	}
	typeText(p, "evil.example.net")
	p.Update(key("enter"))
	view = stripANSI(p.View(116, 44))
	if strings.Contains(view, "evil.example.net") && !strings.Contains(strings.ToLower(view), "out of scope") {
		t.Fatalf("OOS target not blocked:\n%s", view)
	}
	if cmd := p.currentCommand(); cmd != "" {
		t.Fatalf("OOS command generated: %q", cmd)
	}
	// Esc returns to list, esc again closes (nil dialog).
	p.Update(key("esc"))
	if p.view != manualViewList {
		t.Fatal("esc from detail did not return to list")
	}
	d, _ := p.Update(key("esc"))
	if d != nil {
		t.Fatal("esc from list did not close panel")
	}
}

func TestManualPanelSensitiveConfirmAndSkipLaneA(t *testing.T) {
	dir := t.TempDir()
	p := NewManualPanel(dir, "example.com", func(h string) bool { return h == "example.com" })
	// Filter to the one post-delete sensitive flow
	// (person-osint-privacy) via search on reason text.
	p.Update(key("/"))
	typeText(p, "person-osint-privacy")
	p.Update(key("enter"))
	if len(p.visible()) != 1 {
		t.Fatalf("sensitive visible = %d, want 1", len(p.visible()))
	}
	p.Update(key("enter"))
	view := strings.ToLower(stripANSI(p.View(116, 44)))
	if !strings.Contains(view, "own") {
		t.Fatalf("sensitive detail missing own-account warning:\n%s", view)
	}
	if p.currentCommand() != "" {
		t.Fatal("sensitive command shown before OWN confirm")
	}
	// Run key on terminal-manual: refused with named reason, no cmd.
	_, cmd := p.Update(key("r"))
	if cmd != nil {
		t.Fatal("terminal-manual produced a run command")
	}
	if !strings.Contains(strings.ToLower(p.note), "never") && !strings.Contains(strings.ToLower(p.note), "task card") {
		t.Fatalf("run refusal note = %q", p.note)
	}
	// Skip with reason persists journal row.
	p.Update(key("s"))
	typeText(p, "own device not available")
	p.Update(key("enter"))
	raw, err := os.ReadFile(filepath.Join(dir, "manual-tasks.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "skipped") || !strings.Contains(string(raw), "own device not available") {
		t.Fatalf("journal row missing skip:\n%s", raw)
	}
}

func TestManualPanelImportAsyncLaneA(t *testing.T) {
	dir := t.TempDir()
	evidence := filepath.Join(dir, "evidence.txt")
	if err := os.WriteFile(evidence, []byte("example.com artifact line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := NewManualPanel(dir, "example.com", func(h string) bool { return h == "example.com" })
	p.Update(key("enter")) // first detail
	p.Update(key("i"))     // import: file path input
	typeText(p, evidence)
	_, cmd := p.Update(key("enter"))
	if cmd == nil {
		t.Fatal("import produced no async command (would block UI/hunt poll)")
	}
	msg := cmd() // run off-UI work
	p.Update(msg)
	if !strings.Contains(strings.ToLower(p.note), "import") {
		t.Fatalf("import note = %q", p.note)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manual-tasks.jsonl"))
	if err != nil || !strings.Contains(string(raw), "done") {
		t.Fatalf("journal after import: %v\n%s", err, raw)
	}
}

func TestManualPanelNonBlockingLiveLaneA(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	m.openManualPanel()
	if m.dialogs.IsEmpty() {
		t.Fatal(":manual panel did not open on live model")
	}
	// Poll tick (hunt progress clock) still processed with the
	// panel open: background hunt display never freezes.
	before := m.now
	model, _ := m.Update(pollMsg(before.Add(500 * time.Millisecond)))
	m2 := model.(LiveModel)
	if !m2.now.After(before) {
		t.Fatal("pollMsg blocked while manual panel open")
	}
	// :manual is a registered palette command.
	found := false
	for _, c := range paletteCommands() {
		if c.name == "manual" {
			found = true
		}
	}
	if !found {
		t.Fatal(":manual not in paletteCommands")
	}
}
