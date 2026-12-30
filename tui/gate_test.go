// Batch 7 (cred-lane) tests — confirmation gate TUI: the gate
// card dialog on the Batch 4 dialog stack, the paused banner,
// and the LiveModel pause/freeze behaviour (DESIGN.md §7.7).
package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/events"
	"shikari/core/gate"
)

func testGateCard() gate.Card {
	return gate.NewCard("xss", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", "<svg/onload=SHIKARI_XSS_7x9>", "this will store a payload on the target", true)
}

func TestGateCardDialogNotDismissible(t *testing.T) {
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", nil)
	if d.Dismissible() {
		t.Fatal("gate dialog must NOT be dismissible")
	}
	if d.CloseOnClickOutside() {
		t.Fatal("gate dialog must NOT close on click-outside")
	}
	if d.Size() != DialogLarge {
		t.Fatalf("gate dialog size = %v, want Large (88)", d.Size())
	}
}

// NEXT151 pin badlav (naam se, chhupakar nahi): pehle ye test
// "esc must not decide the gate" pin karta tha — wahi khatra
// tha (esc ignored, baad ka enter Allow once). Ab esc khud
// DecisionDeny hai aur ctrl+c DecisionDenyStop; dialog phir
// bhi dismissible nahi hai (band sirf decision se hota hai).
func TestGateCardDialogEscDeniesNotDismisses(t *testing.T) {
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	nd, _ := d.Update(tea.KeyPressMsg{Text: "esc"})
	if nd != nil {
		t.Fatal("esc must close the gate dialog with a Deny decision")
	}
	if got == nil || *got != gate.DecisionDeny {
		t.Fatalf("esc decided %v, want DecisionDeny", got)
	}
	// Via the stack: esc reaches the non-dismissible dialog and
	// closes it as a Deny decision (stack pops decided dialog).
	got = nil
	d2 := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	s := NewDialogStack()
	s.Push(d2, 3)
	closed, _, _ := s.Update(tea.KeyPressMsg{Text: "esc"})
	if closed == nil || s.Len() != 0 || got == nil || *got != gate.DecisionDeny {
		t.Fatalf("stack esc: closed=%v len=%d decided=%v, want Deny close", closed != nil, s.Len(), got)
	}
	got = nil
	d3 := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	s.Push(d3, 3)
	closed, _, _ = s.Update(tea.KeyPressMsg{Text: "ctrl+c"})
	if closed == nil || s.Len() != 0 || got == nil || *got != gate.DecisionDenyStop {
		t.Fatalf("stack ctrl+c: closed=%v len=%d decided=%v, want DenyStop close", closed != nil, s.Len(), got)
	}
}

func TestGateCardDialogDecisions(t *testing.T) {
	cases := []struct {
		key  string
		want gate.Decision
	}{
		{"1", gate.DecisionAllowOnce},
		{"3", gate.DecisionDeny},
		{"q", gate.DecisionDenyStop},
	}
	for _, tc := range cases {
		var got *gate.Decision
		d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) {
			got = &dec
		})
		nd, _ := d.Update(tea.KeyPressMsg{Text: tc.key})
		if nd != nil {
			t.Fatalf("key %q must close the dialog", tc.key)
		}
		if got == nil || *got != tc.want {
			t.Fatalf("key %q decided %v, want %v", tc.key, got, tc.want)
		}
	}
}

func TestGateCardDialogAlwaysConfirmation(t *testing.T) {
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) {
		got = &dec
	})
	// "2" opens the always-confirmation stage; the dialog stays
	// open and nothing is decided yet.
	nd, _ := d.Update(tea.KeyPressMsg{Text: "2"})
	if nd == nil || got != nil {
		t.Fatal("'2' must open the confirmation stage, not decide")
	}
	if d.stage != 1 {
		t.Fatalf("stage = %d, want 1 (always-confirmation)", d.stage)
	}
	view := stripANSI(d.View(88, 0))
	if !strings.Contains(view, "allow all xss/stored-probe for this run?") {
		t.Fatalf("confirmation stage must ask the always question:\n%s", view)
	}
	// "n" goes back to the four decisions, still undecided.
	nd, _ = d.Update(tea.KeyPressMsg{Text: "n"})
	if nd == nil || got != nil || d.stage != 0 {
		t.Fatal("'n' must return to the decisions, undecided")
	}
	// "2" then "y" decides AllowAlways.
	nd, _ = d.Update(tea.KeyPressMsg{Text: "2"})
	nd, _ = d.Update(tea.KeyPressMsg{Text: "y"})
	if nd != nil {
		t.Fatal("'y' must close the dialog with the decision")
	}
	if got == nil || *got != gate.DecisionAllowAlways {
		t.Fatalf("2+y decided %v, want always", got)
	}
}

func TestGateCardDialogViewShowsCard(t *testing.T) {
	d := NewGateCardDialog(testGateCard(), "allowed this run: sqlmap/dump ×1", nil)
	view := stripANSI(d.View(88, 0))
	for _, want := range []string{
		"PAUSED — confirmation needed",
		"xss", "stored-probe", "this will store a payload on the target",
		"POST https://example.com/comment", "parameter: text",
		"magic:xss", "in-scope", "allowed this run: sqlmap/dump ×1",
		"Allow once", "Allow always for this run", "Deny",
		"esc = deny this operation (hunt keeps running)",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("gate card view missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "<svg/onload=SHIKARI_XSS_7x9>") {
		// The full payload fits the 120-char preview, so it
		// appears — but only once, as the preview, never as a
		// second full copy. Assert the sha is shown instead of
		// relying on absence.
		if !strings.Contains(view, gate.SHA256Hex("<svg/onload=SHIKARI_XSS_7x9>")) {
			t.Fatalf("gate card must show the payload sha256:\n%s", view)
		}
	}
}

func TestGateCardDialogClickDecides(t *testing.T) {
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) {
		got = &dec
	})
	_ = d.View(88, 0)
	if d.geom.FooterRow < 0 || len(d.geom.Buttons) < 3 {
		t.Fatalf("gate dialog geometry missing footer buttons: %+v", d.geom)
	}
	// Buttons are ordered primary-then-secondary: once, always,
	// deny. Click the Deny button's centre.
	denyRect := d.geom.Buttons[2]
	nd, _, handled := d.HandleClick(denyRect.X+denyRect.Width/2, d.geom.FooterRow)
	if !handled {
		t.Fatal("footer click must be handled")
	}
	if nd != nil {
		t.Fatal("clicking Deny must close the dialog")
	}
	if got == nil || *got != gate.DecisionDeny {
		t.Fatalf("click on Deny decided %v, want deny", got)
	}
}

func TestPausedBannerRenders(t *testing.T) {
	lines := PausedBannerLines(testGateCard(), "allowed this run: sqlmap/dump ×1")
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"PAUSED — confirmation needed",
		"xss / stored-probe", "this will store a payload on the target",
		"POST https://example.com/comment", "allowed this run: sqlmap/dump ×1",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("banner missing %q:\n%s", want, joined)
		}
	}
}

func TestLiveModelGatePauseFreezes(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(LiveModel)
	if m.IsGatePaused() {
		t.Fatal("fresh model must not be paused")
	}
	var decided *gate.Decision
	m.SetGatePaused(testGateCard(), "allowed this run: none", func(d gate.Decision) { decided = &d })
	if !m.IsGatePaused() {
		t.Fatal("SetGatePaused must pause the model")
	}
	if m.dialogs.Len() != 1 {
		t.Fatalf("gate dialog must be on the stack, len = %d", m.dialogs.Len())
	}
	view := stripANSI(m.View().Content)
	if !strings.Contains(view, "PAUSED — confirmation needed") {
		t.Fatalf("paused view must show the banner:\n%s", view)
	}
	if !strings.Contains(view, "⏸ PAUSED NOW") {
		t.Fatalf("paused view must freeze the NOW strip with the pause mark:\n%s", view)
	}
	// The tail stops scrolling: an event arriving while paused
	// changes nothing.
	before := m.evReq
	m.applyEvent(events.Event{Type: events.TypeRequestSent, Status: 200})
	if m.evReq != before {
		t.Fatalf("applyEvent while paused changed evReq %d -> %d", before, m.evReq)
	}
	// NEXT151: esc is a Deny decision — it clears the pause
	// as a decision (never as a silent dismiss), toast named.
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if m.IsGatePaused() {
		t.Fatal("esc Deny decision must clear the paused banner")
	}
	if decided == nil || *decided != gate.DecisionDeny {
		t.Fatalf("esc decision = %v, want deny", decided)
	}
	// Re-pause and decide Allow once with "1".
	decided = nil
	m.SetGatePaused(testGateCard(), "allowed this run: none", func(d gate.Decision) { decided = &d })
	if !m.IsGatePaused() {
		t.Fatal("re-pause must pause again")
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "1"})
	m = updated.(LiveModel)
	if m.IsGatePaused() {
		t.Fatal("deciding must clear the paused banner")
	}
	if decided == nil || *decided != gate.DecisionAllowOnce {
		t.Fatalf("decision = %v, want once", decided)
	}
	if m.toasts.Len() == 0 {
		t.Fatal("deciding must post a toast naming the decision")
	}
	if strings.Contains(m.View().Content, "⏸ PAUSED NOW") {
		// Unpaused: the NOW strip is back to normal (no pause
		// mark). The check above already proved the mark was
		// there while paused; here it must be gone.
		t.Fatalf("unpaused view must not show the pause mark")
	}
}
