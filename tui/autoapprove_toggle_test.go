package tui

import (
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// Animated auto-approve toggle (user order 22 Dec 2026): the
// huh confirm becomes a sliding toggle on the existing anim
// core (50ms tick, easing, reduced-motion contract). Safety
// contract is unchanged: default No/OFF, per-run only, never
// saved, scope/destructive/rate guards and audit untouched
// (those live outside this widget; it only returns a bool).

func TestAutoApproveToggleDefaultsOffCalm(t *testing.T) {
	tg := NewAutoApproveToggle(MotionPrefs{})
	if tg.On() {
		t.Fatal("toggle must default OFF (default No)")
	}
	if tg.NeedsTick() {
		t.Fatal("settled OFF toggle must not tick (calm default)")
	}
	out := stripANSI(tg.Render(80))
	if !strings.Contains(out, "OFF") || !strings.Contains(out, "ask per gate") {
		t.Fatalf("default render must show OFF/ask-per-gate:\n%s", out)
	}
	if strings.Contains(out, "AUTO-APPROVE ON") {
		t.Fatalf("OFF render must not show the ON banner:\n%s", out)
	}
	// Settled OFF is frame-invariant: no pulse, no drift.
	tg.Step()
	tg.Step()
	if stripANSI(tg.Render(80)) != out {
		t.Fatal("settled OFF render changed across frames")
	}
}

func TestAutoApproveToggleSlidesOnWithBanner(t *testing.T) {
	tg := NewAutoApproveToggle(MotionPrefs{})
	tg.SetOn(true)
	if !tg.On() {
		t.Fatal("SetOn(true) must flip state immediately (input never delayed)")
	}
	if !tg.Animating() || !tg.NeedsTick() {
		t.Fatal("slide must be animating and need the 50ms tick")
	}
	prev := tg.pos
	seen := map[string]bool{}
	for i := 0; i < 12 && tg.Animating(); i++ {
		tg.Step()
		if tg.pos < prev {
			t.Fatalf("knob slid backwards: %f -> %f", prev, tg.pos)
		}
		prev = tg.pos
		seen[stripANSI(tg.Render(80))] = true
	}
	if tg.Animating() {
		t.Fatal("slide must settle within 12 frames (600ms ceiling)")
	}
	if tg.pos != 1 {
		t.Fatalf("knob must land exactly ON, pos=%f", tg.pos)
	}
	if len(seen) < 3 {
		t.Fatalf("slide must pass through intermediate frames, saw %d distinct", len(seen))
	}
	out := stripANSI(tg.Render(80))
	for _, want := range []string{"AUTO-APPROVE ON", "THIS run only", "audited", "never saved", "scope", "destructive", "rate"} {
		if !strings.Contains(out, want) {
			t.Fatalf("ON banner missing %q:\n%s", want, out)
		}
	}
}

func TestAutoApproveToggleSlidesBackOff(t *testing.T) {
	tg := NewAutoApproveToggle(MotionPrefs{})
	tg.SetOn(true)
	for i := 0; i < 12 && tg.Animating(); i++ {
		tg.Step()
	}
	tg.SetOn(false)
	for i := 0; i < 12 && tg.Animating(); i++ {
		tg.Step()
	}
	if tg.On() || tg.pos != 0 {
		t.Fatalf("toggle must land exactly OFF, on=%v pos=%f", tg.On(), tg.pos)
	}
	if tg.NeedsTick() {
		t.Fatal("back to settled OFF: tick must stop")
	}
	if strings.Contains(stripANSI(tg.Render(80)), "AUTO-APPROVE ON") {
		t.Fatal("ON banner must disappear when toggled back OFF")
	}
}

func TestAutoApproveToggleReducedMotionStaticEndState(t *testing.T) {
	tg := NewAutoApproveToggle(MotionPrefs{Reduced: true})
	tg.SetOn(true)
	if tg.Animating() || tg.NeedsTick() {
		t.Fatal("reduced motion: no animation, no tick")
	}
	if tg.pos != 1 {
		t.Fatalf("reduced motion must snap to end-state, pos=%f", tg.pos)
	}
	out := stripANSI(tg.Render(80))
	if !strings.Contains(out, "AUTO-APPROVE ON") {
		t.Fatalf("reduced motion still shows the full ON banner statically:\n%s", out)
	}
	for i := 0; i < 10; i++ {
		tg.Step()
	}
	if stripANSI(tg.Render(80)) != out {
		t.Fatal("reduced-motion render must be frame-invariant")
	}
	tg.SetOn(false)
	if tg.pos != 0 || tg.Animating() {
		t.Fatal("reduced motion OFF must also snap instantly")
	}
}

func TestAutoApproveToggleOnBadgePulses(t *testing.T) {
	tg := NewAutoApproveToggle(MotionPrefs{})
	tg.SetOn(true)
	for i := 0; i < 12 && tg.Animating(); i++ {
		tg.Step()
	}
	if !tg.NeedsTick() {
		t.Fatal("ON badge pulse needs the tick while the prompt is open")
	}
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		tg.Step()
		seen[stripANSI(tg.Render(80))] = true
	}
	if len(seen) < 2 {
		t.Fatal("ON badge must pulse across frames (glyph cycle)")
	}
}

func TestAutoApproveToggleRenderFitsWidth(t *testing.T) {
	for _, w := range []int{24, 40, 80} {
		tg := NewAutoApproveToggle(MotionPrefs{})
		tg.SetOn(true)
		for i := 0; i < 12; i++ {
			tg.Step()
		}
		for _, line := range strings.Split(tg.Render(w), "\n") {
			if lipgloss.Width(line) > w {
				t.Fatalf("width %d: line overflows (%d cells): %q", w, lipgloss.Width(line), stripANSI(line))
			}
		}
	}
}

func keyMsg(s string) tea.KeyPressMsg {
	return tea.KeyPressMsg{Text: s, Code: []rune(s)[0]}
}

func TestAutoApproveModelKeysDefaultNo(t *testing.T) {
	// Enter on the untouched default confirms No.
	m := newAutoApproveModel(MotionPrefs{})
	if m.Init() != nil {
		t.Fatal("OFF default must not start the anim tick")
	}
	nm, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = nm.(autoApproveModel)
	if !m.done || m.toggle.On() {
		t.Fatal("enter on default must finish with OFF")
	}
	if cmd == nil {
		t.Fatal("enter must quit the prompt")
	}

	// Right/y turns ON, enter confirms Yes; tick starts.
	m = newAutoApproveModel(MotionPrefs{})
	nm, cmd = m.Update(keyMsg("y"))
	m = nm.(autoApproveModel)
	if !m.toggle.On() || cmd == nil {
		t.Fatal("y must turn ON and start the tick")
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = nm.(autoApproveModel)
	if !m.done || !m.toggle.On() {
		t.Fatal("enter after y must finish ON")
	}

	// Space toggles, n forces OFF, left forces OFF.
	m = newAutoApproveModel(MotionPrefs{})
	nm, _ = m.Update(keyMsg(" "))
	m = nm.(autoApproveModel)
	if !m.toggle.On() {
		t.Fatal("space must toggle ON")
	}
	nm, _ = m.Update(keyMsg("n"))
	m = nm.(autoApproveModel)
	if m.toggle.On() {
		t.Fatal("n must force OFF")
	}

	// Esc / ctrl+c abort without turning anything on.
	for _, k := range []tea.KeyPressMsg{{Code: tea.KeyEsc}, {Code: 'c', Mod: tea.ModCtrl}} {
		m = newAutoApproveModel(MotionPrefs{})
		nm, _ = m.Update(k)
		m = nm.(autoApproveModel)
		if !m.aborted || m.toggle.On() {
			t.Fatalf("abort key %v must abort OFF", k)
		}
	}
}

func TestAutoApproveModelTickAdvancesSlide(t *testing.T) {
	m := newAutoApproveModel(MotionPrefs{})
	nm, _ := m.Update(keyMsg("y"))
	m = nm.(autoApproveModel)
	if m.toggle.pos != 0 {
		t.Fatalf("knob starts at OFF end, pos=%f", m.toggle.pos)
	}
	nm, cmd := m.Update(animTickMsg{})
	m = nm.(autoApproveModel)
	if m.toggle.pos <= 0 {
		t.Fatal("anim tick must advance the slide")
	}
	if cmd == nil {
		t.Fatal("tick must re-arm while animating/pulsing")
	}
}

// The widget is per-run only: it must never persist the choice.
// Guard the source so a future edit cannot quietly add a save.
func TestAutoApproveToggleNeverPersists(t *testing.T) {
	src, err := os.ReadFile("autoapprove_toggle.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"WriteFile", "os.Create", "Setenv", "consent", "scope.yaml"} {
		if strings.Contains(string(src), banned) {
			t.Fatalf("autoapprove_toggle.go must not contain %q (per-run only, never saved)", banned)
		}
	}
}
