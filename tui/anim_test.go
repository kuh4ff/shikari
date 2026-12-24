package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core/events"
)

// Wave7-a animation core: fail-first tests. Every widget is a pure
// function of (state, frame, width) so frames are deterministic.

func TestAnimMotionPrefsEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	if p := MotionPrefsFromEnv(env(nil)); p.Reduced || p.NoColor {
		t.Fatalf("clean env must animate with colour: %+v", p)
	}
	for _, k := range []string{"SHIKARI_REDUCED_MOTION", "NO_MOTION", "NO_ANIMATION", "REDUCE_MOTION"} {
		if p := MotionPrefsFromEnv(env(map[string]string{k: "1"})); !p.Reduced {
			t.Fatalf("%s=1 must reduce motion", k)
		}
	}
	if p := MotionPrefsFromEnv(env(map[string]string{"SHIKARI_REDUCED_MOTION": "0"})); p.Reduced {
		t.Fatal("SHIKARI_REDUCED_MOTION=0 must leave motion on")
	}
	// NO_COLOR kills colour, not motion (separate contracts).
	p := MotionPrefsFromEnv(env(map[string]string{"NO_COLOR": "1"}))
	if !p.NoColor || p.Reduced {
		t.Fatalf("NO_COLOR must be mono but still animated: %+v", p)
	}
	if p := MotionPrefsFromEnv(env(map[string]string{"TERM": "dumb"})); !p.NoColor || !p.Reduced {
		t.Fatalf("TERM=dumb must be mono + reduced: %+v", p)
	}
}

func TestAnimEasingClamps(t *testing.T) {
	if EaseOutCubic(0) != 0 || EaseOutCubic(1) != 1 || EaseOutCubic(-1) != 0 || EaseOutCubic(2) != 1 {
		t.Fatal("easeOutCubic endpoints/clamp wrong")
	}
	if !(EaseOutCubic(0.5) > 0.5) {
		t.Fatal("easeOutCubic must front-load")
	}
	if EaseInOutCubic(0.5) != 0.5 {
		t.Fatal("easeInOutCubic midpoint must be 0.5")
	}
}

func TestAnimSpringConvergesNoOvershoot(t *testing.T) {
	s := NewSpringValue(12, 1.0) // critically damped
	s.SetTarget(100)
	prev := 0.0
	for i := 0; i < 200 && !s.Settled(); i++ {
		s.Step(0.05)
		if s.Pos > 100.001 {
			t.Fatalf("critically damped spring overshot truth: %f", s.Pos)
		}
		if s.Pos < prev-0.001 {
			t.Fatalf("counter spring went backwards: %f -> %f", prev, s.Pos)
		}
		prev = s.Pos
	}
	if !s.Settled() || s.Pos != 100 {
		t.Fatalf("spring must settle exactly on target, pos=%f settled=%v", s.Pos, s.Settled())
	}
}

func TestAnimCounterEasesAndLands(t *testing.T) {
	c := NewAnimatedCounter()
	c.Set(50)
	seen := map[int]bool{}
	for i := 0; i < 100 && !c.Settled(); i++ {
		c.Step(0.05)
		if c.Value() > 50 {
			t.Fatalf("counter overshot: %d", c.Value())
		}
		seen[c.Value()] = true
	}
	if c.Value() != 50 {
		t.Fatalf("counter must land on 50, got %d", c.Value())
	}
	if len(seen) < 3 {
		t.Fatalf("counter must pass through intermediate values, seen %v", seen)
	}
	// Reduced motion: snap straight to truth.
	c2 := NewAnimatedCounter()
	c2.SetReduced(true)
	c2.Set(50)
	c2.Step(0.05)
	if c2.Value() != 50 || !c2.Settled() {
		t.Fatal("reduced-motion counter must snap to target")
	}
}

func TestAnimProgressSubCellBar(t *testing.T) {
	p := NewAnimatedProgress()
	p.Set(0.5)
	for i := 0; i < 100 && !p.Settled(); i++ {
		p.Step(0.05)
	}
	bar := p.Bar(20)
	if lipgloss.Width(bar) != 20 {
		t.Fatalf("bar width = %d, want 20: %q", lipgloss.Width(bar), bar)
	}
	if !strings.Contains(bar, "█") || !strings.Contains(bar, "░") {
		t.Fatalf("half bar needs filled+empty cells: %q", bar)
	}
	p.Set(2) // clamp
	for i := 0; i < 100 && !p.Settled(); i++ {
		p.Step(0.05)
	}
	if strings.Contains(p.Bar(10), "░") {
		t.Fatalf("clamped full bar must have no empty cells: %q", p.Bar(10))
	}
}

func TestAnimSpinnerPerIDPhase(t *testing.T) {
	a0 := SpinnerFrameFor("H13", 0, false)
	if SpinnerFrameFor("H13", 1, false) == a0 {
		t.Fatal("spinner must advance per frame")
	}
	// Different ids are phase-offset at the same frame (not all in sync).
	frames := map[string]bool{}
	for _, id := range []string{"H01", "H02", "H03", "H04", "H05", "nuclei", "katana", "httpx"} {
		frames[SpinnerFrameFor(id, 0, false)] = true
	}
	if len(frames) < 3 {
		t.Fatalf("per-id spinners must be phase-offset, got %v", frames)
	}
	if SpinnerFrameFor("H13", 0, true) != SpinnerFrameFor("H13", 5, true) {
		t.Fatal("reduced-motion spinner must be static")
	}
}

func TestAnimPulseAndSkeleton(t *testing.T) {
	if PulseDot(0, false, true) == PulseDot(10, false, true) {
		t.Fatal("live pulse must change over its cycle")
	}
	if PulseDot(0, true, true) != PulseDot(10, true, true) {
		t.Fatal("reduced-motion pulse must be static")
	}
	if !strings.Contains(PulseDot(0, true, true), "LIVE") {
		t.Fatal("pulse must carry the LIVE word, never colour alone")
	}
	sk0 := SkeletonLines(40, 3, 0, false)
	sk1 := SkeletonLines(40, 3, 4, false)
	if strings.Join(sk0, "\n") == strings.Join(sk1, "\n") {
		t.Fatal("skeleton shimmer must move")
	}
	red := SkeletonLines(40, 3, 4, true)
	if !strings.Contains(strings.Join(red, " "), "loading") {
		t.Fatalf("reduced skeleton must show the loading word: %v", red)
	}
	for _, ln := range append(sk0, red...) {
		if lipgloss.Width(ln) > 40 {
			t.Fatalf("skeleton line exceeds width: %q", ln)
		}
	}
}

func TestAnimStepperConnectorFills(t *testing.T) {
	phases := []string{"discover", "hunt", "validate", "report"}
	early := AnimatedStepper(phases, 1, map[string]bool{"discover": true}, 0.1, 80, false)
	late := AnimatedStepper(phases, 1, map[string]bool{"discover": true}, 0.9, 80, false)
	if early == late {
		t.Fatal("stepper connector must fill as phase progress grows")
	}
	if !strings.Contains(late, "HUNT") || !strings.Contains(late, "discover") {
		t.Fatalf("stepper must name phases: %q", late)
	}
	if lipgloss.Width(late) > 80 {
		t.Fatalf("stepper exceeds width: %q", late)
	}
	narrow := AnimatedStepper(phases, 1, nil, 0.5, 30, false)
	if lipgloss.Width(narrow) > 30 {
		t.Fatalf("narrow stepper exceeds width: %q", narrow)
	}
}

func TestAnimTransitionReveal(t *testing.T) {
	tr := NewTransition(false)
	tr.Start("findings", "hunter")
	if !tr.Active() {
		t.Fatal("transition must be active after Start")
	}
	content := strings.Repeat("x", 40)
	early := tr.Reveal(content, 40)
	for i := 0; i < 20 && tr.Active(); i++ {
		tr.Step()
	}
	if tr.Active() {
		t.Fatal("transition must finish")
	}
	if got := tr.Reveal(content, 40); got != content {
		t.Fatalf("finished transition must reveal all: %q", got)
	}
	if lipgloss.Width(early) != 40 {
		t.Fatalf("reveal must keep width stable (no layout jump): %d", lipgloss.Width(early))
	}
	red := NewTransition(true)
	red.Start("a", "b")
	if red.Active() {
		t.Fatal("reduced-motion transition must be instant")
	}
}

func TestAnimToastSlideAndExpiry(t *testing.T) {
	if ToastSlideOffset(0, false) <= ToastSlideOffset(4, false) {
		t.Fatal("toast must slide in (offset shrinks)")
	}
	if ToastSlideOffset(99, false) != 0 || ToastSlideOffset(0, true) != 0 {
		t.Fatal("toast offset must settle at 0 / be 0 under reduced motion")
	}
	if bar := ToastExpiryBar(0.5, 10); lipgloss.Width(bar) != 10 {
		t.Fatalf("expiry bar width wrong: %q", bar)
	}
}

func TestAnimEventToastTriggers(t *testing.T) {
	cases := []struct {
		ev   events.Event
		want string
	}{
		{events.Event{Type: events.TypeDiffCandidate, Item: "H13"}, "candidate"},
		{events.Event{Type: events.TypeAuthzCandidate, Item: "H02"}, "candidate"},
		{events.Event{Type: events.TypeValidateVerdict, Item: "EV-1", Verdict: "confirmed"}, "confirmed"},
		{events.Event{Type: events.TypeRequestSent, Status: 429, URL: "https://example.test/x"}, "429"},
		{events.Event{Type: events.TypeHunterDone, Item: "H09", Detail: "oast callback received"}, "OAST"},
	}
	for _, c := range cases {
		_, msg, ok := AnimEventToast(c.ev)
		if !ok || !strings.Contains(strings.ToLower(msg), strings.ToLower(c.want)) {
			t.Fatalf("event %+v must toast containing %q, got ok=%v msg=%q", c.ev, c.want, ok, msg)
		}
	}
	if _, _, ok := AnimEventToast(events.Event{Type: events.TypeRequestSent, Status: 200}); ok {
		t.Fatal("ordinary 200 must not toast")
	}
}

func TestAnimStateTickLifecycle(t *testing.T) {
	a := NewAnimState(MotionPrefs{})
	if !a.NeedsTick(false) {
		t.Fatal("running scan needs the anim tick (pulse/spinners)")
	}
	if a.NeedsTick(true) {
		t.Fatal("finished + settled must stop the tick (no forever-60fps)")
	}
	red := NewAnimState(MotionPrefs{Reduced: true})
	if red.NeedsTick(false) {
		t.Fatal("reduced motion must schedule no anim tick")
	}
	// View-mode change starts a transition; same mode does not.
	a.NoteViewMode("findings")
	if a.Trans.Active() {
		t.Fatal("first mode must not transition")
	}
	a.NoteViewMode("hunter")
	if !a.Trans.Active() {
		t.Fatal("mode change must start transition")
	}
	if a.TickInterval() != 50*time.Millisecond {
		t.Fatal("transition must tick at 50ms")
	}
	idle := NewAnimState(MotionPrefs{})
	if idle.TickInterval() != 100*time.Millisecond {
		t.Fatal("settled pulse/spinner tick must relax to 100ms")
	}
}

func TestAnimGoldenFramesAndSequence(t *testing.T) {
	snap := AnimSnapshot{
		Target: "example.test", Phase: "hunt", PhaseIdx: 1,
		HuntersDone: 3, HuntersTotal: 10, Req: 120, Pay: 45, Cand: 2,
		Running: []string{"H13 xss", "nuclei"}, Toast: "[candidate] H13 - new candidate",
	}
	for _, sz := range [][2]int{{80, 24}, {120, 40}, {160, 50}} {
		a := NewAnimState(MotionPrefs{NoColor: true})
		var frames []string
		for i := 0; i < 6; i++ {
			a.Advance(0.05, snap)
			frames = append(frames, a.RenderFrame(sz[0], sz[1], snap))
		}
		// Animation evidence: frames progress, then settle stable.
		if frames[0] == frames[3] {
			t.Fatalf("%dx%d: frame sequence must progress\n%s", sz[0], sz[1], frames[0])
		}
		for i, f := range frames {
			for _, ln := range strings.Split(f, "\n") {
				if lipgloss.Width(ln) > sz[0] {
					t.Fatalf("%dx%d frame %d line exceeds width: %q", sz[0], sz[1], i, ln)
				}
			}
			if got := len(strings.Split(f, "\n")); got > sz[1] {
				t.Fatalf("%dx%d frame %d has %d lines", sz[0], sz[1], i, got)
			}
		}
		last := frames[len(frames)-1]
		for _, want := range []string{"example.test", "LIVE", "HUNT", "candidate"} {
			if !strings.Contains(last, want) {
				t.Fatalf("%dx%d final frame missing %q:\n%s", sz[0], sz[1], want, last)
			}
		}
		fmt.Printf("AFTER-ANIM %dx%d frame0\n%s\nAFTER-ANIM %dx%d frame5\n%s\n", sz[0], sz[1], frames[0], sz[0], sz[1], last)
	}
	// Resize-safe: tiny + huge, no panic, width honoured.
	a := NewAnimState(MotionPrefs{NoColor: true})
	a.Advance(0.05, snap)
	for _, sz := range [][2]int{{20, 5}, {40, 10}, {240, 80}} {
		f := a.RenderFrame(sz[0], sz[1], snap)
		for _, ln := range strings.Split(f, "\n") {
			if lipgloss.Width(ln) > sz[0] {
				t.Fatalf("resize %dx%d line exceeds width: %q", sz[0], sz[1], ln)
			}
		}
	}
	// Reduced + NO_COLOR frame: static, no ANSI escapes.
	r := NewAnimState(MotionPrefs{Reduced: true, NoColor: true})
	r.Advance(0.05, snap)
	f1 := r.RenderFrame(80, 24, snap)
	r.Advance(0.05, snap)
	if f2 := r.RenderFrame(80, 24, snap); f1 != f2 {
		t.Fatalf("reduced-motion frames must be identical:\n%s\n---\n%s", f1, f2)
	}
	if strings.Contains(f1, "\x1b[") {
		t.Fatalf("NO_COLOR frame must carry no ANSI: %q", f1)
	}
	if !strings.Contains(f1, "120") {
		t.Fatalf("reduced frame must show true counter immediately:\n%s", f1)
	}
}

func TestAnimLiveWiring(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	if m.anim == nil {
		t.Fatal("live model must carry anim state")
	}
	upd, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = upd.(LiveModel)
	// Anim tick advances frame + counters toward event truth.
	m.evReq, m.evPay = 80, 30
	before := m.anim.Frame
	upd, cmd := m.Update(animTickMsg(time.Now()))
	m = upd.(LiveModel)
	if m.anim.Frame != before+1 {
		t.Fatal("anim tick must advance the frame")
	}
	if cmd == nil && !m.anim.Prefs.Reduced {
		t.Fatal("running model must re-arm the anim tick")
	}
	// Candidate event after arming posts a toast; history replay
	// (before first tick) must not.
	m2 := NewLiveModel(t.TempDir(), nil)
	m2.applyEvent(events.Event{Type: events.TypeDiffCandidate, Item: "H13"})
	if m2.toasts.Len() != 0 {
		t.Fatal("pre-arm history replay must not toast")
	}
	upd, _ = m2.Update(animTickMsg(time.Now()))
	m2 = upd.(LiveModel)
	m2.applyEvent(events.Event{Type: events.TypeDiffCandidate, Item: "H13"})
	if m2.toasts.Len() != 1 {
		t.Fatalf("live candidate must toast, queue=%d", m2.toasts.Len())
	}
	// 429 toasts are throttled (backoff notice, not a flood).
	for i := 0; i < 5; i++ {
		m2.applyEvent(events.Event{Type: events.TypeRequestSent, Status: 429})
	}
	if m2.toasts.Len() > 2 {
		t.Fatalf("429 toasts must throttle, queue=%d", m2.toasts.Len())
	}
	// View still renders at golden sizes with pulse present.
	for _, sz := range [][2]int{{80, 24}, {120, 40}, {160, 50}} {
		upd, _ := m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		lm := upd.(LiveModel)
		upd, _ = lm.Update(animTickMsg(time.Now()))
		lm = upd.(LiveModel)
		view := stripANSI(lm.View().Content)
		if !strings.Contains(view, "LIVE") {
			t.Fatalf("%dx%d live view must show pulsing LIVE indicator:\n%s", sz[0], sz[1], view)
		}
		fmt.Printf("AFTER-LIVE %dx%d\n%s\n", sz[0], sz[1], view)
	}
}

func TestAnimFrameBudget(t *testing.T) {
	b := &FrameBudget{}
	for i := 0; i < 10; i++ {
		b.Record(2 * time.Millisecond)
	}
	if b.EMAms < 1.5 || b.EMAms > 2.5 || !b.BudgetOK() {
		t.Fatalf("budget EMA wrong: %+v", b)
	}
	b.Record(100 * time.Millisecond)
	if b.Over != 1 {
		t.Fatalf("over-budget frame must count: %+v", b)
	}
}

func BenchmarkAnimRenderFrame160x50(b *testing.B) {
	snap := AnimSnapshot{Target: "example.test", Phase: "hunt", PhaseIdx: 1,
		HuntersDone: 3, HuntersTotal: 10, Req: 120, Pay: 45, Cand: 2,
		Running: []string{"H13 xss", "nuclei"}, Toast: "[candidate] H13"}
	a := NewAnimState(MotionPrefs{})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Advance(0.05, snap)
		_ = a.RenderFrame(160, 50, snap)
	}
}

func BenchmarkAnimLiveView160x50(b *testing.B) {
	m := NewLiveModel(b.TempDir(), nil)
	upd, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	m = upd.(LiveModel)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.View().Content
	}
}
