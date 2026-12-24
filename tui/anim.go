package tui

// Wave7-a animation core. Research: wave7-animation-research.md.
// Rules encoded here:
//   - animate state, never delay input (transitions 100-200ms,
//     selection/resize instant, counters ease 200-500ms);
//   - one 50ms (20fps) anim tick, stopped when finished+settled
//     or reduced-motion (never forever-60fps);
//   - critically damped springs for counters/progress: a scanner
//     must never overshoot the true count;
//   - reduced-motion and NO_COLOR are separate contracts:
//     NO_COLOR = mono, motion still allowed; reduced = static
//     end-state, no tick, loading word visible;
//   - every widget is a pure function of (state, frame, width):
//     resize re-clamps, values survive, frames are testable.

import (
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core/events"
)

// MotionPrefs is the terminal motion/colour contract.
type MotionPrefs struct {
	Reduced bool // static end-states, no anim tick
	NoColor bool // mono palette, no ANSI colour
}

// MotionPrefsFromEnv reads the contract from getenv (injectable
// for tests). Reduced: SHIKARI_REDUCED_MOTION / NO_MOTION /
// NO_ANIMATION / REDUCE_MOTION set to anything but 0/false.
// NO_COLOR (any non-empty) or TERM=dumb = mono; TERM=dumb also
// reduces motion. NO_COLOR alone does NOT reduce motion.
func MotionPrefsFromEnv(getenv func(string) string) MotionPrefs {
	var p MotionPrefs
	for _, k := range []string{"SHIKARI_REDUCED_MOTION", "NO_MOTION", "NO_ANIMATION", "REDUCE_MOTION"} {
		if v := strings.TrimSpace(getenv(k)); v != "" && v != "0" && !strings.EqualFold(v, "false") {
			p.Reduced = true
		}
	}
	if getenv("NO_COLOR") != "" {
		p.NoColor = true
	}
	if getenv("TERM") == "dumb" {
		p.NoColor = true
		p.Reduced = true
	}
	return p
}

func currentMotionPrefs() MotionPrefs { return MotionPrefsFromEnv(os.Getenv) }

// EaseOutCubic front-loads motion (fast start, soft landing).
func EaseOutCubic(t float64) float64 {
	t = clamp01(t)
	return 1 - math.Pow(1-t, 3)
}

// EaseInOutCubic is symmetric ease for transitions.
func EaseInOutCubic(t float64) float64 {
	t = clamp01(t)
	if t < 0.5 {
		return 4 * t * t * t
	}
	return 1 - math.Pow(-2*t+2, 3)/2
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// SpringValue is a damped harmonic oscillator (harmonica-style
// step, implemented in-tree so go.mod does not churn under
// parallel workers). Damping 1.0 = critically damped: fastest
// approach with no overshoot. Freq is angular frequency.
type SpringValue struct {
	Pos, Vel, Target float64
	Freq, Damping    float64
}

func NewSpringValue(freq, damping float64) SpringValue {
	if freq <= 0 {
		freq = 12
	}
	if damping <= 0 {
		damping = 1
	}
	return SpringValue{Freq: freq, Damping: damping}
}

func (s *SpringValue) SetTarget(v float64) { s.Target = v }

// Settled reports convergence; when settled Pos snaps exactly to
// Target so displayed counts land on the truth.
func (s *SpringValue) Settled() bool {
	return math.Abs(s.Pos-s.Target) < 0.01 && math.Abs(s.Vel) < 0.01
}

func (s *SpringValue) Snap() { s.Pos, s.Vel = s.Target, 0 }

// Step advances dt seconds with substeps for stability.
func (s *SpringValue) Step(dt float64) {
	if dt <= 0 {
		return
	}
	if s.Settled() {
		s.Snap()
		return
	}
	const sub = 8
	h := dt / sub
	w := s.Freq
	for i := 0; i < sub; i++ {
		acc := -2*s.Damping*w*s.Vel - w*w*(s.Pos-s.Target)
		s.Vel += acc * h
		s.Pos += s.Vel * h
	}
	if s.Settled() {
		s.Snap()
	}
}

// AnimatedCounter eases an integer count toward its true target.
type AnimatedCounter struct {
	spring  SpringValue
	reduced bool
}

func NewAnimatedCounter() AnimatedCounter {
	return AnimatedCounter{spring: NewSpringValue(12, 1)}
}

func (c *AnimatedCounter) SetReduced(r bool) { c.reduced = r }
func (c *AnimatedCounter) Set(v int)         { c.spring.SetTarget(float64(v)) }
func (c *AnimatedCounter) Settled() bool     { return c.spring.Settled() }

func (c *AnimatedCounter) Step(dt float64) {
	if c.reduced {
		c.spring.Snap()
		return
	}
	c.spring.Step(dt)
}

// Value is the displayed count: rounded, never past the target
// when counting up (honesty: animation must not invent findings).
func (c *AnimatedCounter) Value() int {
	v := int(math.Round(c.spring.Pos))
	if c.spring.Target >= 0 && v > int(c.spring.Target) {
		v = int(c.spring.Target)
	}
	if v < 0 {
		v = 0
	}
	return v
}

// AnimatedProgress eases a 0..1 fraction; Bar renders sub-cell
// blocks so motion is visible between whole cells.
type AnimatedProgress struct {
	spring  SpringValue
	reduced bool
}

func NewAnimatedProgress() AnimatedProgress {
	return AnimatedProgress{spring: NewSpringValue(14, 1)}
}

func (p *AnimatedProgress) SetReduced(r bool) { p.reduced = r }
func (p *AnimatedProgress) Set(frac float64)  { p.spring.SetTarget(clamp01(frac)) }
func (p *AnimatedProgress) Settled() bool     { return p.spring.Settled() }
func (p *AnimatedProgress) Fraction() float64 { return clamp01(p.spring.Pos) }

func (p *AnimatedProgress) Step(dt float64) {
	if p.reduced {
		p.spring.Snap()
		return
	}
	p.spring.Step(dt)
}

var subCellBlocks = []string{" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"}

// Bar renders exactly width cells.
func (p *AnimatedProgress) Bar(width int) string {
	if width < 1 {
		width = 1
	}
	filled := p.Fraction() * float64(width)
	full := int(filled)
	if full > width {
		full = width
	}
	var b strings.Builder
	b.WriteString(strings.Repeat("█", full))
	if full < width {
		part := int((filled - float64(full)) * 8)
		if part < 0 {
			part = 0
		}
		if part > 8 {
			part = 8
		}
		b.WriteString(subCellBlocks[part])
		if rem := width - full - 1; rem > 0 {
			b.WriteString(strings.Repeat("░", rem))
		}
	}
	return b.String()
}

// spinnerFrames is the MiniDot braille set (10 frames, ~80-100ms
// per frame at the anim tick's frame stride).
var spinnerFrames = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

// SpinnerFrame returns the spinner glyph for one running
// hunter/tool. Phase is offset by id hash so rows do not pulse
// in lockstep; reduced motion returns one static frame.
func SpinnerFrameFor(id string, frame int, reduced bool) string {
	if reduced {
		return string(spinnerFrames[0])
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	idx := (frame + int(h.Sum32())) % len(spinnerFrames)
	if idx < 0 {
		idx += len(spinnerFrames)
	}
	return string(spinnerFrames[idx])
}

// PulseDot is the live indicator: word + glyph, never colour
// alone. 20-frame (1s at 20fps) cycle; static under reduced.
func PulseDot(frame int, reduced, live bool) string {
	if !live {
		return "○ idle"
	}
	if reduced {
		return "● LIVE"
	}
	switch (frame / 5) % 4 {
	case 0:
		return "● LIVE"
	case 1, 3:
		return "◉ LIVE"
	default:
		return "○ LIVE"
	}
}

// SkeletonLines renders loading placeholders. Shimmer block
// travels across rows; reduced motion = static bars plus the
// visible "loading" word.
func SkeletonLines(width, rows, frame int, reduced bool) []string {
	if width < 8 {
		width = 8
	}
	if rows < 1 {
		rows = 1
	}
	out := make([]string, 0, rows)
	for r := 0; r < rows; r++ {
		w := width - r*4
		if w < 8 {
			w = 8
		}
		if reduced {
			line := strings.Repeat("░", w)
			if r == 0 && w > 10 {
				line = "loading " + strings.Repeat("░", w-8)
			}
			out = append(out, line)
			continue
		}
		cells := []rune(strings.Repeat("░", w))
		pos := (frame*2 + r*3) % w
		for i := 0; i < 4 && pos+i < w; i++ {
			cells[pos+i] = '█'
		}
		out = append(out, string(cells))
	}
	return out
}

// AnimatedStepper renders the pipeline stepper with a connector
// that fills as the active phase progresses. Narrow widths shed
// queued phase names first, never the active phase.
func AnimatedStepper(phases []string, activeIdx int, done map[string]bool, progress float64, width int, reduced bool) string {
	if len(phases) == 0 || width < 10 {
		return ""
	}
	if activeIdx < 0 {
		activeIdx = 0
	}
	if activeIdx >= len(phases) {
		activeIdx = len(phases) - 1
	}
	conn := func(frac float64) string {
		const n = 4
		f := int(clamp01(frac) * n)
		return strings.Repeat("━", f) + strings.Repeat("─", n-f)
	}
	build := func(abbrev bool) string {
		var parts []string
		for i, ph := range phases {
			label := ph
			switch {
			case done[ph] || i < activeIdx:
				label = "✓ " + ph
			case i == activeIdx:
				label = "▸ " + strings.ToUpper(ph)
			case abbrev:
				continue
			default:
				label = "· " + ph
			}
			if i > 0 {
				frac := 0.0
				if i <= activeIdx {
					frac = 1
				}
				if i == activeIdx+1 {
					frac = progress
				}
				if reduced && i == activeIdx+1 {
					frac = 0
				}
				parts = append(parts, conn(frac))
			}
			parts = append(parts, label)
		}
		return strings.Join(parts, " ")
	}
	s := build(false)
	if lipgloss.Width(s) > width {
		s = build(true)
	}
	return truncate(s, width) // ellipsis, never a mid-label hard cut
}

// Transition is a 150ms (3 frames at 20fps... 4 for smoothness)
// column-reveal screen transition. Width stays stable so layout
// never jumps; reduced motion = instant.
type Transition struct {
	reduced bool
	frame   int
	frames  int
	active  bool
	From    string
	To      string
}

func NewTransition(reduced bool) Transition {
	return Transition{reduced: reduced, frames: 4}
}

func (t *Transition) Start(from, to string) {
	t.From, t.To = from, to
	if t.reduced || from == to {
		t.active = false
		t.frame = t.frames
		return
	}
	t.active = true
	t.frame = 0
}

func (t *Transition) Active() bool { return t.active }

func (t *Transition) Step() {
	if !t.active {
		return
	}
	t.frame++
	if t.frame >= t.frames {
		t.active = false
	}
}

// Reveal masks content to the eased revealed columns, padding
// with spaces to keep the exact width.
func (t *Transition) Reveal(content string, width int) string {
	if width < 1 {
		return ""
	}
	// Cell-based, not rune-based: wide glyphs must not make
	// the revealed line wider than the pane.
	if lipgloss.Width(content) > width {
		content = truncate(content, width)
	}
	if !t.active {
		return content + strings.Repeat(" ", width-lipgloss.Width(content))
	}
	frac := EaseInOutCubic(float64(t.frame) / float64(t.frames))
	shown := int(frac * float64(width))
	var b strings.Builder
	used := 0
	for _, r := range content {
		rw := lipgloss.Width(string(r))
		if used+rw > shown {
			break
		}
		b.WriteRune(r)
		used += rw
	}
	return b.String() + strings.Repeat(" ", width-used)
}

// ToastSlideOffset is the slide-in indent for a toast of the
// given age in frames; settles at 0, always 0 when reduced.
func ToastSlideOffset(ageFrames int, reduced bool) int {
	if reduced || ageFrames >= 4 {
		return 0
	}
	if ageFrames < 0 {
		ageFrames = 0
	}
	return int((1 - EaseOutCubic(float64(ageFrames)/4)) * 6)
}

// ToastExpiryBar renders remaining toast lifetime, width cells.
func ToastExpiryBar(fracRemaining float64, width int) string {
	if width < 1 {
		width = 1
	}
	f := int(clamp01(fracRemaining) * float64(width))
	return strings.Repeat("━", f) + strings.Repeat("─", width-f)
}

// FrameBudget tracks per-frame cost EMA against the 16.7ms
// (60fps) budget; the anim tick runs at 20fps so a healthy View
// sits far under it.
type FrameBudget struct {
	EMAms  float64
	Frames int
	Over   int
}

func (b *FrameBudget) Record(d time.Duration) {
	ms := float64(d) / float64(time.Millisecond)
	if b.Frames == 0 {
		b.EMAms = ms
	} else {
		b.EMAms = b.EMAms*0.8 + ms*0.2
	}
	b.Frames++
	if ms > 16.7 {
		b.Over++
	}
}

func (b *FrameBudget) BudgetOK() bool { return b.EMAms <= 16.7 }

// AnimSnapshot is the truth the animation eases toward. Counts
// are real; only their display is interpolated.
type AnimSnapshot struct {
	Target       string
	Phase        string
	PhaseIdx     int
	HuntersDone  int
	HuntersTotal int
	Req, Pay     int
	Cand         int
	Running      []string
	Toast        string
	Loading      bool
}

// AnimState is the live model's animation state (pointer-held:
// bubbletea copies the model, animation must not fork).
type AnimState struct {
	Prefs    MotionPrefs
	Frame    int
	Req      AnimatedCounter
	Pay      AnimatedCounter
	Cand     AnimatedCounter
	Progress AnimatedProgress
	Trans    Transition
	Budget   FrameBudget

	lastView      string
	armed         bool // first anim tick seen: toasts may fire
	toastAge      int
	toastDirty    bool
	lastRateFrame int
}

func NewAnimState(prefs MotionPrefs) *AnimState {
	a := &AnimState{
		Prefs:    prefs,
		Req:      NewAnimatedCounter(),
		Pay:      NewAnimatedCounter(),
		Cand:     NewAnimatedCounter(),
		Progress: NewAnimatedProgress(),
		Trans:    NewTransition(prefs.Reduced),
	}
	a.Req.SetReduced(prefs.Reduced)
	a.Pay.SetReduced(prefs.Reduced)
	a.Cand.SetReduced(prefs.Reduced)
	a.Progress.SetReduced(prefs.Reduced)
	a.lastRateFrame = -1000
	return a
}

// NeedsTick: tick while the scan runs (pulse/spinners) or while
// anything is unsettled; never under reduced motion; stop when
// finished and settled.
func (a *AnimState) NeedsTick(finished bool) bool {
	if a == nil || a.Prefs.Reduced {
		return false
	}
	if !finished {
		return true
	}
	return a.Trans.Active() || !a.Req.Settled() || !a.Pay.Settled() ||
		!a.Cand.Settled() || !a.Progress.Settled()
}

// NoteViewMode starts a transition when the center mode changes.
// The first mode seen never transitions (no fake entrance).
func (a *AnimState) NoteViewMode(mode string) {
	if a == nil {
		return
	}
	if a.lastView != "" && mode != a.lastView {
		a.Trans.Start(a.lastView, mode)
		a.toastAge = 0
	}
	a.lastView = mode
}

// Advance steps every animated value one frame toward snap.
func (a *AnimState) Advance(dt float64, snap AnimSnapshot) {
	if a == nil {
		return
	}
	a.Frame++
	a.toastAge++
	a.Req.Set(snap.Req)
	a.Pay.Set(snap.Pay)
	a.Cand.Set(snap.Cand)
	if snap.HuntersTotal > 0 {
		a.Progress.Set(float64(snap.HuntersDone) / float64(snap.HuntersTotal))
	}
	a.Req.Step(dt)
	a.Pay.Step(dt)
	a.Cand.Step(dt)
	a.Progress.Step(dt)
	a.Trans.Step()
}

func truncateRunes(s string, width int) string {
	if width < 0 {
		width = 0
	}
	r := []rune(s)
	if len(r) <= width {
		return s
	}
	return string(r[:width])
}

// RenderFrame is the golden-frame renderer for the animation
// core: pulse header, animated stepper, eased progress +
// counters, per-row spinners, skeleton or running rows, toast.
// Pure in (state, snapshot, size): resize-safe at any geometry.
func (a *AnimState) RenderFrame(width, height int, snap AnimSnapshot) string {
	if width < 10 {
		width = 10
	}
	if height < 3 {
		height = 3
	}
	pal := palettes["dark"]
	if a.Prefs.NoColor {
		pal = palettes["mono"]
	}
	done := map[string]bool{}
	for i, ph := range wave5PhaseNames {
		if i < snap.PhaseIdx {
			done[ph] = true
		}
	}
	barW := width / 3
	if barW > 30 {
		barW = 30
	}
	if barW < 8 {
		barW = 8
	}
	header := truncateRunes(
		PulseDot(a.Frame, a.Prefs.Reduced, true)+"  SHIKARI  "+snap.Target, width)
	if !a.Prefs.NoColor {
		header = pal.style(pal.Accent, true).Render(header)
	}
	lines := []string{
		header,
		AnimatedStepper(wave5PhaseNames, snap.PhaseIdx, done, a.Progress.Fraction(), width, a.Prefs.Reduced),
		truncateRunes(fmt.Sprintf("%s hunters %d/%d  reqs %d  payloads %d  candidates %d",
			a.Progress.Bar(barW), snap.HuntersDone, snap.HuntersTotal,
			a.Req.Value(), a.Pay.Value(), a.Cand.Value()), width),
	}
	if snap.Loading {
		lines = append(lines, SkeletonLines(min(width, 48), 3, a.Frame, a.Prefs.Reduced)...)
	} else if len(snap.Running) == 0 {
		lines = append(lines, truncateRunes("○ nothing running", width))
	} else {
		for _, r := range snap.Running {
			lines = append(lines, truncateRunes(
				SpinnerFrameFor(r, a.Frame, a.Prefs.Reduced)+" "+r+" running", width))
		}
	}
	if snap.Toast != "" {
		off := ToastSlideOffset(a.toastAge, a.Prefs.Reduced)
		lines = append(lines, truncateRunes(
			strings.Repeat(" ", off)+snap.Toast+" "+ToastExpiryBar(0.7, 8), width))
	}
	lines = append(lines, truncateRunes("q detach  v verbose  ? help  Ctrl+K palette", width))
	if len(lines) > height {
		lines = lines[:height]
	}
	if a.Trans.Active() {
		for i, ln := range lines {
			lines[i] = a.Trans.Reveal(stripANSI(ln), width)
		}
	}
	return strings.Join(lines, "\n")
}

// AnimEventToast maps a live event to a toast. Candidate and
// confirmed events always toast; 429 = rate-limit backoff
// notice (throttled by the caller); OAST callback is detected
// from detail text until core/events grows a first-class type
// (honest ceiling, research doc §2).
func AnimEventToast(ev events.Event) (ToastVariant, string, bool) {
	detail := strings.ToLower(ev.Detail)
	if strings.Contains(detail, "oast") && strings.Contains(detail, "callback") {
		return ToastSuccess, "OAST callback received - " + ev.Item, true
	}
	switch ev.Type {
	case events.TypeDiffCandidate, events.TypeAuthzCandidate,
		events.TypeFlowDeviation, events.TypeAPIFinding:
		return ToastWarning, "candidate - " + ev.Item + " (unproven, validate next)", true
	case events.TypeValidateVerdict:
		if ev.Verdict == "confirmed" {
			return ToastSuccess, "confirmed - " + ev.Item, true
		}
	case events.TypeRequestSent:
		if ev.Status == 429 {
			return ToastWarning, "429 rate-limit - backing off (scope rate honoured)", true
		}
	}
	return ToastInfo, "", false
}

// MaybeToast posts the event's toast on the live model. History
// replay before the first anim tick never toasts; 429 notices
// throttle to one per 200 frames (10s at 20fps).
func (a *AnimState) MaybeToast(m *LiveModel, ev events.Event) {
	if a == nil || !a.armed {
		return
	}
	variant, msg, ok := AnimEventToast(ev)
	if !ok {
		return
	}
	if ev.Type == events.TypeRequestSent && ev.Status == 429 {
		if a.Frame-a.lastRateFrame < 200 {
			return
		}
		a.lastRateFrame = a.Frame
	}
	m.toasts.Push(variant, msg, 0, "", "")
	a.toastAge = 0
	a.toastDirty = true
}

// FlushToastCmd arms toast expiry once after pushes.
func (a *AnimState) FlushToastCmd(m *LiveModel) tea.Cmd {
	if a == nil || !a.toastDirty {
		return nil
	}
	a.toastDirty = false
	return m.toasts.TickCmd()
}

// animTickMsg is the 50ms animation clock (20fps): pulse,
// spinners, springs, transitions. Stops when NeedsTick is false.
type animTickMsg time.Time

func animTickCmd() tea.Cmd { return animTickCmdAfter(50 * time.Millisecond) }

func animTickCmdAfter(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return animTickMsg(t) })
}

// TickInterval adapts the clock to the work: 50ms while a
// transition/spring is in flight, 100ms for pulse/spinners
// alone (their natural frame rate). Measured live View cost
// 3.15ms at 160x50, so idle animation costs ~3% of one core.
func (a *AnimState) TickInterval() time.Duration {
	if a == nil {
		return 100 * time.Millisecond
	}
	if a.Trans.Active() || !a.Req.Settled() || !a.Pay.Settled() ||
		!a.Cand.Settled() || !a.Progress.Settled() {
		return 50 * time.Millisecond
	}
	return 100 * time.Millisecond
}

// Snapshot builds the animation truth from the live model.
func (a *AnimState) Snapshot(m *LiveModel) AnimSnapshot {
	done, _, _, _, _ := m.hunterStatusCounts()
	total := len(m.hunterReg)
	phaseIdx := 0
	phase := m.latestStep()
	for i, ph := range wave5PhaseNames {
		if ph == phase {
			phaseIdx = i
		}
	}
	var running []string
	for name := range m.evRun {
		running = append(running, name)
	}
	return AnimSnapshot{
		Target: m.sum.Target, Phase: phase, PhaseIdx: phaseIdx,
		HuntersDone: done, HuntersTotal: total,
		Req: m.evReq, Pay: m.evPay, Cand: m.sum.Candidates,
		Running: running,
		Loading: !m.finished && len(m.events) == 0,
	}
}
