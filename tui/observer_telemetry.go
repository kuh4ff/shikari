package tui

// Observer telemetry (23 Dec 2026, user order): har TUI click/key/
// screen-change ek jsonl file me likho taaki observer window live
// ek-ek interaction dikha sake. Secret kabhi log nahi hota:
// printable char hamesha "*" masked hai, sirf named key
// (enter/esc/tab/arrow/ctrl+..) naam se jata hai. Paste ka content
// kabhi nahi, sirf length. File: $SHIKARI_OBSERVER_LOG, warna
// D:\tools\shikari\observer\tui-events.jsonl (Windows), warna temp.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
)

// observerQuerySecretRe masks credential-shaped URL query /
// form values that lane2Redact's label-based pattern misses
// (?session=…, &auth=…, sig=… in a clicked row's URL).
var observerQuerySecretRe = regexp.MustCompile(
	`(?i)\b(session|sessionid|auth|key|sig|signature|access_token|refresh_token|jwt|otp|code)=([^&\s"']+)`)

// sanitizeObserverText is the last line before the jsonl file:
// hit labels are whole row text on shell/session/scrollbar
// screens, and screen/detail strings can embed caller text, so
// every free-text field is secret-scrubbed and capped here
// regardless of which model produced it (audit 24 Dec 2026;
// LiveModel labels were already redacted, the rest were not).
func sanitizeObserverText(s string) string {
	if s == "" {
		return s
	}
	s = observerQuerySecretRe.ReplaceAllString(s, "${1}=[redacted]")
	return truncate(lane2Redact(s), 160)
}

var (
	observerMu       sync.Mutex
	observerSeq      int64
	observerFile     *os.File
	observerFilePath string
	observerBytes    int64
)

// observerMaxBytes caps the events file; past it the file
// rotates to <path>.1 (one generation) so a long hunt cannot
// grow it without bound on a tight disk.
const observerMaxBytes = 8 << 20

func observerLogPath() string {
	if p := strings.TrimSpace(os.Getenv("SHIKARI_OBSERVER_LOG")); p != "" {
		return p
	}
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(`D:\tools\shikari`); err == nil {
			return `D:\tools\shikari\observer\tui-events.jsonl`
		}
	}
	return filepath.Join(os.TempDir(), "shikari-tui-events.jsonl")
}

type observerEvent struct {
	TS      string `json:"ts"`
	Seq     int64  `json:"seq"`
	PID     int    `json:"pid"`
	Model   string `json:"model"`
	Kind    string `json:"kind"` // click|release|wheel|motion|key|resize|focus|blur|paste|screen|start|quit
	Screen  string `json:"screen,omitempty"`
	To      string `json:"to,omitempty"`
	X       *int   `json:"x,omitempty"`
	Y       *int   `json:"y,omitempty"`
	Button  string `json:"button,omitempty"`
	HitID   string `json:"hit_id,omitempty"`
	HitLbl  string `json:"hit_label,omitempty"`
	Action  string `json:"action,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
	Key     string `json:"key,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func writeObserverEvent(ev observerEvent) {
	ev.Screen = sanitizeObserverText(ev.Screen)
	ev.To = sanitizeObserverText(ev.To)
	ev.HitLbl = sanitizeObserverText(ev.HitLbl)
	ev.Detail = sanitizeObserverText(ev.Detail)
	observerMu.Lock()
	defer observerMu.Unlock()
	observerSeq++
	ev.Seq = observerSeq
	ev.TS = time.Now().Format("2006-01-02T15:04:05.000-07:00")
	ev.PID = os.Getpid()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	// Keep one append handle: open/stat/close per event was
	// a syscall burst on every key/wheel tick. The path is
	// re-resolved each write so an env change still lands.
	path := observerLogPath()
	if observerFile == nil || observerFilePath != path {
		if observerFile != nil {
			_ = observerFile.Close()
			observerFile = nil
		}
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		observerFile, observerFilePath = f, path
		observerBytes = 0
		if fi, err := f.Stat(); err == nil {
			observerBytes = fi.Size()
		}
	}
	n, err := observerFile.Write(append(b, '\n'))
	if err != nil {
		_ = observerFile.Close()
		observerFile = nil
		return
	}
	observerBytes += int64(n)
	if observerBytes >= observerMaxBytes {
		_ = observerFile.Close()
		observerFile = nil
		_ = os.Rename(path, path+".1")
	}
}

// closeObserverLog releases the kept append handle. Production
// keeps it for the process life; tests that point
// SHIKARI_OBSERVER_LOG at a t.TempDir must close it or Windows
// cannot unlink the file at cleanup (Linux hides this).
func closeObserverLog() {
	observerMu.Lock()
	defer observerMu.Unlock()
	if observerFile != nil {
		_ = observerFile.Close()
		observerFile = nil
		observerFilePath = ""
	}
}

// observerScreenOf names the current screen for the models that
// know it; unknown models report their type only.
func observerScreenOf(m tea.Model) string {
	switch v := m.(type) {
	case AppModel:
		s := v.Lane.Screen
		if v.Action != "" {
			s += " action=" + v.Action
		}
		return s
	case LiveModel:
		s := "live"
		if v.focus >= 0 && v.focus < len(focusSections) {
			s += " focus=" + focusSections[v.focus]
		}
		if v.finished {
			s += " finished"
		}
		if top := v.dialogs.Top(); top != nil {
			s += " dialog=" + fmt.Sprintf("%T", top)
		}
		return s
	case SessionModel:
		return "session"
	case DashboardModel:
		s := "dashboard " + strings.Join(v.crumbs, "/")
		if v.overlay != "" {
			s += " overlay=" + v.overlay
		}
		return s
	case FrontendModel:
		s := fmt.Sprintf("views tab=%d", v.tab)
		if v.palette {
			s += " palette"
		}
		if v.detail {
			s += " detail"
		}
		return s
	case dialogHostModel:
		s := "dialog-host"
		if top := v.stack.Top(); top != nil {
			s += " top=" + fmt.Sprintf("%T", top)
		}
		return s
	case autoApproveModel:
		return "auto-approve-toggle"
	}
	return ""
}

func observerHitsOf(m tea.Model) *HitRegistry {
	switch v := m.(type) {
	case AppModel:
		return v.Lane.hits
	case SessionModel:
		return v.hits
	case DashboardModel:
		return v.hits
	case FrontendModel:
		return v.hits
	}
	return nil
}

func observerModelName(m tea.Model) string {
	return strings.TrimPrefix(fmt.Sprintf("%T", m), "tui.")
}

// maskKey: named keys pass through, printable text never does.
// An unbracketed paste arrives as ONE multi-rune key whose
// String() is the pasted text itself (credentials_popup A4) -
// the old len>1 pass-through would have logged a pasted API
// key verbatim. Only known special keys and modifier combos
// of them / single letters pass; everything else is char(*).
func maskKey(s string) string {
	if knownSpecialKeys[s] {
		return s
	}
	parts := strings.Split(s, "+")
	if len(parts) > 1 {
		last := parts[len(parts)-1]
		modsOK := true
		for _, p := range parts[:len(parts)-1] {
			if !keyModifiers[p] {
				modsOK = false
			}
		}
		if modsOK && (knownSpecialKeys[last] || len([]rune(last)) == 1) {
			return s
		}
	}
	return "char(*)"
}

// observerWheelWindow is the wheel coalesce window (23 Dec
// deep audit: 2,428 of 3,126 events were wheel ticks, drowning
// click/key signal). Wheel ticks inside one window collapse
// into ONE event per button with Detail "wheel xN"; the bucket
// flushes on window expiry (timer), on any non-wheel logged
// event (so click/key order is preserved and never dropped),
// and on a screen change.
const observerWheelWindow = 500 * time.Millisecond

type observerWheelBucket struct {
	button string
	screen string
	model  string
	x, y   int
	count  int
	first  time.Time
}

type observerState struct {
	wheel   map[string]*observerWheelBucket // button -> bucket
	armed   bool                            // flush timer pending
	nowFunc func() time.Time                // tests inject
	// lastMotionHit coalesces cell-motion: a motion event
	// logs only when the hovered hit region changes, not
	// on every cell the pointer crosses.
	lastMotionHit string
	motionSeen    bool
}

func (s *observerState) now() time.Time {
	if s != nil && s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

// flushWheel writes every pending wheel bucket as one event
// each. Buckets flush in first-seen order.
func (s *observerState) flushWheel() {
	if s == nil || len(s.wheel) == 0 {
		return
	}
	buckets := make([]*observerWheelBucket, 0, len(s.wheel))
	for _, b := range s.wheel {
		buckets = append(buckets, b)
	}
	// Stable order: earliest first tick first.
	for i := 1; i < len(buckets); i++ {
		for j := i; j > 0 && buckets[j].first.Before(buckets[j-1].first); j-- {
			buckets[j], buckets[j-1] = buckets[j-1], buckets[j]
		}
	}
	s.wheel = map[string]*observerWheelBucket{}
	for _, b := range buckets {
		x, y := b.x, b.y
		writeObserverEvent(observerEvent{
			Model: b.model, Kind: "wheel", Screen: b.screen,
			X: &x, Y: &y, Button: b.button,
			Detail: fmt.Sprintf("wheel x%d", b.count),
		})
	}
}

// observerWheelFlushMsg is the coalesce-window timer. It is
// consumed by ObserverModel and never delegated to the inner
// model.
type observerWheelFlushMsg struct{}

// ObserverModel wraps any top-level TUI model and logs every
// user interaction before/after delegation. UnwrapObserver
// recovers the inner model after Program.Run. The state
// pointer is shared by every value copy BubbleTea makes, so
// the wheel bucket survives Update round-trips.
type ObserverModel struct {
	Inner tea.Model
	state *observerState
}

func WrapObserver(m tea.Model) ObserverModel {
	writeObserverEvent(observerEvent{Model: observerModelName(m), Kind: "start", Screen: observerScreenOf(m)})
	return ObserverModel{Inner: m, state: &observerState{wheel: map[string]*observerWheelBucket{}}}
}

func UnwrapObserver(m tea.Model) tea.Model {
	if w, ok := m.(ObserverModel); ok {
		return w.Inner
	}
	return m
}

func (w ObserverModel) Init() tea.Cmd  { return w.Inner.Init() }
func (w ObserverModel) View() tea.View { return w.Inner.View() }

// observerResolveHit names what is under (x,y): the hit
// registry for shell models, the clickAt-mirroring resolver
// for LiveModel (which registers no regions - the 87/87
// blind live clicks of the 23 Dec audit).
func observerResolveHit(m tea.Model, x, y int) (HitRegion, bool) {
	if lm, ok := m.(LiveModel); ok {
		return lm.observerHitAt(x, y)
	}
	if h := observerHitsOf(m); h != nil {
		return h.Hit(x, y)
	}
	return HitRegion{}, false
}

func (w ObserverModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if w.state == nil {
		w.state = &observerState{wheel: map[string]*observerWheelBucket{}}
	}
	// Wheel coalesce timer: flush and stop - never delegated.
	if _, ok := msg.(observerWheelFlushMsg); ok {
		w.state.armed = false
		w.state.flushWheel()
		return w, nil
	}
	before := observerScreenOf(w.Inner)
	ev := observerEvent{Model: observerModelName(w.Inner), Screen: before}
	logIt := true
	isWheel := false
	switch msg := msg.(type) {
	case tea.MouseClickMsg:
		ev.Kind, ev.X, ev.Y = "click", &msg.X, &msg.Y
		ev.Button = msg.Button.String()
		if r, ok := observerResolveHit(w.Inner, msg.X, msg.Y); ok {
			ev.HitID, ev.HitLbl, ev.Action = r.ID, r.Label, r.Action
			en := r.Enabled
			ev.Enabled = &en
		} else {
			ev.Detail = "no-hit-region"
		}
	case tea.MouseReleaseMsg:
		ev.Kind, ev.X, ev.Y = "release", &msg.X, &msg.Y
		ev.Button = msg.Button.String()
	case tea.MouseWheelMsg:
		// Coalesce: bucket the tick, log nothing yet. The
		// inner model still receives every tick below -
		// only the log line collapses.
		isWheel = true
		logIt = false
		btn := msg.Button.String()
		now := w.state.now()
		if b, ok := w.state.wheel[btn]; ok &&
			(now.Sub(b.first) >= observerWheelWindow || b.screen != before) {
			w.state.flushWheel()
		}
		b, ok := w.state.wheel[btn]
		if !ok {
			b = &observerWheelBucket{button: btn, screen: before,
				model: ev.Model, x: msg.X, y: msg.Y, first: now}
			w.state.wheel[btn] = b
		}
		b.count++
		b.x, b.y = msg.X, msg.Y
	case tea.MouseMotionMsg:
		ev.Kind, ev.X, ev.Y = "motion", &msg.X, &msg.Y
		hit := ""
		if r, ok := observerResolveHit(w.Inner, msg.X, msg.Y); ok {
			ev.HitID, ev.HitLbl, ev.Action = r.ID, r.Label, r.Action
			hit = r.ID + "|" + r.Action
		}
		if w.state.motionSeen && hit == w.state.lastMotionHit {
			logIt = false
		}
		w.state.lastMotionHit, w.state.motionSeen = hit, true
	case tea.KeyPressMsg:
		ev.Kind = "key"
		ev.Key = maskKey(msg.String())
	case tea.WindowSizeMsg:
		ev.Kind = "resize"
		ev.Detail = fmt.Sprintf("%dx%d", msg.Width, msg.Height)
	case tea.FocusMsg:
		ev.Kind = "focus"
	case tea.BlurMsg:
		ev.Kind = "blur"
	case tea.PasteMsg:
		ev.Kind = "paste"
		ev.Detail = fmt.Sprintf("len=%d content-masked", len([]rune(msg.Content)))
	default:
		logIt = false
	}
	// Any logged non-wheel event flushes the wheel bucket
	// first: seq order stays occurrence order and a click or
	// key is never dropped or delayed behind wheel ticks.
	if logIt && !isWheel {
		w.state.flushWheel()
	}
	nm, cmd := w.Inner.Update(msg)
	noteProgramQuit(cmd) // NEXT18 boundary: stale reader EOFs, next key preserved
	after := observerScreenOf(nm)
	if logIt {
		if after != before {
			ev.To = after
		}
		writeObserverEvent(ev)
	} else if !isWheel && after != before && before != "" {
		w.state.flushWheel()
		writeObserverEvent(observerEvent{Model: ev.Model, Kind: "screen", Screen: before, To: after})
	}
	if isWheel && !w.state.armed {
		w.state.armed = true
		flush := tea.Tick(observerWheelWindow, func(time.Time) tea.Msg {
			return observerWheelFlushMsg{}
		})
		if cmd == nil {
			cmd = flush
		} else {
			cmd = tea.Batch(cmd, flush)
		}
	}
	return ObserverModel{Inner: nm, state: w.state}, cmd
}
