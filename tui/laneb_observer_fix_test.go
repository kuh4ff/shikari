package tui

// Lane-B pins for the 23 Dec 2026 observer deep audit:
// live clicks labelled, dead row clicks act, keys label
// derives from the catalog, wheel coalesces, finished
// screen tick loops stop.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/stopwatch"
	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
)

// Every cell of the live frame resolves to a label+action:
// no click can log blind again (87/87 blind in the audit).
func TestLiveObserverHitEveryCellLabelled(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	nm, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	m = nm.(LiveModel)
	_ = m.View() // fill secTop/secRows/secIdx + spans
	for y := 0; y < 50; y++ {
		for x := 0; x < 160; x++ {
			r, ok := m.observerHitAt(x, y)
			if !ok || r.Label == "" || r.Action == "" || r.ID == "" {
				t.Fatalf("cell %d,%d blind: %+v ok=%v", x, y, r, ok)
			}
		}
	}
	// Named zones: NOW strip opens keys, footer band and
	// dashboard strip carry real actions somewhere.
	g := m.liveGeom()
	if r, _ := m.observerHitAt(5, g.bodyTop-2); r.Action != "keys.open" {
		t.Fatalf("NOW strip action = %q, want keys.open", r.Action)
	}
	found := map[string]bool{}
	for x := 0; x < 160; x++ {
		if r, _ := m.observerHitAt(x, g.bodyTop-1); r.Action != "live.noop" {
			found[r.Action] = true
		}
		if r, _ := m.observerHitAt(x, g.bodyTop+g.bodyH+tailHeightFor(g.height)); strings.HasPrefix(r.Action, "hint:") || strings.HasPrefix(r.Action, "button.") {
			found[r.Action] = true
		}
	}
	if len(found) < 3 {
		t.Fatalf("dashboard/footer actions too few: %v", found)
	}
}

// Wheel ticks coalesce per button per 500ms window; the
// following key flushes first and is never dropped.
func TestObserverWheelCoalesce(t *testing.T) {
	log := filepath.Join(t.TempDir(), "tui-events.jsonl")
	t.Setenv("SHIKARI_OBSERVER_LOG", log)
	t.Cleanup(closeObserverLog)
	w := WrapObserver(NewSessionModel(t.TempDir(), ""))
	base := time.Now()
	now := base
	w.state.nowFunc = func() time.Time { return now }
	send := func(msg tea.Msg) {
		nm, _ := w.Update(msg)
		w = nm.(ObserverModel)
	}
	for i := 0; i < 10; i++ {
		send(tea.MouseWheelMsg{X: 5, Y: 5, Button: tea.MouseWheelDown})
	}
	for i := 0; i < 3; i++ {
		send(tea.MouseWheelMsg{X: 5, Y: 5, Button: tea.MouseWheelUp})
	}
	send(tea.KeyPressMsg{Code: tea.KeyEnter})
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"detail":"wheel x10"`) || !strings.Contains(s, `"detail":"wheel x3"`) {
		t.Fatalf("coalesced wheel events missing:\n%s", s)
	}
	if n := strings.Count(s, `"kind":"wheel"`); n != 2 {
		t.Fatalf("wheel lines = %d, want 2:\n%s", n, s)
	}
	if strings.Index(s, "wheel x10") > strings.Index(s, `"key":"enter"`) {
		t.Fatalf("wheel must flush before the key:\n%s", s)
	}
	// Window expiry: a tick after 500ms starts a new bucket,
	// the timer flush writes it without any other event.
	now = base.Add(600 * time.Millisecond)
	send(tea.MouseWheelMsg{X: 5, Y: 5, Button: tea.MouseWheelDown})
	send(observerWheelFlushMsg{})
	b, _ = os.ReadFile(log)
	if !strings.Contains(string(b), `"detail":"wheel x1"`) {
		t.Fatalf("timer flush missing:\n%s", b)
	}
}

// Dead rows act: start "new hunt" row, keys identity row,
// keys enter; blocked resume explains instead of silence.
func TestRowClickActs(t *testing.T) {
	m := NewLane2Model(Lane2Data{Start: StartInput{Sessions: 0}, Keys: lane2KeyRows()})
	if got := m.Dispatch("row:0"); got.LastAction != "new" {
		t.Fatalf("new hunt row click LastAction = %q, want new", got.LastAction)
	}
	got := m.Dispatch("row:1")
	if got.LastAction != "" || !strings.Contains(got.Note, "BLOCKED") {
		t.Fatalf("blocked resume row: last=%q note=%q", got.LastAction, got.Note)
	}
	if got := m.Dispatch("row:3"); got.Screen != "keys" {
		t.Fatalf("API keys row click screen = %q, want keys", got.Screen)
	}
	km := NewLane2Model(Lane2Data{Keys: lane2KeyRows()})
	km.Screen = "keys"
	if got := km.Dispatch("row:2"); got.LastAction != "keys.add" || got.Sel != 2 {
		t.Fatalf("keys row click: last=%q sel=%d, want keys.add/2", got.LastAction, got.Sel)
	}
	nm, _ := km.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if got := nm.(Lane2Model); got.LastAction != "keys.add" {
		t.Fatalf("keys enter LastAction = %q, want keys.add", got.LastAction)
	}
	// AppModel: clicking the rendered new-hunt row quits to
	// the host with Action=new, same as the button.
	app := NewAppModel(Lane2Data{Start: StartInput{Sessions: 1}})
	app.Lane.width, app.Lane.height = 150, 44
	_ = app.View()
	var row *HitRegion
	for _, r := range app.Lane.hits.Regions() {
		if r.Action == "row.0" {
			rr := r
			row = &rr
			break
		}
	}
	if row == nil {
		t.Fatal("row.0 hit region not registered")
	}
	nm2, _ := app.Update(tea.MouseClickMsg{X: row.Rect.X, Y: row.Rect.Y, Button: tea.MouseLeft})
	if got := nm2.(AppModel); got.Action != "new" {
		t.Fatalf("app new-hunt row click Action = %q, want new", got.Action)
	}
}

// Keys label/count derives from the catalog everywhere.
func TestKeysLabelDerivesFromCatalog(t *testing.T) {
	want := fmt.Sprintf("%d", len(keys.Registry))
	for _, d := range Lane2Screens() {
		if d.ID == "keys" && (!strings.Contains(d.Title, want) || !strings.Contains(d.Short, want)) {
			t.Fatalf("keys screen label %q/%q, want count %s", d.Title, d.Short, want)
		}
	}
	for _, f := range Final60Screens() {
		if f.Num == 10 && !strings.Contains(f.Title, want) {
			t.Fatalf("frame 10 title %q, want count %s", f.Title, want)
		}
	}
	st := Keys15State(lane2KeyRows(), 0)
	for _, r := range st.Rows {
		if strings.Contains(r, "registry drift") {
			t.Fatalf("catalog-sized rows must not drift: %q", r)
		}
	}
}

// Finished screen: every tick loop stops. doneCh carries ONE
// value and is never closed (host contract) - the first loop
// to fire must not leave the others re-arming forever.
func TestFinishedStopsAllTickLoops(t *testing.T) {
	done := make(chan error, 1)
	m := NewLiveModel(t.TempDir(), done)
	done <- nil // host sends once, never closes
	nm, _ := m.Update(tickMsg(time.Now()))
	m = nm.(LiveModel)
	if !m.Finished() {
		t.Fatal("tick must notice done")
	}
	if done2, _ := m.checkDone(); !done2 {
		t.Fatal("checkDone must stay done after the value is consumed")
	}
	// Poll still owes one final refresh, then stops.
	nm, _ = m.Update(pollMsg(time.Now()))
	m = nm.(LiveModel)
	if nm, cmd := m.Update(pollMsg(time.Now())); cmd != nil {
		t.Fatalf("poll after final refresh must not re-arm, cmd=%v model=%T", cmd, nm)
	}
	if _, cmd := m.Update(tickMsg(time.Now())); cmd != nil {
		t.Fatal("tick after finished must not re-arm")
	}
	if _, cmd := m.Update(spinner.TickMsg{}); cmd != nil {
		t.Fatal("spinner after finished (no dialog) must not re-arm")
	}
	if _, cmd := m.Update(stopwatch.TickMsg{}); cmd != nil {
		t.Fatal("stopwatch after finished must not re-arm")
	}
	// Reverse order: poll consumes done first, tick stops too.
	done2 := make(chan error, 1)
	m2 := NewLiveModel(t.TempDir(), done2)
	done2 <- nil
	nm, _ = m2.Update(pollMsg(time.Now()))
	m2 = nm.(LiveModel)
	if !m2.Finished() {
		t.Fatal("poll must notice done")
	}
	if _, cmd := m2.Update(tickMsg(time.Now())); cmd != nil {
		t.Fatal("tick after poll-consumed done must not re-arm")
	}
	if _, cmd := m2.Update(pollMsg(time.Now())); cmd != nil {
		t.Fatal("second poll after finished must not re-arm")
	}
}
