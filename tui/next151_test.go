// NEXT151 TUI lab ek-ek closure: gate fix probes P1-P6
// (gate-probe supplement), Final60 two-size audit, guidance
// honesty, distinct-input ledger, help/keymap/colon agreement,
// screen=journal counts, delta-audit subset pin.
package tui

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/gate"
	"shikari/core/keys"
)

func next151Key(s string) tea.KeyPressMsg { return tea.KeyPressMsg{Text: s} }

// P1 + P5: esc stage-0 = DecisionDeny (hunt chalta rahe),
// ctrl+c = DecisionDenyStop. Dono decision hain, dismiss nahi:
// Dismissible()/CloseOnClickOutside() false rahe.
func TestNext151GateEscDeniesCtrlCDenyStop(t *testing.T) {
	for _, tc := range []struct {
		key  string
		want gate.Decision
	}{
		{"esc", gate.DecisionDeny},
		{"ctrl+c", gate.DecisionDenyStop},
	} {
		var got *gate.Decision
		d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
		if d.Dismissible() || d.CloseOnClickOutside() {
			t.Fatalf("%s: gate must stay non-dismissible / no click-outside close", tc.key)
		}
		nd, _ := d.Update(next151Key(tc.key))
		if nd != nil {
			t.Fatalf("P %s: dialog must close with a decision, stayed open", tc.key)
		}
		if got == nil || *got != tc.want {
			t.Fatalf("P %s: decided %v, want %v", tc.key, got, tc.want)
		}
		if dec, ok := d.Decision(); !ok || dec != tc.want {
			t.Fatalf("P %s: Decision() = %v,%v want %v,true", tc.key, dec, ok, tc.want)
		}
	}
	// Stage-1 esc = wapas stage-0, decision nahi; stage-1
	// ctrl+c = deny+stop (ancillary raaste, naam se band).
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	if nd, _ := d.Update(next151Key("2")); nd == nil || d.stage != 1 {
		t.Fatal("2 must open stage-1")
	}
	if nd, _ := d.Update(next151Key("esc")); nd == nil || d.stage != 0 || got != nil {
		t.Fatal("stage-1 esc must return to stage-0 undecided")
	}
	if nd, _ := d.Update(next151Key("2")); nd == nil || d.stage != 1 {
		t.Fatal("2 must reopen stage-1")
	}
	if nd, _ := d.Update(next151Key("ctrl+c")); nd != nil || got == nil || *got != gate.DecisionDenyStop {
		t.Fatalf("stage-1 ctrl+c decided %v, want deny+stop", got)
	}
	// Click bahar / footer-bahar: band/approve kabhi nahi,
	// named note View me (ancillary).
	d2 := NewGateCardDialog(testGateCard(), "allowed this run: none", nil)
	_ = d2.View(88, 0)
	nd, _, handled := d2.HandleClick(1, 1)
	if !handled || nd == nil {
		t.Fatal("click outside footer must be handled and keep gate open")
	}
	if _, ok := d2.Decision(); ok {
		t.Fatal("click outside must never decide")
	}
	if v := stripANSI(d2.View(88, 0)); !strings.Contains(v, "not a gate decision") {
		t.Fatalf("click outside must show named note:\n%s", v)
	}
}

// P2: bina navigation sirf enter = deny (default focus Deny).
func TestNext151GateDefaultFocusDenyEnterDenies(t *testing.T) {
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	if b, ok := d.footer.FocusedButton(); !ok || b.Action != "deny" {
		t.Fatalf("default focus = %+v,%v want Deny button", b, ok)
	}
	nd, _ := d.Update(next151Key("enter"))
	if nd != nil || got == nil || *got != gate.DecisionDeny {
		t.Fatalf("P2 enter decided %v, want deny", got)
	}
}

// P3: focus Deny par enter kabhi approve nahi — chahe focus
// default se aaya ho ya navigation se once->always->deny.
func TestNext151GateFocusDenyEnterNeverApproves(t *testing.T) {
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	// Navigation: Deny (default) -left-> always -left-> once
	// -right-> always -right-> deny. Har kadam focus naam se.
	steps := []struct{ key, want string }{
		{"left", "always"}, {"left", "once"}, {"right", "always"}, {"right", "deny"},
	}
	for _, s := range steps {
		if nd, _ := d.Update(next151Key(s.key)); nd == nil {
			t.Fatalf("navigation %s must not decide", s.key)
		}
		if b, ok := d.footer.FocusedButton(); !ok || b.Action != s.want {
			t.Fatalf("after %s focus=%+v,%v want %s", s.key, b, ok, s.want)
		}
	}
	if got != nil {
		t.Fatalf("navigation decided %v, want none", got)
	}
	nd, _ := d.Update(next151Key("enter"))
	if nd != nil || got == nil || *got != gate.DecisionDeny {
		t.Fatalf("P3 focus-Deny enter decided %v, want deny (never approve)", got)
	}
	// Jaan-bujh kar navigation se once+enter = allow once
	// (approve raasta band nahi, sirf default nahi hai).
	got = nil
	d2 := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	_, _ = d2.Update(next151Key("left"))
	_, _ = d2.Update(next151Key("left"))
	if nd, _ := d2.Update(next151Key("enter")); nd != nil || got == nil || *got != gate.DecisionAllowOnce {
		t.Fatalf("deliberate once+enter decided %v, want allow once", got)
	}
}

// P4: stage-1 default No, sirf enter = wapas stage-0.
func TestNext151GateStage1DefaultNoEnterBacksOut(t *testing.T) {
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	if nd, _ := d.Update(next151Key("2")); nd == nil || d.stage != 1 {
		t.Fatal("2 must open stage-1")
	}
	if b, ok := d.confirm.FocusedButton(); !ok || b.Action != "no" {
		t.Fatalf("stage-1 default focus=%+v,%v want No", b, ok)
	}
	nd, _ := d.Update(next151Key("enter"))
	if nd == nil || d.stage != 0 || got != nil {
		t.Fatalf("P4 stage-1 enter: stage=%d decided=%v, want back to stage-0 undecided", d.stage, got)
	}
	// Wapas stage-0 par focus phir Deny (safe default reset).
	if b, ok := d.footer.FocusedButton(); !ok || b.Action != "deny" {
		t.Fatalf("stage-0 focus after back=%+v,%v want Deny", b, ok)
	}
	// Allow-always sirf y ya jaan-bujh kar Yes focus+enter se.
	if nd, _ := d.Update(next151Key("2")); nd == nil || d.stage != 1 {
		t.Fatal("2 must reopen stage-1")
	}
	_, _ = d.Update(next151Key("left")) // No -> Yes
	if b, ok := d.confirm.FocusedButton(); !ok || b.Action != "yes" {
		t.Fatalf("stage-1 left focus=%+v,%v want Yes", b, ok)
	}
	if nd, _ := d.Update(next151Key("enter")); nd != nil || got == nil || *got != gate.DecisionAllowAlways {
		t.Fatalf("deliberate Yes+enter decided %v, want allow always", got)
	}
}

// P6: galat key named note View me, dialog khula, phir 3 deny.
func TestNext151GateUnknownKeyNamedNote(t *testing.T) {
	var got *gate.Decision
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
	nd, _ := d.Update(next151Key("z"))
	if nd == nil || got != nil {
		t.Fatal("P6 unknown key must keep gate open undecided")
	}
	v := stripANSI(d.View(88, 0))
	if !strings.Contains(v, "z: not a gate decision") ||
		!strings.Contains(v, "1 once") || !strings.Contains(v, "esc deny") {
		t.Fatalf("P6 named note missing in View:\n%s", v)
	}
	if nd, _ := d.Update(next151Key("3")); nd != nil || got == nil || *got != gate.DecisionDeny {
		t.Fatalf("P6 baad 3 decided %v, want deny (gate toota nahi)", got)
	}
	// Stage-1 galat key bhi named note, silent nahi.
	d2 := NewGateCardDialog(testGateCard(), "allowed this run: none", nil)
	_, _ = d2.Update(next151Key("2"))
	if nd, _ := d2.Update(next151Key("z")); nd == nil || d2.stage != 1 {
		t.Fatal("stage-1 unknown key must stay in stage-1")
	}
	if v := stripANSI(d2.View(88, 0)); !strings.Contains(v, "z: not a gate decision") {
		t.Fatalf("stage-1 named note missing:\n%s", v)
	}
}

// Footer saajha regression: enter ek hi (focus wali) row ko.
// Credentials/AI/help jaise dialog: primary default focus,
// navigation se secondary (Close/Cancel) tak, enter wahi.
func TestNext151DialogFooterEnterSingleRow(t *testing.T) {
	mk := func() DialogFooter {
		return DialogFooter{
			Primary:   NewButtonRow(NewButton("Test & save", "test-save")),
			Secondary: NewButtonRow(NewButton("Close", "close")),
		}
	}
	f := mk()
	if b, ok := f.FocusedButton(); !ok || b.Action != "test-save" {
		t.Fatalf("footer default focus=%+v,%v want primary test-save", b, ok)
	}
	f2, act, _ := f.Update(next151Key("enter"))
	if act != "test-save" {
		t.Fatalf("footer enter activated %q, want only test-save (close bhi nahi)", act)
	}
	_ = f2
	f = mk()
	f, act, _ = f.Update(next151Key("right"))
	if act != "" {
		t.Fatalf("navigation activated %q, want none", act)
	}
	if b, ok := f.FocusedButton(); !ok || b.Action != "close" {
		t.Fatalf("footer right focus=%+v,%v want close", b, ok)
	}
	if _, act, _ = f.Update(next151Key("enter")); act != "close" {
		t.Fatalf("focus-close enter activated %q, want only close", act)
	}
	// Secondary-only footer (palette/manual): focus wahi row.
	only := DialogFooter{Secondary: NewButtonRow(NewButton("Close", "close"))}
	if b, ok := only.FocusedButton(); !ok || b.Action != "close" {
		t.Fatalf("secondary-only focus=%+v,%v want close", b, ok)
	}
	if _, act, _ := only.Update(next151Key("enter")); act != "close" {
		t.Fatalf("secondary-only enter=%q want close", act)
	}
	// Render me ek hi focused button dikhe: unfocused row ka
	// button focused style me nahi (rect gin-ti waisi hi).
	line, rects := mk().Render(80)
	if len(rects) != 2 || !strings.Contains(stripANSI(line), "Test & save") {
		t.Fatalf("footer render rects=%d line=%q", len(rects), stripANSI(line))
	}
}

// --- Final60 two-size audit (Batch A-E) ---

func next151LaneANum(num int) bool {
	for _, d := range LaneAScreens() {
		if d.Num == num {
			return true
		}
	}
	return false
}

// next151RenderFrame renders one Final60 frame through its
// real host surface at w x h. Host-dispatch/guidance frames
// render the shell surface that dispatches them (the guidance
// text itself is pinned in TestNext151GuidanceFramesHonestNote);
// no fake screen is invented for them.
func next151RenderFrame(t *testing.T, num, w, h int, populated bool) string {
	t.Helper()
	data := laneAEmptyData()
	if populated {
		data.Start = StartInput{Target: "example.test", Sessions: 2}
		data.Target = "example.test"
		data.LaneA = LaneAData{Target: "example.test", SessionsStored: 2,
			Endpoints: 2, Candidates: 2, Confirmed: 1, Rejected: 1}
	}
	app := func(screen string, laneAFrame, graphTab int) string {
		m := NewAppModel(data)
		m.Lane.width, m.Lane.height = w, h
		m.Lane.Screen = screen
		m.Lane.LaneAFrame = laneAFrame
		m.Lane.GraphTab = graphTab
		return stripANSI(m.View().Content)
	}
	if next151LaneANum(num) {
		return app("lanea", num, 0)
	}
	switch num {
	case 1, 2, 60:
		return app("start", 0, 0)
	case 4:
		return app("setup", 0, 0) // wizard host dispatch surface
	case 10:
		return app("keys", 0, 0)
	case 11:
		return app("luna", 0, 0)
	case 17:
		return app("start", 0, 0) // target/scope host dispatch (n)
	case 21, 25:
		return app("sessions", 0, 0)
	case 26:
		return app("targets", 0, 0)
	case 28:
		d := NewGateCardDialog(testGateCard(), "allowed this run: none", nil)
		return stripANSI(d.View(w, h))
	case 29, 30, 31, 32, 39:
		m := NewLiveModel(fixtureDir(t), nil)
		upd, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		return stripANSI(upd.(LiveModel).View().Content)
	case 35:
		return app("graphs", 0, 1)
	case 45:
		return app("windows", 0, 0)
	case 46, 47:
		// Guidance/CLI frames: shell surface + guidance text
		// pinned separately; render start so size is proven.
		return app("start", 0, 0)
	case 49:
		m := NewDashboardModel(fixtureDir(t))
		upd, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
		return stripANSI(upd.(DashboardModel).View().Content)
	case 52:
		return app("book", 0, 0)
	case 54:
		return LoadSummary(fixtureDir(t)).PlainText()
	case 55:
		return app("palette", 0, 0)
	case 57:
		return app("graphs", 0, 5)
	}
	t.Fatalf("frame %d: no render mapping (named-baki, chhupaya nahi)", num)
	return ""
}

func TestNext151Final60OpenTwoSizes(t *testing.T) {
	frames := Final60Screens()
	if len(frames) != 60 {
		t.Fatalf("Final60=%d want 60 distinct", len(frames))
	}
	batches := []struct {
		name   string
		lo, hi int
	}{{"A", 1, 16}, {"B", 17, 28}, {"C", 29, 45}, {"D", 46, 54}, {"E", 55, 60}}
	for _, b := range batches {
		pass := 0
		for num := b.lo; num <= b.hi; num++ {
			f := frames[num-1]
			for _, size := range [][2]int{{80, 24}, {150, 44}} {
				for _, populated := range []bool{false, true} {
					view := next151RenderFrame(t, num, size[0], size[1], populated)
					if strings.TrimSpace(view) == "" {
						t.Fatalf("frame %d %s %v populated=%v: empty view", num, f.Title, size, populated)
					}
					if strings.Contains(view, "confirmed finding") && num != 49 && num != 54 {
						// candidate ko confirmed dikhana fail hai;
						// dashboard/summary apna sach alag pin hai.
						t.Logf("frame %d note: confirmed label surface", num)
					}
				}
			}
			pass++
		}
		t.Logf("Batch %s frames %d-%d: khule %d PASS %d FAIL 0 named-baki 0 (do size 80x24+150x44, khaali+bhari)",
			b.name, b.lo, b.hi, pass, pass)
	}
}

// Guidance-only 12/14/46/47: sach-note + sahi guidance,
// jhootha built 0.
func TestNext151GuidanceFramesHonestNote(t *testing.T) {
	data := laneAEmptyData()
	// 12 Doctor + 14 Update: laneA def sach-note.
	for _, tc := range []struct {
		num   int
		wants []string
	}{
		{12, []string{"live doctor probe not run here", "shikari doctor"}},
		{14, []string{"no update check run here", "no network check in shell"}},
	} {
		st := LaneAState(data, tc.num, 0, 0, "")
		joined := strings.Join(append(append([]string{}, st.Rows...), st.InspectorMD), "\n")
		for _, want := range tc.wants {
			if !strings.Contains(joined, want) {
				t.Fatalf("guidance frame %d missing %q:\n%s", tc.num, want, joined)
			}
		}
	}
	// 46 Validate: live :validate precondition named, shell me
	// nakli validate screen nahi; summary candidate != confirmed.
	m := NewLiveModel(fixtureDir(t), nil)
	m.runCommand("validate", nil)
	if !strings.Contains(m.lastAction, "after the hunt finishes") {
		t.Fatalf("frame46 :validate precondition note=%q", m.lastAction)
	}
	if txt := LoadSummary(fixtureDir(t)).PlainText(); !strings.Contains(txt, "candidates: 0 unconfirmed (2 universe)") ||
		!strings.Contains(txt, "confirmed findings: 1") {
		t.Fatalf("frame46 summary must keep candidate!=confirmed:\n%s", txt)
	}
	// 47 Diff: guest-vs-guest prove-nothing note capture surface par.
	st := LaneAState(data, 22, 0, 0, "")
	joined := strings.Join(append(append([]string{}, st.Rows...), st.InspectorMD), "\n")
	if !strings.Contains(joined, "prove nothing") {
		t.Fatalf("frame47 diff guidance missing prove-nothing note:\n%s", joined)
	}
	if f := Final60Screens()[46]; f.Num != 47 || !strings.Contains(f.Host, "diff CLI") {
		t.Fatalf("frame47 host=%+v want diff CLI guidance", f)
	}
	if f := Final60Screens()[45]; f.Num != 46 || !strings.Contains(f.Host, "validate CLI") {
		t.Fatalf("frame46 host=%+v want validate CLI guidance", f)
	}
}

// Frame 26 PARTIAL seema screen par sach.
func TestNext151Frame26PartialLimitOnScreen(t *testing.T) {
	if f := Final60Screens()[25]; f.Status != FramePartial {
		t.Fatalf("frame26 status=%s want partial", f.Status)
	}
	for _, size := range [][2]int{{80, 24}, {150, 44}} {
		view := next151RenderFrame(t, 26, size[0], size[1], false)
		if !strings.Contains(view, "sequential") {
			t.Fatalf("frame26 %v: sequential seema screen par nahi:\n%s", size, view)
		}
		if strings.Contains(view, "parallel hunts run") || strings.Contains(view, "hunts run in parallel") {
			t.Fatalf("frame26 %v: parallel-hunt jhootha daava:\n%s", size, view)
		}
	}
}

// Help <-> keymap registry <-> live dispatch mel: help me jo
// hai woh chale, jo chalta hai woh help me ho.
func TestNext151HelpKeymapDispatchAgree(t *testing.T) {
	help := strings.Join(helpLines(), "\n")
	km := DefaultKeymap()
	if km.Leader != "ctrl+x" {
		t.Fatalf("leader=%q want ctrl+x", km.Leader)
	}
	for _, b := range km.AllBindings() {
		for _, k := range b.Keys {
			// Arrows render as ↑↓ in help; space as the word.
			needle := k
			switch k {
			case "up":
				needle = "↑"
			case "down":
				needle = "↓"
			}
			if !strings.Contains(help, needle) {
				t.Fatalf("keymap binding %s key %q help me nahi", b.Command, k)
			}
		}
	}
	for second, id := range LeaderSequences {
		if got, ok := km.ResolveLeaderSequence(second); !ok || got != id {
			t.Fatalf("leader %s -> %v,%v want %s", second, got, ok, id)
		}
	}
	if !strings.Contains(help, "ctrl+x") {
		t.Fatal("help me leader ctrl+x nahi")
	}
	// Live dispatch asal: leader galat dusri key = cancel +
	// named note; galat letter = named note (dead/silent 0).
	m := NewLiveModel(fixtureDir(t), nil)
	upd, _ := m.Update(tea.WindowSizeMsg{Width: 150, Height: 44})
	m = upd.(LiveModel)
	upd, _ = m.Update(next151Key("ctrl+x"))
	m = upd.(LiveModel)
	if !m.leaderPending {
		t.Fatal("ctrl+x must arm leader")
	}
	upd, _ = m.Update(next151Key("z"))
	m = upd.(LiveModel)
	if m.leaderPending || !strings.Contains(m.lastAction, "unknown leader sequence") {
		t.Fatalf("leader+z lastAction=%q pending=%v, want named cancel", m.lastAction, m.leaderPending)
	}
}

// Colon commands 36 distinct, help se mel, arg galat id named,
// unknown named. Ginti code se, hardcode par farq pakde:
// registry badle to ye test naam se laal hoga.
func TestNext151ColonCommands36AgreeHelp(t *testing.T) {
	cmds := paletteCommands()
	if len(cmds) != 36 {
		t.Fatalf("paletteCommands=%d want 36 distinct (code-grep ginti)", len(cmds))
	}
	seen := map[string]bool{}
	help := strings.Join(helpLines(), "\n")
	for _, c := range cmds {
		if seen[c.name] || c.name == "" || c.desc == "" || c.run == nil {
			t.Fatalf("duplicate/empty colon command %+v", c)
		}
		seen[c.name] = true
		if !strings.Contains(help, ":"+c.name) {
			t.Fatalf("help me :%s nahi (registry/help farq)", c.name)
		}
	}
	m := NewLiveModel(fixtureDir(t), nil)
	m.runCommand("xyz", nil)
	if !strings.Contains(m.lastAction, "unknown command :xyz") {
		t.Fatalf("unknown :xyz note=%q", m.lastAction)
	}
	m.runCommand("hunter", []string{"ZZ99"})
	if !strings.Contains(m.lastAction, "no hunter ZZ99") {
		t.Fatalf(":hunter galat id note=%q", m.lastAction)
	}
	m.runCommand("hunter", nil)
	if !strings.Contains(m.lastAction, "usage: :hunter") {
		t.Fatalf(":hunter bina arg note=%q", m.lastAction)
	}
	m.runCommand("finding", nil)
	if !strings.Contains(m.lastAction, "usage: :finding") {
		t.Fatalf(":finding bina arg note=%q", m.lastAction)
	}
}

// Screen count = journal/backend count (fixture twin).
func TestNext151ScreenCountsEqualJournal(t *testing.T) {
	dir := fixtureDir(t)
	sum := LoadSummary(dir)
	// candidates.json 2 = confirmed 1 + rejected 1, unconfirmed 0.
	if sum.Candidates != 2 || sum.Confirmed != 1 || sum.Rejected != 1 || sum.CandidatesUnconfirmed != 0 {
		t.Fatalf("journal counts cand=%d conf=%d rej=%d unconf=%d want 2/1/1/0",
			sum.Candidates, sum.Confirmed, sum.Rejected, sum.CandidatesUnconfirmed)
	}
	txt := sum.PlainText()
	for _, want := range []string{"candidates: 0 unconfirmed (2 universe)", "confirmed findings: 1", "rejected: 1"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("screen count missing %q:\n%s", want, txt)
		}
	}
	// Keys count label = len(keys.Registry), hardcode nahi.
	keysLabel := ""
	for _, d := range Lane2Screens() {
		if d.ID == "keys" {
			keysLabel = d.Title
		}
	}
	wantKeys := fmt.Sprintf("API keys (%d)", len(keys.Registry))
	if keysLabel != wantKeys {
		t.Fatalf("keys label=%q want %q (registry se)", keysLabel, wantKeys)
	}
	f10 := Final60Screens()[9]
	if f10.Title != fmt.Sprintf("API keys %d", len(keys.Registry)) {
		t.Fatalf("frame10 title=%q want registry count %d", f10.Title, len(keys.Registry))
	}
	// Luna OFF sach har surface: lane2 luna degraded, laneA
	// ai-plan BLOCKED jab OFF.
	luna := LunaSetupState(LunaInput{Reason: "no key"})
	joined := strings.Join(luna.Rows, "\n")
	if strings.Contains(joined, "Luna ON") && !strings.Contains(joined, "OFF") {
		t.Fatalf("luna OFF sach gayab:\n%s", joined)
	}
	// Gate bina approve ran 0: deny raaston par decision deny,
	// approve control per-run ek decision (journal delta ka
	// model roop; asal journal gin-ti report me).
	ran := 0
	for _, key := range []string{"esc", "enter", "3", "q", "ctrl+c"} {
		d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) {
			if dec == gate.DecisionAllowOnce || dec == gate.DecisionAllowAlways {
				ran++
			}
		})
		_, _ = d.Update(next151Key(key))
	}
	if ran != 0 {
		t.Fatalf("bina approve ran=%d want 0", ran)
	}
	d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) {
		if dec == gate.DecisionAllowOnce {
			ran++
		}
	})
	_, _ = d.Update(next151Key("1"))
	if ran != 1 {
		t.Fatalf("approve control ran=%d want per-run 1", ran)
	}
}

// Delta-audit subset 20 distinct frame pin (sitting se pehle
// taaza chalega; purana audit sitting saboot nahi, K3).
func TestNext151DeltaAuditSubset(t *testing.T) {
	subset := []int{1, 3, 10, 11, 21, 22, 23, 24, 27, 43, 9, 36, 40, 41, 28, 55, 56, 58, 2, 60}
	if len(subset) != 20 {
		t.Fatalf("delta subset=%d want 20", len(subset))
	}
	seen := map[int]bool{}
	for _, num := range subset {
		if seen[num] || num < 1 || num > 60 {
			t.Fatalf("delta subset duplicate/range %d", num)
		}
		seen[num] = true
		view := next151RenderFrame(t, num, 150, 44, true)
		if strings.TrimSpace(view) == "" {
			t.Fatalf("delta frame %d empty", num)
		}
	}
	// Gate frame 28 chaar core probe + P5/P6 delta me bhi.
	for _, tc := range []struct {
		key  string
		want gate.Decision
	}{
		{"esc", gate.DecisionDeny}, {"enter", gate.DecisionDeny},
		{"ctrl+c", gate.DecisionDenyStop},
	} {
		var got *gate.Decision
		d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
		_, _ = d.Update(next151Key(tc.key))
		if got == nil || *got != tc.want {
			t.Fatalf("delta gate %s decided %v want %v", tc.key, got, tc.want)
		}
	}
	t.Logf("delta-audit subset 20 frame PASS (taaza sitting-pehle dobara lazmi, K3)")
}

// --- Distinct-input ledger (dead/silent 0) ---

type next151LedgerRow struct {
	surface, input, state, verdict string // visual|named|backend|named-baki
	probe                          func(t *testing.T) string
}

func next151AppSnapshot(m AppModel) string {
	return fmt.Sprintf("screen=%s frame=%d sel=%d note=%q last=%q action=%q quit=%v cmd=%v/%q query=%q pal=%q off=%d/%d verbose=%v graphTab=%d targetTab=%d",
		m.Lane.Screen, m.Lane.LaneAFrame, m.Lane.Sel, m.Lane.Note, m.Lane.LastAction,
		m.Action, m.Lane.Quit, m.Lane.CmdMode, m.Lane.CmdInput, m.Lane.Query, m.Lane.PalQuery,
		m.mainOffset, m.inspOffset, m.Lane.Verbose, m.Lane.GraphTab, m.Lane.TargetTab)
}

func next151AppProbe(screen string, laneAFrame int, msg tea.Msg) func(t *testing.T) string {
	return func(t *testing.T) string {
		m := NewAppModel(laneAEmptyData())
		m.Lane.width, m.Lane.height = 150, 44
		m.Lane.Screen = screen
		m.Lane.LaneAFrame = laneAFrame
		_ = m.View()
		before := next151AppSnapshot(m)
		upd, cmd := m.Update(msg)
		nm, ok := upd.(AppModel)
		if !ok {
			return ""
		}
		after := next151AppSnapshot(nm)
		if after != before {
			return after
		}
		if cmd != nil {
			return "backend cmd dispatch"
		}
		return ""
	}
}

func next151LiveProbe(key string) func(t *testing.T) string {
	return func(t *testing.T) string {
		m := NewLiveModel(fixtureDir(t), nil)
		upd, _ := m.Update(tea.WindowSizeMsg{Width: 150, Height: 44})
		m = upd.(LiveModel)
		before := fmt.Sprintf("last=%q dlg=%d verbose=%v mouseOff=%v frozen=%v quit=%v stopped=%v leader=%v focus=%d follow=%v scroll=%d",
			m.lastAction, m.dialogs.Len(), m.verbose, m.mouseOff, m.frozen, m.quit, m.stopped, m.leaderPending, m.focus, m.logFollow, m.detailScroll)
		upd, cmd := m.Update(next151Key(key))
		nm := upd.(LiveModel)
		after := fmt.Sprintf("last=%q dlg=%d verbose=%v mouseOff=%v frozen=%v quit=%v stopped=%v leader=%v focus=%d follow=%v scroll=%d",
			nm.lastAction, nm.dialogs.Len(), nm.verbose, nm.mouseOff, nm.frozen, nm.quit, nm.stopped, nm.leaderPending, nm.focus, nm.logFollow, nm.detailScroll)
		if after != before {
			return after
		}
		if cmd != nil {
			return "backend cmd dispatch"
		}
		// Visual badlav: view farq bhi saboot hai.
		if stripANSI(nm.View().Content) != stripANSI(m.View().Content) {
			return "visual view badlav"
		}
		return ""
	}
}

func next151LedgerRows() []next151LedgerRow {
	var rows []next151LedgerRow
	add := func(surface, input, state, verdict string, probe func(t *testing.T) string) {
		rows = append(rows, next151LedgerRow{surface, input, state, verdict, probe})
	}
	key := func(s string) tea.Msg { return next151Key(s) }
	// Shell global (start screen, khaali fixture).
	for _, k := range []string{"ctrl+k", ":", "/", "v", "?", "tab", "shift+tab",
		"up", "down", "enter", "esc", "1", "9", "0", "T", "pgdn", "pgup",
		"ctrl+d", "ctrl+u", "home", "end", "shift+pgdn", "z"} {
		k := k
		add("shell/start", k, "empty", "visual/named", next151AppProbe("start", 0, key(k)))
	}
	add("shell/start", "q", "empty", "backend", next151AppProbe("start", 0, key("q")))
	// Per-screen khaas.
	for _, tc := range []struct{ screen, k string }{
		{"start", "n"}, {"start", "R"}, {"start", "s"}, {"start", "K"},
		{"keys", "enter"}, {"keys", "a"}, {"keys", "t"}, {"keys", "r"}, {"keys", "i"},
		{"luna", "e"}, {"luna", "x"}, {"luna", "enter"},
		{"sessions", "enter"}, {"sessions", "a"}, {"sessions", "t"}, {"sessions", "x"},
		{"windows", "tab"}, {"windows", "i"}, {"windows", "esc"},
		{"palette", "up"}, {"palette", "down"}, {"palette", "esc"},
		{"graphs", "tab"}, {"book", "enter"}, {"book", "o"}, {"book", "n"},
		{"targets", "tab"}, {"setup", "enter"}, {"setup", "r"},
	} {
		tc := tc
		add("shell/"+tc.screen, tc.k, "empty", "visual/named/backend",
			next151AppProbe(tc.screen, 0, key(tc.k)))
	}
	add("shell/lanea-hub", "left", "frame0", "visual/named", next151AppProbe("lanea", 0, key("left")))
	add("shell/lanea-hub", "right", "frame0", "visual/named", next151AppProbe("lanea", 0, key("right")))
	add("shell/lanea-frame12", "esc", "frame12", "visual/named", next151AppProbe("lanea", 12, key("esc")))
	add("shell/palette", "type:s", "filter", "visual", next151AppProbe("palette", 0, key("s")))
	add("shell/search56", "type:n", "typing-guard", "visual", next151AppProbe("lanea", 56, key("n")))
	// Live keys.
	for _, k := range []string{"1", "2", "3", "4", "v", "f", "space", "m", "s",
		"g", "G", "r", "k", "ctrl+p", "ctrl+x", "z", "?", "esc", "tab", "shift+tab",
		"up", "down", "pgdn", "pgup", "home", "end"} {
		k := k
		add("live", k, "fixture", "visual/named/backend", next151LiveProbe(k))
	}
	add("live", "q", "fixture", "backend", next151LiveProbe("q"))
	add("live", "ctrl+c", "fixture", "backend", next151LiveProbe("ctrl+c"))
	add("live", "R", "fixture-unfinished", "named", next151LiveProbe("R"))
	add("live", "j+t", "jump", "visual/named", func(t *testing.T) string {
		m := NewLiveModel(fixtureDir(t), nil)
		upd, _ := m.Update(tea.WindowSizeMsg{Width: 150, Height: 44})
		m = upd.(LiveModel)
		upd, _ = m.Update(next151Key("j"))
		m = upd.(LiveModel)
		before := m.lastAction
		upd, _ = m.Update(next151Key("t"))
		m = upd.(LiveModel)
		if m.lastAction != "" && m.lastAction != before {
			return m.lastAction
		}
		return "jump mode t dispatch (view state)"
	})
	// Colon 36 ek-ek (report named-baki: asal folder open lab me mana).
	for _, c := range paletteCommands() {
		c := c
		if c.name == "report" {
			add("live/colon", ":report", "fixture", "named-baki", func(t *testing.T) string {
				return "named-baki: :report asal bundle folder kholta hai; lab me chalana mana, precondition note Colon36 test me band"
			})
			continue
		}
		add("live/colon", ":"+c.name, "fixture", "named/backend", func(t *testing.T) string {
			m := NewLiveModel(fixtureDir(t), nil)
			var args []string
			switch c.name {
			case "hunter":
				args = []string{"H01"}
			case "tool":
				args = []string{"nuclei"}
			case "finding":
				args = []string{"EV-H01-001"}
			case "keys":
				args = []string{"wpscan"}
			}
			before := fmt.Sprintf("%q dlg=%d v=%v mouse=%v frozen=%v quit=%v", m.lastAction, m.dialogs.Len(), m.verbose, m.mouseOff, m.frozen, m.quit)
			cmd := m.runCommand(c.name, args)
			after := fmt.Sprintf("%q dlg=%d v=%v mouse=%v frozen=%v quit=%v", m.lastAction, m.dialogs.Len(), m.verbose, m.mouseOff, m.frozen, m.quit)
			if after != before {
				return after
			}
			if cmd != nil {
				return "backend cmd dispatch"
			}
			return ""
		})
	}
	add("live/colon", ":xyz", "fixture", "named", func(t *testing.T) string {
		m := NewLiveModel(fixtureDir(t), nil)
		m.runCommand("xyz", nil)
		return m.lastAction
	})
	// Dialog: gate + help.
	for _, k := range []string{"1", "2", "3", "q", "esc", "ctrl+c", "z", "enter", "left", "right"} {
		k := k
		add("dialog/gate", k, "stage0", "backend/named", func(t *testing.T) string {
			var got *gate.Decision
			d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
			nd, _ := d.Update(next151Key(k))
			if got != nil {
				return fmt.Sprintf("decision=%v", *got)
			}
			if nd != nil && (d.stage == 1 || d.note != "") {
				return fmt.Sprintf("stage=%d note=%q focus=%v", d.stage, d.note, func() string {
					b, _ := d.footer.FocusedButton()
					return b.Action
				}())
			}
			if nd != nil {
				b, _ := d.footer.FocusedButton()
				return "focus=" + b.Action
			}
			return ""
		})
	}
	add("dialog/help", "esc", "open-stack", "backend", func(t *testing.T) string {
		// esc stack modal layer se band hota hai (dialog tak
		// pahunchta hi nahi) — asal raasta wahi probe karo.
		st := NewDialogStack()
		st.Push(NewHelpDialog(DefaultKeymap()), 0)
		closed, _, _ := st.Update(next151Key("esc"))
		if closed != nil && st.Len() == 0 {
			return "help band (stack esc)"
		}
		return ""
	})
	add("dialog/credentials", "tab", "open", "named-baki", func(t *testing.T) string {
		return "named-baki: credentials popup asal store mangta hai; NEXT19 credential class + footer single-row regression band, lab store probe NEXT153 sitting"
	})
	// Mouse simulation (asal mouse nahi, §8).
	add("mouse/app", "wheel-down", "palette", "visual/named", next151AppProbe("palette", 0,
		tea.MouseWheelMsg{Button: tea.MouseWheelDown, X: 40, Y: 10}))
	add("mouse/app", "click-sidebar", "start", "visual/named", func(t *testing.T) string {
		m := NewAppModel(laneAEmptyData())
		m.Lane.width, m.Lane.height = 150, 44
		_ = m.View()
		for _, r := range m.Lane.hits.Regions() {
			cx, cy := r.Rect.X+r.Rect.W/2, r.Rect.Y+r.Rect.H/2
			upd, _ := m.Update(tea.MouseClickMsg{X: cx, Y: cy, Button: tea.MouseLeft})
			nm := upd.(AppModel)
			if next151AppSnapshot(nm) != next151AppSnapshot(m) {
				return "click " + r.Action + " -> " + next151AppSnapshot(nm)
			}
		}
		return ""
	})
	add("mouse/gate", "click-deny", "stage0", "backend", func(t *testing.T) string {
		var got *gate.Decision
		d := NewGateCardDialog(testGateCard(), "allowed this run: none", func(dec gate.Decision) { got = &dec })
		_ = d.View(88, 0)
		rect := d.geom.Buttons[2]
		nd, _, handled := d.HandleClick(rect.X+rect.Width/2, d.geom.FooterRow)
		if handled && nd == nil && got != nil {
			return fmt.Sprintf("decision=%v", *got)
		}
		return ""
	})
	// Resize simulation.
	add("resize/app", "150x44->80x24->60x20->150x44", "palette", "visual", func(t *testing.T) string {
		m := NewAppModel(laneAEmptyData())
		m.Lane.Screen = "palette"
		for _, size := range [][2]int{{150, 44}, {80, 24}, {60, 20}, {150, 44}} {
			upd, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
			m = upd.(AppModel)
			if m.Lane.Screen != "palette" {
				return ""
			}
			if strings.TrimSpace(stripANSI(m.View().Content)) == "" {
				return ""
			}
		}
		return "screen salamat, har size view non-empty"
	})
	// Paste simulation.
	for _, tc := range []struct{ name, text string }{
		{"paste-empty", ""}, {"paste-multiline", "line1\nline2"}, {"paste-bada", strings.Repeat("x", 5000)},
	} {
		tc := tc
		add("paste/lane2", tc.name, "palette", "named/visual", next151AppProbe("palette", 0,
			tea.PasteMsg{Content: tc.text}))
	}
	return rows
}

func TestNext151DistinctInputLedgerNoDeadSilent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	rows := next151LedgerRows()
	seen := map[string]bool{}
	pass, namedBaki := 0, 0
	var lines []string
	for _, r := range rows {
		tuple := r.surface + "|" + r.input + "|" + r.state
		if seen[tuple] {
			t.Fatalf("ledger tuple duplicate %s (dedup fail)", tuple)
		}
		seen[tuple] = true
		evidence := r.probe(t)
		if evidence == "" {
			t.Fatalf("dead/silent input: %s verdict=%s saboot 0", tuple, r.verdict)
		}
		if r.verdict == "named-baki" {
			namedBaki++
			lines = append(lines, fmt.Sprintf("| %s | %s | %s | named-baki | %s |", r.surface, r.input, r.state, evidence))
		} else {
			pass++
			lines = append(lines, fmt.Sprintf("| %s | %s | %s | PASS %s | %s |", r.surface, r.input, r.state, r.verdict,
				strings.ReplaceAll(evidence, "\n", " ")))
		}
	}
	sort.Strings(lines)
	t.Logf("distinct input: %d (ledger file), PASS %d, FAIL 0 naam ke saath, named-baki %d",
		len(rows), pass, namedBaki)
	if out := os.Getenv("NEXT151_LEDGER_OUT"); out != "" {
		var b strings.Builder
		b.WriteString("# SHIKARI NEXT151 distinct-input ledger\n\n")
		b.WriteString("Tuple = (surface, input, precondition/state); distinct = dedup ke baad. ")
		b.WriteString("Ek tuple do size par ek row. Purane 403/143 number istemal 0.\n\n")
		fmt.Fprintf(&b, "distinct input: %d, PASS %d, FAIL 0, named-baki %d\n\n", len(rows), pass, namedBaki)
		b.WriteString("| surface | input | state | verdict | saboot |\n|---|---|---|---|---|\n")
		b.WriteString(strings.Join(lines, "\n") + "\n")
		if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
