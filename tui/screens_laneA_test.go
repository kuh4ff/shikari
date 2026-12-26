package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

var laneAPartialNums = []int{3, 5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 18, 19, 20, 22, 23, 24, 27, 33, 34, 36, 37, 38, 40, 41, 42, 43, 44, 48, 50, 51, 53, 56, 58, 59}

func TestLaneARegistryDistinct35(t *testing.T) {
	defs := LaneAScreens()
	if len(defs) != 35 {
		t.Fatalf("laneA screens=%d want 35", len(defs))
	}
	seenNum, seenOld, seenID := map[int]bool{}, map[int]bool{}, map[string]bool{}
	for i, d := range defs {
		if d.Num != laneAPartialNums[i] || seenNum[d.Num] || seenOld[d.Old] || seenID[d.ID] {
			t.Fatalf("bad/duplicate def %+v at %d", d, i)
		}
		if d.Title == "" || d.Feed == "" || d.BlockedWhen == "" || d.Next == "" || d.MD == "" {
			t.Fatalf("def %+v missing feed/blocked/next/md", d)
		}
		seenNum[d.Num], seenOld[d.Old], seenID[d.ID] = true, true, true
	}
	if seenNum[26] {
		t.Fatal("frame 26 multi-target is Targets partial, not lane-A")
	}
	// Registry agrees with Final60: lane-A frames built, 26 missing.
	for _, f := range Final60Screens() {
		if seenNum[f.Num] && f.Status != FrameBuilt {
			t.Fatalf("frame %d status %s want built", f.Num, f.Status)
		}
		if f.Num == 26 && f.Status != FramePartial {
			t.Fatalf("frame 26 status %s want partial (parallel loop not driving)", f.Status)
		}
	}
	if b, p, m := Final60Counts(); b != 59 || p != 1 || m != 0 {
		t.Fatalf("counts %d/%d/%d want 59/1/0 distinct (26 partial)", b, p, m)
	}
	// Hub groups partition the 35 exactly once.
	total := 0
	for tab := 1; tab < len(LaneAHubTabs); tab++ {
		total += len(LaneAHubFrames(tab))
	}
	if total != 35 || len(LaneAHubFrames(0)) != 35 {
		t.Fatalf("hub partition total=%d all=%d want 35/35", total, len(LaneAHubFrames(0)))
	}
}

func laneAEmptyData() Lane2Data {
	return Lane2Data{
		Start:   StartInput{Sessions: 0},
		Palette: PaletteEntries(nil),
		Book:    BookInput{CaptureOn: true},
	}
}

func TestLaneAAlignmentScrollbarClickMarkdown(t *testing.T) {
	data := laneAEmptyData()
	frames := append([]int{0}, laneAPartialNums...)
	for _, size := range [][2]int{{80, 24}, {120, 36}, {150, 44}, {200, 50}} {
		for _, frame := range frames {
			for _, tab := range []int{0, 1} {
				m := NewAppModel(data)
				m.Lane.width, m.Lane.height = size[0], size[1]
				m.Lane.Screen, m.Lane.LaneAFrame, m.Lane.LaneATab = "lanea", frame, tab
				view := m.View().Content
				lines := strings.Split(view, "\n")
				if len(lines) != size[1] {
					t.Fatalf("frame %d tab %d %v lines=%d", frame, tab, size, len(lines))
				}
				for _, ln := range lines {
					if w := lipgloss.Width(ln); w != size[0] {
						t.Fatalf("frame %d tab %d %v width=%d line=%q", frame, tab, size, w, stripANSI(ln))
					}
				}
				foundBar := false
				for _, r := range m.Lane.hits.Regions() {
					if strings.Contains(r.Action, "scroll") {
						foundBar = true
					}
					cx, cy := r.Rect.X+r.Rect.W/2, r.Rect.Y+r.Rect.H/2
					if _, ok := m.Lane.hits.Hit(cx, cy); !ok {
						t.Fatalf("frame %d %v region %s centre unresolved", frame, size, r.Action)
					}
				}
				if !foundBar {
					t.Fatalf("frame %d %v no scrollbar region", frame, size)
				}
			}
			// Markdown inspector renders.
			st := LaneAState(data, frame, 0, 0, "")
			if !strings.HasPrefix(st.InspectorMD, "# ") || len(RenderMarkdownLines(st.InspectorMD, 40)) == 0 {
				t.Fatalf("frame %d inspector markdown broken: %q", frame, st.InspectorMD)
			}
			if len(st.Rows) == 0 || len(st.Buttons) == 0 || len(st.Tabs) == 0 {
				t.Fatalf("frame %d empty rows/buttons/tabs", frame)
			}
		}
	}
}

func TestLaneAHonestBlockedEmpty(t *testing.T) {
	data := laneAEmptyData()
	for _, num := range laneAPartialNums {
		st := LaneAState(data, num, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, "BLOCKED") && !strings.Contains(joined, "DEGRADED") {
			t.Fatalf("frame %d empty data must show BLOCKED/DEGRADED, rows=%q", num, joined)
		}
		if strings.Contains(joined, "[OK] setup") && strings.Contains(joined, "PASS") {
			t.Fatalf("frame %d fake setup PASS: %q", num, joined)
		}
	}
	// Replay send stays disabled; hub says frame 26 missing.
	st := LaneAState(data, 44, 0, 0, "")
	for _, b := range st.Buttons {
		if b.Action == "replay" && b.Enabled {
			t.Fatal("replay send must stay disabled (approve-gated)")
		}
	}
	hub := LaneAState(data, 0, 0, 0, "")
	if !strings.Contains(strings.Join(hub.Pills, " "), "frame 26 partial") {
		t.Fatalf("hub must keep 26 partial visible, pills=%v", hub.Pills)
	}
	// Unknown/missing frame is BLOCKED, never built.
	st = LaneAState(data, 26, 0, 0, "")
	if !strings.Contains(strings.Join(st.Rows, " "), "BLOCKED") {
		t.Fatal("frame 26 must render BLOCKED/missing")
	}
}

func TestLaneAFeedFixture(t *testing.T) {
	base := t.TempDir()
	run := filepath.Join(base, "sessions", "20261217-010000-example.test")
	for _, d := range []string{filepath.Join(base, "config"), filepath.Join(run, "report")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(base, "config", "setup-state.json"): `{"updated":"2026-12-17T01:00:00+05:30","complete":false,"steps":{"chrome":{"status":"PASS","detail":"CDP launch ok","at":"2026-12-17T01:00:00+05:30"},"ca":{"status":"PASS"}}}`,
		filepath.Join(base, "config", "scope.yaml"):       "target: example.test\nin_scope:\n  - example.test\nout_of_scope:\n  - other.test\n",
		filepath.Join(run, "events.jsonl"): strings.Join([]string{
			`{"ts":"2026-12-17T01:00:10+05:30","type":"request_sent","method":"GET","url":"https://example.test/","status":200,"ms":42}`,
			`{"ts":"2026-12-17T01:00:20+05:30","type":"hunter_start","item":"idor"}`,
			`{"ts":"2026-12-17T01:01:20+05:30","type":"hunter_done","item":"idor"}`,
			`{"ts":"2026-12-17T01:01:30+05:30","type":"request_sent","method":"GET","url":"https://example.test/a","status":429}`,
			`{"ts":"2026-12-17T01:02:00+05:30","type":"validate_verdict","item":"cand-1","detail":"needs-review"}`,
		}, "\n"),
		filepath.Join(run, "candidates.json"):      `[{"id":"cand-1","hunter":"idor","severity":"medium","status":"candidate","method":"GET","url":"https://example.test/a"}]`,
		filepath.Join(run, "report", "index.html"): "<html>book</html>",
		filepath.Join(run, "report", "SHA256SUMS"): "abc  index.html\n",
		filepath.Join(run, "oast-callbacks.jsonl"): "{}\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gates, present, complete, updated := LoadSetupGates(base)
	if !present || complete || updated == "" || len(gates) != 2 {
		t.Fatalf("gates present=%v complete=%v updated=%q n=%d", present, complete, updated, len(gates))
	}
	entries := []SessionEntry{{ID: "20261217-010000-example.test", Dir: run, Target: "example.test", Candidates: 1, Endpoints: 3}}
	laneA := BuildLaneAData(base, entries, gates, present, complete, updated)
	for _, num := range []int{18, 20, 33, 37, 38, 41, 42, 44, 48, 51, 53} {
		if f := laneA.Feeds[num]; !f.Present || len(f.Lines) == 0 {
			t.Fatalf("feed frame %d absent: %+v", num, f)
		}
	}
	data := laneAEmptyData()
	data.Gates, data.LaneA = gates, laneA
	data.Start.Sessions = 1
	// PASS with proof detail is OK; PASS without detail is DEGRADED.
	if rows := strings.Join(LaneAState(data, 5, 0, 0, "").Rows, "\n"); !strings.Contains(rows, "[OK]") || !strings.Contains(rows, "CDP launch ok") {
		t.Fatalf("chrome proof row wrong: %q", rows)
	}
	if rows := strings.Join(LaneAState(data, 6, 0, 0, "").Rows, "\n"); !strings.Contains(rows, "DEGRADED") || !strings.Contains(rows, "no proof detail") {
		t.Fatalf("ca unverified PASS must degrade: %q", rows)
	}
	if rows := strings.Join(LaneAState(data, 38, 0, 0, "").Rows, "\n"); !strings.Contains(rows, "sparkline") || !strings.Contains(rows, "status-429 1") {
		t.Fatalf("graphs feed wrong: %q", rows)
	}
	if rows := strings.Join(LaneAState(data, 53, 0, 0, "").Rows, "\n"); !strings.Contains(rows, "SHA256SUMS present") {
		t.Fatalf("export feed wrong: %q", rows)
	}
}

func TestLaneAInteraction(t *testing.T) {
	m := NewLane2Model(laneAEmptyData())
	// 0 opens hub, row select + enter opens that frame.
	nm, _ := m.Update(tea.KeyPressMsg{Code: '0', Text: "0"})
	m = nm.(Lane2Model)
	if m.Screen != "lanea" || m.LaneAFrame != 0 {
		t.Fatalf("0 key screen=%s frame=%d", m.Screen, m.LaneAFrame)
	}
	m = m.Dispatch("row:2")
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = nm.(Lane2Model)
	if want := LaneAHubFrames(0)[2]; m.LaneAFrame != want {
		t.Fatalf("enter opened frame %d want %d", m.LaneAFrame, want)
	}
	// tab cycles screen tab; esc back to hub, esc to start.
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	m = nm.(Lane2Model)
	if m.LaneATab != 1 {
		t.Fatalf("tab=%d want 1", m.LaneATab)
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m = nm.(Lane2Model)
	if m.Screen != "lanea" || m.LaneAFrame != 0 {
		t.Fatalf("esc to hub screen=%s frame=%d", m.Screen, m.LaneAFrame)
	}
	// Hub tab filter + open mapping.
	m = m.Dispatch("tab:1")
	if m.LaneATab != 1 || LaneAHubFrames(1)[0] != 3 {
		t.Fatalf("hub tab=%d first=%v", m.LaneATab, LaneAHubFrames(1))
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = nm.(Lane2Model)
	if m.LaneAFrame != 3 {
		t.Fatalf("setup group enter frame=%d want 3", m.LaneAFrame)
	}
	// Search typing + backspace + esc.
	m = m.Dispatch("lanea:56")
	for _, r := range "doctor" {
		nm, _ = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		m = nm.(Lane2Model)
	}
	if m.Query != "doctor" || !strings.Contains(strings.Join(m.State().Rows, "\n"), "Doctor") {
		t.Fatalf("search query=%q rows=%v", m.Query, m.State().Rows)
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	m = nm.(Lane2Model)
	if m.Query != "docto" {
		t.Fatalf("backspace query=%q", m.Query)
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m = nm.(Lane2Model)
	// next7: search is an overlay - esc returns to the
	// origin frame (3, where "/" was pressed), not the hub.
	if m.LaneAFrame != 3 {
		t.Fatalf("search esc frame=%d want origin frame 3", m.LaneAFrame)
	}
	// Refresh records host action, never fakes a reload.
	m = m.Dispatch("lanea.refresh")
	if m.LastAction != "lanea.refresh" || !AppHostActions[m.LastAction] {
		t.Fatalf("refresh LastAction=%q host=%v", m.LastAction, AppHostActions[m.LastAction])
	}
	// Missing frame dispatch explains itself.
	m = m.Dispatch("lanea:26")
	if !strings.Contains(m.Note, "BLOCKED") {
		t.Fatalf("frame26 note=%q", m.Note)
	}
}

func TestLaneAHubMouseClickOpen(t *testing.T) {
	m := NewAppModel(laneAEmptyData())
	m.Lane.width, m.Lane.height = 120, 36
	m.Lane.Screen = "lanea"
	_ = m.View()
	var rowX, rowY, openX, openY int
	foundRow, foundOpen := false, false
	for _, r := range m.Lane.hits.Regions() {
		if r.Action == "row.1" {
			rowX, rowY, foundRow = r.Rect.X+2, r.Rect.Y, true
		}
		if r.Action == "open" {
			openX, openY, foundOpen = r.Rect.X+r.Rect.W/2, r.Rect.Y, true
		}
	}
	if !foundRow || !foundOpen {
		t.Fatalf("hub regions row=%v open=%v", foundRow, foundOpen)
	}
	nm, _ := m.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: rowX, Y: rowY})
	m = nm.(AppModel)
	if m.Lane.Sel != 1 {
		t.Fatalf("row click sel=%d want 1", m.Lane.Sel)
	}
	_ = m.View()
	nm, _ = m.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: openX, Y: openY})
	m = nm.(AppModel)
	if want := LaneAHubFrames(0)[1]; m.Lane.LaneAFrame != want {
		t.Fatalf("open click frame=%d want %d", m.Lane.LaneAFrame, want)
	}
	// Wheel scrolls hub (35 rows) via scrollbar pane.
	m.Lane.LaneAFrame = 0
	_ = m.View()
	nm, _ = m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown, X: 60, Y: 10})
	m = nm.(AppModel)
	if m.mainOffset == 0 {
		t.Fatal("wheel did not scroll lane-A hub")
	}
}
