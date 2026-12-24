package tui

// Lane-D inner-rhythm tests (18 Dec 2026): spacing scale
// golden, markdown component in the live centre, nav single
// system (border hint generated from the footer registry),
// flow nodes clickable + keyboard reachable. Each test pins a
// defect from the screenshot complaint: chipka inner spacing,
// markdown missing where the eye lands, drawn-but-dead flow
// nodes, a second hand-written hint source.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core"
)

func TestLaneDSpacingScaleGolden(t *testing.T) {
	if got := chipText("live"); got != "[ live ]" {
		t.Fatalf("chipText golden %q", got)
	}
	if got := joinChips([]string{"[ live ]", "[ findings ]"}); got != "[ live ]  [ findings ]" {
		t.Fatalf("joinChips golden %q (2-col gap)", got)
	}
	rhythm := sectionRhythm([]string{"", "", "a", "", "", "b", "", ""})
	if strings.Join(rhythm, "|") != "a||b" {
		t.Fatalf("sectionRhythm golden %q", rhythm)
	}
	ind := indentLines([]string{"a", "", "b"}, 3)
	if ind[0] != "   a" || ind[1] != "" || ind[2] != "   b" {
		t.Fatalf("indentLines golden %q", ind)
	}
	// Tabs now carry the same chip padding as buttons, 2-col gap.
	st := lane1State()
	frame := stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	if !strings.Contains(frame, "[ \u25b8live ]  [ findings ]  [ tools ]") {
		t.Fatalf("tab chips not scale-padded/gapped:\n%s", frame)
	}
	if strings.Contains(frame, "][") {
		t.Fatalf("chipka chip adjacency in frame:\n%s", frame)
	}
	for i, ln := range strings.Split(frame, "\n") {
		if lipgloss.Width(ln) != 150 {
			t.Fatalf("row %d width %d want 150", i, lipgloss.Width(ln))
		}
	}
}

func TestLaneDFooterHintFromRegistry(t *testing.T) {
	actions := []FooterAction{
		{Key: "ctrl+k", Label: "palette", Action: "palette", Enabled: true},
		{Key: "/", Label: "search", Action: "search", Enabled: true},
		{Key: "v", Label: "verbose", Action: "verbose.cycle", Enabled: true},
		{Key: "?", Label: "help", Action: "help", Enabled: true},
		{Key: "q", Label: "back", Action: "back", Enabled: true},
		{Key: "x", Label: "stop", Action: "stop", Enabled: false},
	}
	if got := footerHintText(actions, 200); got != "ctrl+k palette  / search  v verbose  ? help  q back" {
		t.Fatalf("footerHintText golden %q", got)
	}
	// Sheds whole segments, never cuts mid-segment.
	if got := footerHintText(actions, 30); got != "ctrl+k palette  / search" {
		t.Fatalf("footerHintText shed golden %q", got)
	}
	// Rendered border hint follows the registry: q label flips
	// with the footer, no hand-written second copy.
	st := lane1State()
	st.Footer = actions
	frame := stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	if !strings.Contains(frame, "hint: ctrl+k palette  / search  v verbose  ? help  q back") {
		t.Fatalf("border hint not registry-generated:\n%s", frame)
	}
	st.Footer[4].Label = "quit"
	frame = stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	if !strings.Contains(frame, "q quit") || strings.Contains(frame, "q back") {
		t.Fatalf("border hint did not follow registry q label:\n%s", frame)
	}
}

func TestLaneDPipelineNodesGoldenAndSpans(t *testing.T) {
	s, nodes := PipelineFrameNodes(
		[]string{"recon", "hunt", "validate", "report"}, 1, 0, 100, true)
	want := "✓ recon ━━━━ ▸ HUNT ●─── ? validate ──── ? report" // unknown = ? (P1-2), never queued dot
	if s != want {
		t.Fatalf("pipeline golden %q want %q", s, want)
	}
	wantNodes := []PipelineNode{
		{Phase: 0, X: 0, W: 7, Label: "recon"},
		{Phase: 1, X: 13, W: 6, Label: "hunt"},
		{Phase: 2, X: 25, W: 10, Label: "validate"},
		{Phase: 3, X: 41, W: 8, Label: "report"},
	}
	if len(nodes) != len(wantNodes) {
		t.Fatalf("nodes %v", nodes)
	}
	for i, n := range nodes {
		if n != wantNodes[i] {
			t.Fatalf("node %d %+v want %+v", i, n, wantNodes[i])
		}
		if got := string([]rune(s)[n.X : n.X+n.W]); !strings.Contains(got, strings.ToUpper(n.Label)[:2]) &&
			!strings.Contains(got, n.Label[:2]) {
			t.Fatalf("node %d span %q does not cover its label", i, got)
		}
	}
	// Abbreviated 7-phase frame: every phase still a node.
	_, nodes = PipelineFrameNodes(phaseNames, 2, 0, 62, true)
	if len(nodes) != 7 {
		t.Fatalf("abbrev nodes %d want 7: %v", len(nodes), nodes)
	}
}

func TestLaneDFlowNodeMouseClick(t *testing.T) {
	m := NewLane2Model(Lane2Data{Graph: GraphFlowInput{
		PhaseStatus: []string{"done", "done", "running", "", "", "", ""},
	}})
	m.Screen, m.GraphTab = "graphs", 1
	m.width, m.height = 150, 44
	_ = m.View() // registers hit regions for the drawn frame
	var hunt *HitRegion
	regions := m.hits.Regions()
	for i := range regions {
		if regions[i].Action == "phase.4" {
			hunt = &regions[i]
		}
	}
	if hunt == nil {
		t.Fatalf("no phase.4 hit region registered; regions=%v", regions)
	}
	// Click the centre of the drawn hunt node.
	nm, _ := m.Update(tea.MouseClickMsg{
		X: hunt.Rect.X + hunt.Rect.W/2, Y: hunt.Rect.Y, Button: tea.MouseLeft,
	})
	lm := nm.(Lane2Model)
	if !lm.phaseSelSet || lm.phaseSel != 4 || lm.Screen != "graphs" || lm.GraphTab != 1 {
		t.Fatalf("click hunt node: sel=%d set=%v screen=%s tab=%d",
			lm.phaseSel, lm.phaseSelSet, lm.Screen, lm.GraphTab)
	}
	if !strings.Contains(lm.Note, "phase hunt") {
		t.Fatalf("click hunt node note %q", lm.Note)
	}
	st := lm.State()
	if st.SelectedRow < 0 || st.SelectedRow >= len(st.Rows) ||
		!strings.Contains(st.Rows[st.SelectedRow], "] hunt (") {
		t.Fatalf("selected row %d does not mark hunt: %v", st.SelectedRow, st.Rows)
	}
	// Every drawn node resolves: phase.0..phase.6 all present.
	seen := map[string]bool{}
	for _, r := range regions {
		seen[r.Action] = true
	}
	for i := 0; i < 7; i++ {
		if !seen["phase."+hitItoa(i)] {
			t.Fatalf("phase.%d region missing", i)
		}
	}
}

func TestLaneDMarkdownLiveCentre(t *testing.T) {
	hex64 := strings.Repeat("b", 64)
	m := LiveModel{
		detailID: "EV-1",
		sum: Summary{CandidatesArr: []core.Candidate{{
			ID: "EV-1", Title: "IDOR **candidate**", Module: "idor",
			Severity: "High", Confidence: "Medium", OWASP: "A01",
			CWE: "CWE-862", URL: "https://example.test/api?id=1",
			Proof: "GET /api?id=2 sha256:" + hex64,
		}}},
	}
	_, _, lines := m.findingCenter(layoutGeom{centerW: 84}, 40)
	joined := stripANSI(strings.Join(lines, "\n"))
	if strings.Contains(joined, "**") || strings.Contains(joined, "\n#") {
		t.Fatalf("raw markdown leaked in live centre:\n%s", joined)
	}
	flat := strings.Join(strings.Fields(joined), " ")
	if !strings.Contains(strings.ReplaceAll(strings.ReplaceAll(flat, " ", ""), "\u00a0", ""), "proofsha256:sha256:"+hex64) {
		t.Fatalf("live centre markdown missing proof hash:\n%s", joined)
	}
	for _, want := range []string{"EV-1", "not a confirmed finding", "status"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("live centre markdown missing %q:\n%s", want, joined)
		}
	}
	// Inner rhythm: heading edge indent, right gutter, one blank.
	for i, ln := range lines {
		plain := stripANSI(ln)
		if strings.TrimSpace(plain) == "" {
			if plain != "" {
				t.Fatalf("blank row %d carries spaces %q", i, plain)
			}
			continue
		}
		// Heading edge = 3 spaces inside the box; nested code
		// may sit deeper (body edge), never shallower (chipka).
		if !strings.HasPrefix(plain, "   ") {
			t.Fatalf("line %d touches border: %q", i, plain)
		}
		if i == 0 && strings.HasPrefix(plain, "    ") {
			t.Fatalf("heading line not on heading edge: %q", plain)
		}
		if lipgloss.Width(plain) > 82-SpaceRightGutter {
			t.Fatalf("line %d eats right gutter: %q", i, plain)
		}
	}
	if strings.Contains(joined, "\n\n\n") {
		t.Fatalf("double-blank rhythm in live centre:\n%q", joined)
	}
	// Same component in the inspector: indent 1 inside the box.
	st := lane1State()
	insp := shellInspectorLines(st, SolveShellLayout(150, 44))
	if len(insp) == 0 || !strings.HasPrefix(stripANSI(insp[0]), " ") ||
		strings.HasPrefix(stripANSI(insp[0]), "  ") {
		t.Fatalf("inspector markdown left edge wrong: %q", insp)
	}
}

func TestLaneDLiveFlowNodesClickableAndKeyboard(t *testing.T) {
	writeLive86Registry(t, false)
	m := NewLiveModel(fixtureDir(t), nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 150, Height: 44})
	m = updated.(LiveModel)
	m.navFlow()
	g := m.liveGeom()
	_, _, lines := m.flowCenter(g, 40)
	// Section rhythm + heading edge on every drawn line.
	for i, ln := range lines {
		if ln != "" && !strings.HasPrefix(ln, "   ") {
			t.Fatalf("flow line %d touches border: %q", i, ln)
		}
	}
	if strings.Contains(strings.Join(lines, "\n"), "\n\n\n") {
		t.Fatal("flow double-blank rhythm")
	}
	// Click the hunt node row -> phase dialog opens.
	top := m.secTop["flow"]
	clickY := -1
	for i, phase := range m.secIdx["flow"] {
		if phase == 4 {
			clickY = top + i
			break
		}
	}
	if clickY < 0 {
		t.Fatalf("hunt row not in secIdx %v", m.secIdx["flow"])
	}
	m.clickCenter(clickY)
	if m.flowSel != 4 || m.dialogs.Len() != 1 {
		t.Fatalf("click hunt flow row: sel=%d dialogs=%d", m.flowSel, m.dialogs.Len())
	}
	// Keyboard: up/down moves node selection, enter opens it.
	m2 := NewLiveModel(fixtureDir(t), nil)
	m2.navFlow()
	m2.flowSel = 4
	m2.moveSelection(1)
	if m2.flowSel != 5 {
		t.Fatalf("flow down sel=%d want 5", m2.flowSel)
	}
	m2.activateFocused()
	if m2.dialogs.Len() != 1 {
		t.Fatalf("flow enter dialogs=%d want 1", m2.dialogs.Len())
	}
	// Selected node is marked in the drawn lines.
	m2.flowSel = 5
	found := false
	for _, ln := range m2.flowLines() {
		if strings.HasPrefix(ln, "▸ ") && strings.Contains(ln, "validate") {
			found = true
		}
	}
	if !found {
		t.Fatal("selected flow node not marked")
	}
}
