package tui

// NEXT212: frame 50 triage + frame 26 partial ka
// silent-state audit. 50 ka feed BuildLaneAData kabhi set
// hi nahi karta tha — run loaded + counts asal [OK] row par
// bhi pill/hub hamesha BLOCKED "no candidates yet" tha, aur
// counts-only reduced capability (no severity strip, no
// unread/mark-read, no mark action) kahin DEGRADED named
// nahi thi. 26 ka production source sirf stored sessions
// hai, par stored done/running rows [OK] + header [OK] ho
// sakte the aur plain rows parallel driver / closing-tab
// daava karte the jabki peeche koi live tab nahi, engine
// sequential hai (partial). Presence capability nahi hai;
// stored presence live tab bhi nahi hai.

import (
	"strings"
	"testing"
)

func next212TriageData(cand, conf, rej int) Lane2Data {
	base := ""
	la := BuildLaneAData(base, []SessionEntry{{
		ID: "r1", Dir: "", Target: "example.com",
		Candidates: cand, Confirmed: conf, Rejected: rej, Endpoints: 40,
	}}, nil, false, false, "")
	return Lane2Data{LaneA: la, Target: "example.com"}
}

func next212HubRow(t *testing.T, data Lane2Data, title string) string {
	t.Helper()
	hub := LaneAState(data, 0, 0, 0, "")
	for _, row := range hub.Rows {
		if strings.Contains(row, title) {
			if len([]rune(row)) > 180 {
				t.Errorf("hub row lamba: %q", row)
			}
			return row
		}
	}
	t.Fatalf("hub row gayab %q: %q", title, hub.Rows)
	return ""
}

func TestNext212TriagePillHubCountsOnlyDegraded(t *testing.T) {
	data := next212TriageData(5, 1, 2)
	st := LaneAState(data, 50, 0, 0, "")
	pills := strings.Join(st.Pills, " ")
	if strings.Contains(pills, "BLOCKED feed") || strings.Contains(pills, "feed live") ||
		!strings.Contains(pills, "feed degraded") {
		t.Errorf("loaded triage pill sach nahi (counts asal, counts-only): %q rows=%q", st.Pills, st.Rows)
	}
	if len(st.Rows) == 0 || !strings.HasPrefix(st.Rows[0], "[OK] latest run r1: candidates 5") {
		t.Errorf("loaded triage counts row gayab/badla: %q", st.Rows)
	}
	row := next212HubRow(t, data, "Triage workflow")
	if !strings.HasPrefix(row, "[DEGRADED]") || !strings.Contains(row, "counts only") ||
		strings.Contains(row, "no candidates yet") || strings.Contains(row, "feed live") {
		t.Errorf("loaded triage hub row sach nahi: %q", row)
	}
	// Zero counts bhi asal loaded state hai, BLOCKED nahi.
	zero := LaneAState(next212TriageData(0, 0, 0), 50, 0, 0, "")
	if !strings.Contains(strings.Join(zero.Pills, " "), "feed degraded") {
		t.Errorf("zero-count loaded triage pill degraded nahi: %q", zero.Pills)
	}
	// Invalid counts: degraded, invalid pehle named.
	bad := next212TriageData(-1, 0, 0)
	badPills := strings.Join(LaneAState(bad, 50, 0, 0, "").Pills, " ")
	if !strings.Contains(badPills, "feed degraded") {
		t.Errorf("invalid-count triage pill degraded nahi: %q", badPills)
	}
	if row := next212HubRow(t, bad, "Triage workflow"); !strings.Contains(row, "invalid") {
		t.Errorf("invalid-count hub row invalid named nahi: %q", row)
	}
	// No run / unknown identity BLOCKED hi rahe.
	for name, d := range map[string]Lane2Data{
		"no run":  {},
		"unknown": {LaneA: LaneAData{SessionsStored: 2, RunID: "unknown"}},
	} {
		p := strings.Join(LaneAState(d, 50, 0, 0, "").Pills, " ")
		if !strings.Contains(p, "BLOCKED feed") {
			t.Errorf("%s triage pill BLOCKED nahi: %q", name, p)
		}
	}
	def, ok := LaneADef(50)
	if !ok || !strings.Contains(def.MD, "DEGRADED") {
		t.Errorf("def 50 MD me counts-only DEGRADED named nahi: %q", def.MD)
	}
}

func TestNext212StoredTargetsNeverGreen(t *testing.T) {
	in := TargetRowsFromSessions([]SessionEntry{
		{ID: "s1", Target: "a.example.test", Status: "done", Candidates: 2, Confirmed: 1},
		{ID: "s2", Target: "b.example.test", Status: "running", Candidates: 4, Confirmed: 0},
	})
	st := MultiTargetState(in, 0)
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "[OK]") {
		t.Errorf("stored rows green render hue:\n%s", joined)
	}
	if !strings.HasPrefix(st.Rows[0], "[DEGRADED] 2 target tab(s) from stored sessions") {
		t.Errorf("stored header DEGRADED nahi:\n%s", joined)
	}
	for _, want := range []string{
		"[DEGRADED] a.example.test (done)",
		"[DEGRADED] b.example.test (running)",
		"stored session only",
		"frame 26 partial",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("stored targets me %q gayab:\n%s", want, joined)
		}
	}
	// Parallel/closing daava stored rows par plain nahi chalega.
	for _, banned := range []string{
		"parallel driver: one goroutine per tab",
		"other tabs keep running",
	} {
		if strings.Contains(joined, banned) {
			t.Errorf("stored rows par jhootha daava %q:\n%s", banned, joined)
		}
	}
	if !strings.Contains(st.InspectorMD, "partial") || !strings.Contains(st.InspectorMD, "sequential") {
		t.Errorf("targets inspector partial/sequential named nahi: %q", st.InspectorMD)
	}
	// Khali haalat me bhi inspector sach bole.
	empty := MultiTargetState(MultiTargetInput{}, 0)
	if !strings.Contains(empty.InspectorMD, "partial") {
		t.Errorf("khali targets inspector partial named nahi: %q", empty.InspectorMD)
	}
	// Open tabs ka purana sach waisa hi: running+done [OK],
	// par parallel row ab bhi partial named DEGRADED.
	open := MultiTargetState(MultiTargetInput{Source: "open tabs", Rows: []TargetTabRow{
		{TabID: "tab-a", Target: "a.example.test", State: "running"},
		{TabID: "tab-b", Target: "b.example.test", State: "done"},
	}}, 0)
	oj := strings.Join(open.Rows, "\n")
	if !strings.HasPrefix(open.Rows[0], "[OK] 2 target tab(s)") {
		t.Errorf("open tabs header OK gaya:\n%s", oj)
	}
	if !strings.Contains(oj, "[DEGRADED] parallel driver") || !strings.Contains(oj, "sequential") {
		t.Errorf("open tabs parallel row partial named nahi:\n%s", oj)
	}
}
