package tui

// NEXT188 TUI audit: frame 43 (ai-plan) ka 1 static plain row
// "queue/reject is per step; policy rejects unsafe steps;
// advisory only, never a verdict" aadha sach tha. Per-step
// user queue/reject action kahin wired nahi — frame koi step
// dikhata hi nahi, enter sirf nav.luna (Luna setup) hai.
// Compiler per-proposal accept/reject asal hai lekin core/ai
// CompileProposals/CompileDecisions me (unknown hunter,
// out-of-inventory, duplicate, malformed -> ai-queue.json);
// core/luna Compile ka package ke bahar koi caller nahi.
// Adjacent row "AI plan queue empty because Luna is not ON"
// jhootha tha: AI OFF par bhi rule-engine proposals se wahi
// queue banta hai aur snapshot ai-queue.json padhta hi nahi.
// Snapshot ProbeOn kabhi set nahi karta, isliye def Feed ka
// "probe state" bhi aadha tha. Advisory/never-verdict sach
// hai (PlanQueue me severity/confirmed field hi nahi).

import (
	"strings"
	"testing"
)

func next188LunaData(keySet bool, probe *bool) Lane2Data {
	return Lane2Data{Luna: LunaInput{KeySet: keySet, ProbeOn: probe}}
}

func TestNext188AIPlanPlainRowBoundToState(t *testing.T) {
	on, off := true, false
	for _, c := range []struct {
		name      string
		data      Lane2Data
		wantFirst string
	}{
		{"no key", next188LunaData(false, nil), "[BLOCKED] Luna no API key set"},
		{"key unprobed", next188LunaData(true, nil), "[DEGRADED] Luna not probed yet"},
		{"probe off", next188LunaData(true, &off), "[DEGRADED] Luna probe OFF"},
		{"probe on", next188LunaData(true, &on), "[OK] Luna probe ON"},
	} {
		st := LaneAState(c.data, 43, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, fake := range []string{
			"queue/reject is per step",
			"policy rejects unsafe steps",
			"AI plan queue empty because Luna is not ON",
			"plan queue is built in the live hunt",
		} {
			if strings.Contains(joined, fake) {
				t.Errorf("%s: purana daava %q bacha hai: %q", c.name, fake, st.Rows)
			}
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") {
				t.Errorf("%s: bina-label plain row bacha hai: %q", c.name, row)
			}
			if len([]rune(row)) > 180 {
				t.Errorf("%s: row 180-char cap se lamba: %q", c.name, row)
			}
		}
		if len(st.Rows) == 0 || !strings.HasPrefix(st.Rows[0], c.wantFirst) {
			t.Errorf("%s: pehli row %q se shuru nahi: %q", c.name, c.wantFirst, st.Rows)
		}
		for _, want := range []string{
			"no per-step queue/reject action here",
			"ai-queue.json",
			"unknown hunter",
			"advisory only, never a verdict",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: sach hissa %q gayab hai: %q", c.name, want, st.Rows)
			}
		}
		enterOK := false
		for _, b := range st.Buttons {
			if b.Key == "enter" && b.Action == "nav.luna" && b.Enabled {
				enterOK = true
			}
		}
		if !enterOK {
			t.Errorf("%s: enter Luna setup (nav.luna) enabled nahi: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext188AIPlanQueueStateHonest(t *testing.T) {
	on := true
	// Luna not ON: queue empty daava nahi — snapshot queue
	// padhta hi nahi, rule-engine items ho sakte hain.
	st := LaneAState(next188LunaData(true, nil), 43, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	for _, want := range []string{
		"no Luna plan steps here",
		"not read in this snapshot",
		"rule-engine items may exist",
		"deterministic engine still hunts",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("not-ON state me %q gayab hai: %q", want, st.Rows)
		}
	}
	// Probe ON: queue source/surface named, items execute
	// kuch nahi karte.
	st = LaneAState(next188LunaData(true, &on), 43, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	for _, want := range []string{
		"no queued step shown or auto-run here",
		"ai/correlate phase",
		"shikari plan",
		"items execute nothing",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("probe-ON state me %q gayab hai: %q", want, st.Rows)
		}
	}
}

func TestNext188AIPlanDefGuidanceInspectorHonest(t *testing.T) {
	def, ok := LaneADef(43)
	if !ok {
		t.Fatal("frame 43 def gayab hai")
	}
	for _, fake := range []string{
		"queue/reject plan steps",
		"policy rejects unsafe ones",
		"Luna setup/probe state",
	} {
		if strings.Contains(def.Next+def.MD+def.Feed, fake) {
			t.Errorf("def me purana daava %q bacha hai: %+v", fake, def)
		}
	}
	if !strings.Contains(def.Next, "no per-step queue/reject here") {
		t.Errorf("def Next sach nahi: %q", def.Next)
	}
	if !strings.Contains(def.MD, "not read here") ||
		!strings.Contains(def.MD, "no plan step auto-approves payloads") {
		t.Errorf("def MD sach nahi: %q", def.MD)
	}
	if !strings.Contains(def.Feed, "probe not recorded") {
		t.Errorf("def Feed sach nahi: %q", def.Feed)
	}
	st := LaneAState(next188LunaData(true, nil), 43, 1, 0, "")
	joined := strings.Join(st.Rows, "\n") + "\n" + st.InspectorMD
	for _, fake := range []string{"queue/reject plan steps", "policy rejects unsafe"} {
		if strings.Contains(joined, fake) {
			t.Errorf("guidance/inspector me purana daava %q bacha hai", fake)
		}
	}
}
