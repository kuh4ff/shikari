package tui

// NEXT206: frame 12/19/43 me summary/static-registry
// presence hi [OK] "feed live" tha (pill + hub row + live
// count), jabki andar ki rows khud kehti hain: 12 live
// doctor shell me run nahi hota (pehli row DEGRADED),
// 19 koi preset applied nahi (saari rows DEGRADED
// "not applied"), 43 Luna no-key BLOCKED / probe OFF ya
// unprobed DEGRADED. Def BlockedWhen khud kehta hai:
// 12 "live doctor probe not run here", 19 "preset not
// applied to a target yet", 43 "Luna OFF or unprobed" —
// registry/summary presence capability nahi hai.

import (
	"strings"
	"testing"
)

func TestNext206SummaryFeedsDegradedNamed(t *testing.T) {
	off := false
	cases := []struct {
		num  int
		data Lane2Data
		want string
	}{
		{12, Lane2Data{}, "live doctor"},
		{19, Lane2Data{}, "not applied"},
		{43, Lane2Data{}, "no API key"},
		{43, Lane2Data{Luna: LunaInput{KeySet: true}}, "not probed"},
		{43, Lane2Data{Luna: LunaInput{KeySet: true, ProbeOn: &off}}, "probe OFF"},
	}
	for _, c := range cases {
		st := LaneAState(c.data, c.num, 0, 0, "")
		pills := strings.Join(st.Pills, " ")
		if strings.Contains(pills, "feed live") ||
			!strings.Contains(pills, "feed degraded") {
			t.Errorf("frame %d pill sach nahi: %q", c.num, st.Pills)
		}
		hub := LaneAState(c.data, 0, 0, 0, "")
		def, _ := LaneADef(c.num)
		found := false
		for _, row := range hub.Rows {
			if strings.Contains(row, def.Title) {
				found = true
				if !strings.HasPrefix(row, "[DEGRADED]") ||
					!strings.Contains(row, c.want) ||
					strings.Contains(row, "feed live") {
					t.Errorf("frame %d hub row sach nahi: %q", c.num, row)
				}
				if len([]rune(row)) > 180 {
					t.Errorf("frame %d hub row lamba: %q", c.num, row)
				}
			}
		}
		if !found {
			t.Errorf("frame %d hub row gayab: %q", c.num, hub.Rows)
		}
	}
}

func TestNext206LunaProbeOnStaysOK(t *testing.T) {
	// Luna probe ON: asal OK, jhoothi DEGRADED nahi.
	on := true
	data := Lane2Data{Luna: LunaInput{KeySet: true, ProbeOn: &on}}
	st := LaneAState(data, 43, 0, 0, "")
	if !strings.Contains(strings.Join(st.Pills, " "), "feed live") {
		t.Errorf("Luna probe ON par pill feed live gayab: %q", st.Pills)
	}
	hub := LaneAState(data, 0, 0, 0, "")
	def, _ := LaneADef(43)
	for _, row := range hub.Rows {
		if strings.Contains(row, def.Title) &&
			!strings.Contains(row, "[OK]") {
			t.Errorf("Luna probe ON par hub row OK nahi: %q", row)
		}
	}
}

func TestNext206FrameDefsNameDegradedSummary(t *testing.T) {
	for _, num := range []int{12, 19, 43} {
		def, ok := LaneADef(num)
		if !ok {
			t.Fatalf("frame %d def gayab", num)
		}
		all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
		if !strings.Contains(all, "DEGRADED") {
			t.Errorf("def %d me summary DEGRADED named nahi: %q", num, all)
		}
	}
}
