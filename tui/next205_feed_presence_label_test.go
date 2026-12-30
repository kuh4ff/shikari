package tui

// NEXT205: frame 14/15/16 me feed presence hi [OK]
// "feed live" tha (header + pill + hub row + live count),
// jabki BuildLaneAData frame 14 feed hamesha set karta hai
// (network update check shell me run hi nahi hota), frame
// 15 backup file na mile par config-dir listing ko feed
// bana deta hai ("no ship backup file found") aur frame 16
// offline dir khaali ho to latest report bundle ko feed
// bana deta hai. Def BlockedWhen khud kehta hai: 14 "no
// update check run here", 15 "no backup file found", 16
// "no offline bundle found" — presence capability nahi hai.

import (
	"strings"
	"testing"
)

func next205FeedData(num int, source string, lines ...string) Lane2Data {
	return Lane2Data{LaneA: LaneAData{Feeds: map[int]LaneAFeed{
		num: {Present: true, Source: source, Lines: lines},
	}}}
}

func TestNext205PresenceOnlyFeedsDegradedNamed(t *testing.T) {
	cases := []struct {
		num    int
		source string
		lines  []string
		want   string
	}{
		{14, "executable dir",
			[]string{"executable /x/shikari (network update check not run in shell)"},
			"update check not run"},
		{15, "config dir listing (names/sizes only)",
			[]string{"no ship backup file found; config dir:", "scope.yaml 10 bytes"},
			"no backup file"},
		{16, "latest report bundle (offline book source)",
			[]string{"report.md 10 bytes"},
			"no offline bundle"},
	}
	for _, c := range cases {
		data := next205FeedData(c.num, c.source, c.lines...)
		st := LaneAState(data, c.num, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, "[DEGRADED]") ||
			!strings.Contains(joined, c.want) {
			t.Errorf("frame %d presence-only feed DEGRADED named nahi: %q", c.num, st.Rows)
		}
		if strings.Contains(joined, "[OK]") && strings.Contains(joined, "feed live") {
			t.Errorf("frame %d par jhootha [OK] feed live: %q", c.num, st.Rows)
		}
		pills := strings.Join(st.Pills, " ")
		if strings.Contains(pills, "feed live") ||
			!strings.Contains(pills, "feed degraded") {
			t.Errorf("frame %d pill sach nahi: %q", c.num, st.Pills)
		}
		for _, row := range st.Rows {
			if len([]rune(row)) > 180 {
				t.Errorf("frame %d lamba row: %q", c.num, row)
			}
		}
		// Hub row bhi wahi sach: DEGRADED, live count me nahi.
		hub := LaneAState(data, 0, 0, 0, "")
		hubJoined := strings.Join(hub.Rows, "\n")
		def, _ := LaneADef(c.num)
		if !strings.Contains(hubJoined, "[DEGRADED]") ||
			strings.Contains(hubJoined, def.Title+" - dedicated screen, feed live") {
			t.Errorf("frame %d hub row sach nahi: %q", c.num, hub.Rows)
		}
	}
}

func TestNext205RealBackupOfflineFeedsStayOK(t *testing.T) {
	// Asal backup file / offline dir feed: OK waisa hi,
	// jhoothi DEGRADED row nahi.
	for _, c := range []struct {
		num    int
		source string
	}{
		{15, "executable dir backups"},
		{16, "offline dir"},
	} {
		data := next205FeedData(c.num, c.source, "file 10 bytes")
		st := LaneAState(data, c.num, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, "[OK]") ||
			!strings.Contains(joined, "feed live") ||
			strings.Contains(strings.Join(st.Pills, " "), "feed degraded") {
			t.Errorf("frame %d asal feed par OK gayab: rows %q pills %q", c.num, st.Rows, st.Pills)
		}
	}
	// Feed bilkul absent: BLOCKED waisa hi.
	st := LaneAState(Lane2Data{}, 15, 0, 0, "")
	if !strings.Contains(strings.Join(st.Rows, "\n"), "[BLOCKED]") ||
		!strings.Contains(strings.Join(st.Pills, " "), "BLOCKED feed") {
		t.Errorf("absent backup feed BLOCKED nahi: rows %q pills %q", st.Rows, st.Pills)
	}
}

func TestNext205FrameDefsNameDegradedPresence(t *testing.T) {
	for _, num := range []int{14, 15, 16} {
		def, ok := LaneADef(num)
		if !ok {
			t.Fatalf("frame %d def gayab", num)
		}
		all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
		if !strings.Contains(all, "DEGRADED") {
			t.Errorf("def %d me presence-only DEGRADED named nahi: %q", num, all)
		}
	}
}
