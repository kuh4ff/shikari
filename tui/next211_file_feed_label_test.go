package tui

// NEXT211: bache file-feed frames ka silent-state audit.
// 18 (scope.yaml lines) aur 33 (events tail) sach me live
// hain. Baaki me presence hi [OK] "feed live" tha jabki
// feed/def khud reduced capability kehte hain — 38 snapshot
// minute-buckets (last-60s live nahi), 41 start/done counts
// only (inputs/signals/control/FP nahi), 42 oast-naam file
// listing only (correlation nahi), 44 candidate rows only
// (send is screen se kabhi nahi), 20 target scope me named
// na ho, 51 key event na ho to plain tail "key events"
// naam se. Presence capability nahi hai.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func next211Data(t *testing.T, scopeHost string, keyEvent bool) Lane2Data {
	t.Helper()
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "config", "scope.yaml"),
		[]byte("target: "+scopeHost+"\nin_scope:\n  - "+scopeHost+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := t.TempDir()
	events := "{\"ts\":\"2026-12-30T21:00:00+05:30\",\"type\":\"request_sent\",\"method\":\"GET\",\"url\":\"https://example.com/\",\"status\":200}\n" +
		"{\"ts\":\"2026-12-30T21:00:10+05:30\",\"type\":\"hunter_start\",\"item\":\"xss\"}\n" +
		"{\"ts\":\"2026-12-30T21:00:20+05:30\",\"type\":\"hunter_done\",\"item\":\"xss\"}\n"
	if keyEvent {
		events += "{\"ts\":\"2026-12-30T21:01:00+05:30\",\"type\":\"finding\",\"item\":\"c1\"}\n"
	}
	if err := os.WriteFile(filepath.Join(run, "events.jsonl"), []byte(events), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "candidates.json"),
		[]byte("[{\"id\":\"c1\",\"title\":\"x\",\"method\":\"GET\",\"url\":\"https://example.com/a\"}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "oast-callbacks.json"), []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	la := BuildLaneAData(base, []SessionEntry{{ID: "r1", Dir: run, Target: "example.com"}}, nil, false, false, "")
	for _, num := range []int{18, 20, 33, 38, 41, 42, 44, 51} {
		if f := la.Feeds[num]; !f.Present || len(f.Lines) == 0 {
			t.Fatalf("frame %d asal feed gayab: %+v", num, la.Feeds)
		}
	}
	return Lane2Data{LaneA: la, Target: "example.com"}
}

func next211AssertDegraded(t *testing.T, data Lane2Data, num int, want string) {
	t.Helper()
	st := LaneAState(data, num, 0, 0, "")
	pills := strings.Join(st.Pills, " ")
	if strings.Contains(pills, "feed live") ||
		!strings.Contains(pills, "feed degraded") {
		t.Errorf("frame %d pill sach nahi: %q", num, st.Pills)
	}
	hub := LaneAState(data, 0, 0, 0, "")
	def, _ := LaneADef(num)
	found := false
	for _, row := range hub.Rows {
		if strings.Contains(row, def.Title) {
			found = true
			if !strings.HasPrefix(row, "[DEGRADED]") ||
				!strings.Contains(row, want) ||
				strings.Contains(row, "feed live") {
				t.Errorf("frame %d hub row sach nahi: %q", num, row)
			}
			if len([]rune(row)) > 180 {
				t.Errorf("frame %d hub row lamba: %q", num, row)
			}
		}
	}
	if !found {
		t.Errorf("frame %d hub row gayab: %q", num, hub.Rows)
	}
}

func next211AssertLive(t *testing.T, data Lane2Data, num int) {
	t.Helper()
	st := LaneAState(data, num, 0, 0, "")
	if !strings.Contains(strings.Join(st.Pills, " "), "feed live") {
		t.Errorf("frame %d pill live nahi: %q", num, st.Pills)
	}
}

func TestNext211FileFeedsDegradedNamed(t *testing.T) {
	// Target scope me named + key event asal: 18/20/33/51
	// live rehte hain, 38/41/42/44 phir bhi degraded.
	data := next211Data(t, "example.com", true)
	next211AssertLive(t, data, 18)
	next211AssertLive(t, data, 20)
	next211AssertLive(t, data, 33)
	next211AssertLive(t, data, 51)
	next211AssertDegraded(t, data, 38, "snapshot minute buckets only")
	next211AssertDegraded(t, data, 41, "hunter start/done counts only")
	next211AssertDegraded(t, data, 42, "oast artifact listing only")
	next211AssertDegraded(t, data, 44, "candidate rows only")

	// Target scope.yaml me named nahi: 20 degraded, 18
	// (scope file asal read) live rehta hai.
	other := next211Data(t, "other.example", true)
	next211AssertLive(t, other, 18)
	next211AssertDegraded(t, other, 20, "not in scope.yaml")

	// Key event ek bhi nahi: 51 plain tail hai, "key
	// events" naam jhootha — degraded; 33 tail live.
	noKey := next211Data(t, "example.com", false)
	next211AssertLive(t, noKey, 33)
	next211AssertDegraded(t, noKey, 51, "no key events")

	// Feed absent (no run) BLOCKED rehta hai, degraded nahi.
	empty := LaneAState(Lane2Data{}, 38, 0, 0, "")
	if !strings.Contains(strings.Join(empty.Pills, " "), "BLOCKED feed") {
		t.Errorf("khali 38 pill BLOCKED nahi: %q", empty.Pills)
	}
}

func TestNext211FrameDefsNameDegradedFileFeed(t *testing.T) {
	for _, num := range []int{20, 38, 41, 42, 44, 51} {
		def, ok := LaneADef(num)
		if !ok {
			t.Fatalf("frame %d def gayab", num)
		}
		all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
		if !strings.Contains(all, "DEGRADED") {
			t.Errorf("def %d me file-feed DEGRADED named nahi: %q", num, all)
		}
	}
}
