package tui

// NEXT210: frame 37/48/53 file-feed presence hi [OK]
// "feed live" tha (pill + hub row + live count), jabki
// BuildLaneAData ki lines khud reduced capability kehti
// hain — 37 "budget total not read in shell" hamesha,
// 48 "waterfall timing not in candidate record" hamesha,
// 53 "SHA256SUMS absent in listing" jab sums nahi. Line
// presence capability nahi hai.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func next210Data(t *testing.T, withSums bool) Lane2Data {
	t.Helper()
	base := t.TempDir()
	run := t.TempDir()
	if err := os.WriteFile(filepath.Join(run, "events.jsonl"),
		[]byte("{\"ts\":\"2026-12-30T21:00:00+05:30\",\"type\":\"request_sent\",\"method\":\"GET\",\"url\":\"https://example.com/\",\"status\":200}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "candidates.json"),
		[]byte("[{\"id\":\"c1\",\"title\":\"x\",\"method\":\"GET\",\"url\":\"https://example.com/a\"}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := filepath.Join(run, "report")
	if err := os.MkdirAll(rep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rep, "report.md"), []byte("# r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if withSums {
		if err := os.WriteFile(filepath.Join(rep, "SHA256SUMS"), []byte("abc  report.md\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	la := BuildLaneAData(base, []SessionEntry{{ID: "r1", Dir: run, Target: "example.com"}}, nil, false, false, "")
	for _, num := range []int{37, 48, 53} {
		if f := la.Feeds[num]; !f.Present || len(f.Lines) == 0 {
			t.Fatalf("frame %d asal feed gayab: %+v", num, la.Feeds)
		}
	}
	return Lane2Data{LaneA: la}
}

func next210AssertDegraded(t *testing.T, data Lane2Data, num int, want string) {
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

func TestNext210FileFeedsDegradedNamed(t *testing.T) {
	data := next210Data(t, false)
	next210AssertDegraded(t, data, 37, "budget total/limit not read in shell")
	next210AssertDegraded(t, data, 48, "waterfall timing not in candidate record")
	next210AssertDegraded(t, data, 53, "SHA256SUMS absent")

	// SHA256SUMS present par 53 feed live rehta hai;
	// 37/48 tab bhi degraded (limit/timing phir bhi nahi).
	withSums := next210Data(t, true)
	st := LaneAState(withSums, 53, 0, 0, "")
	if !strings.Contains(strings.Join(st.Pills, " "), "feed live") {
		t.Errorf("sums-present 53 pill live nahi: %q", st.Pills)
	}
	next210AssertDegraded(t, withSums, 37, "budget total/limit not read in shell")

	// Feed absent (no run) BLOCKED rehta hai, degraded nahi.
	empty := LaneAState(Lane2Data{}, 37, 0, 0, "")
	if !strings.Contains(strings.Join(empty.Pills, " "), "BLOCKED feed") {
		t.Errorf("khali 37 pill BLOCKED nahi: %q", empty.Pills)
	}
}

func TestNext210FrameDefsNameDegradedFileFeed(t *testing.T) {
	for _, num := range []int{37, 48, 53} {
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
