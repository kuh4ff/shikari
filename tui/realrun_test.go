package tui

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestLiveModelRealDir renders the live + results screens over a
// REAL run directory (plan/81 headless proof). It runs only when
// SHIKARI_REALRUN_DIR names a directory: the LiveModel and the
// DashboardModel read that dir's real checkpoints, candidates,
// findings, payload-stats.json and correlation.txt and render
// their exact View() frames. SHIKARI_FRAMES_OUT names the file
// the frames are appended to. Without the env var the test
// skips — it is a verification harness, not a fixture test.
func TestLiveModelRealDir(t *testing.T) {
	dir := os.Getenv("SHIKARI_REALRUN_DIR")
	if dir == "" {
		t.Skip("SHIKARI_REALRUN_DIR unset — real-dir frame capture runs only on demand")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("real run dir %s: %v", dir, err)
	}
	var b strings.Builder
	sum := LoadSummary(dir)
	fmt.Fprintf(&b, "\n===== REAL RUN DIR: %s =====\n", dir)
	fmt.Fprintf(&b, "target: %s | scanned=%v endpoints=%d candidates=%d confirmed=%d rejected=%d checkpoints=%d\n",
		sum.Target, sum.Scanned, sum.Endpoints, sum.Candidates, sum.Confirmed, sum.Rejected, len(sum.Checkpoints))
	live := NewLiveModel(dir, nil)
	updated, _ := live.Update(pollMsg{})
	live = updated.(LiveModel)
	fmt.Fprintf(&b, "\n===== FRAME: live screen over the real run =====\n%s\n", live.View().Content)
	dm := NewDashboardModel(dir)
	fmt.Fprintf(&b, "\n===== FRAME: results screen over the real run =====\n%s\n", dm.View().Content)
	// The live screen must show SOMETHING real: phases and counts.
	if got := live.View().Content; !strings.Contains(got, "SHIKARI — target:") {
		t.Fatalf("live frame over real dir must render:\n%s", got)
	}
	if out := os.Getenv("SHIKARI_FRAMES_OUT"); out != "" {
		f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatalf("cannot append frames to %s: %v", out, err)
		}
		defer f.Close()
		if _, err := f.WriteString(b.String()); err != nil {
			t.Fatalf("cannot write frames: %v", err)
		}
		t.Logf("real-dir frames appended to %s", out)
	} else {
		t.Logf("real-dir frames (no SHIKARI_FRAMES_OUT, not saved):\n%s", b.String())
	}
}
