package external

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Lane C fixture: a real hung subprocess (sleep, no output,
// no CPU) through the external watched choke must die named
// stalled/timeout with partial harvest, not burn the soft
// bound as a fake-healthy run. A slow writer must earn
// extension past soft and finish with full output.
func shCmd(ctx context.Context, script string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return boundToolCmd(exec.CommandContext(ctx, "cmd", "/c", script))
	}
	return boundToolCmd(exec.CommandContext(ctx, "sh", "-c", script))
}

func TestWatchedHungSubprocessStallKillLaneC(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sleep fixture")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := shCmd(ctx, "echo partial-line; sleep 30")
	start := time.Now()
	// soft 5s would burn 5s flat; normal 100ms + window
	// 200ms via profile is not exposed here, so use soft
	// 600ms: silent-at-soft timeout kill, partial kept.
	res := runWatchedCmd(ctx, cancel, cmd, "generictool",
		[]string{"generictool"}, 600*time.Millisecond, 0, nil)
	if !res.TimedOut() {
		t.Fatalf("hung subprocess not watch-killed: %+v err=%v", res.Verdict, res.Err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("kill took %s, want bounded near soft/hard", time.Since(start))
	}
	if !strings.Contains(string(res.Out), "partial-line") {
		t.Fatalf("partial harvest lost: %q", res.Out)
	}
}

func TestWatchedSlowWriterExtensionLaneC(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix fixture")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Writes every 100ms for ~800ms; soft 400ms flat would
	// cut it, progress extension (hard 600ms... use soft
	// 600ms hard 900ms) must let it finish.
	script := "i=0; while [ $i -lt 8 ]; do echo line$i; i=$((i+1)); sleep 0.1; done"
	cmd := shCmd(ctx, script)
	res := runWatchedCmd(ctx, cancel, cmd, "generictool",
		[]string{"generictool"}, 600*time.Millisecond, 0, nil)
	if res.TimedOut() {
		t.Fatalf("healthy slow writer killed: %+v out=%q", res.Verdict, res.Out)
	}
	if !strings.Contains(string(res.Out), "line7") {
		t.Fatalf("full output not harvested: %q", res.Out)
	}
	if !res.Verdict.Extended {
		t.Fatalf("extension not recorded: %+v", res.Verdict)
	}
}
