package watchdog

import (
	"errors"
	"strings"
	"testing"
	"time"

	"shikari/core/checkpoint"
)

// TestRunStepPanicRecoveredLaneB is the silent-exit P0
// regression (24 Dec 2026): the 0.159 pipeline died inside
// xpath-deep with exit code 1, no error line, no validate, no
// report bundle and a stale .running marker. RunStep ran work
// on a bare goroutine with no recover, so any panic in a deep
// runner (or the payloads step) killed the whole process and
// no caller could degrade-and-continue. A panicking step must
// return a named ErrPanic, record `skipped: watchdog-panic` in
// the checkpoint, and leave the process alive for the next
// step.
func TestRunStepPanicRecoveredLaneB(t *testing.T) {
	dir := t.TempDir()
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = RunStep("hunt", "xpath-deep",
		Options{Timeout: 10 * time.Second, HeartbeatInterval: 50 * time.Millisecond},
		ckpt, dir,
		func(s *Step) error { panic("xpath boom") })
	if !errors.Is(err, ErrPanic) {
		t.Fatalf("panicking step must return ErrPanic, got %v", err)
	}
	if !strings.Contains(err.Error(), "xpath boom") || !strings.Contains(err.Error(), "xpath-deep") {
		t.Fatalf("panic error must name step and value, got %v", err)
	}
	found := false
	for _, ev := range ckpt.Events() {
		if ev.Step == "hunt" && ev.Item == "xpath-deep" && ev.Status == "skipped" &&
			strings.Contains(ev.Detail, "watchdog-panic") {
			found = true
		}
	}
	if !found {
		t.Fatalf("checkpoint must record skipped: watchdog-panic, events=%+v", ckpt.Events())
	}
	// The next step still runs: the process survived the panic.
	ran := false
	if err := RunStep("hunt", "hpp-deep",
		Options{Timeout: 10 * time.Second, HeartbeatInterval: 50 * time.Millisecond},
		ckpt, dir,
		func(s *Step) error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("step after panic must run clean, ran=%v err=%v", ran, err)
	}
}
