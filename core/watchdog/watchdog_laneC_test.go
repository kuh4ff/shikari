package watchdog

import (
	"errors"
	"testing"
	"time"

	"shikari/core/events"
)

// Lane C: soft timeout + HardCap — a progressing step earns
// extension past soft; a silent step dies at soft.
func TestSoftExtensionOnProgressLaneC(t *testing.T) {
	dir := laneDSetup(t)
	err := RunStep("hunt", "deep", Options{
		Timeout: 200 * time.Millisecond, HardCap: 600 * time.Millisecond,
		HeartbeatInterval: 20 * time.Millisecond, StallTimeout: -1,
	}, nil, dir, func(s *Step) error {
		deadline := time.Now().Add(320 * time.Millisecond)
		for time.Now().Before(deadline) {
			events.NoteProgress() // measured progress stand-in
			time.Sleep(30 * time.Millisecond)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("progressing step killed at soft: %v", err)
	}
}

func TestSilentDiesAtSoftLaneC(t *testing.T) {
	dir := laneDSetup(t)
	start := time.Now()
	err := RunStep("hunt", "deep", Options{
		Timeout: 200 * time.Millisecond, HardCap: 5 * time.Second,
		HeartbeatInterval: 20 * time.Millisecond, StallTimeout: -1,
		JoinTimeout: 50 * time.Millisecond,
	}, nil, dir, func(s *Step) error {
		time.Sleep(2 * time.Second) // silent, ignores ctx
		return nil
	})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err=%v want ErrTimeout", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("silent step extended: %s", time.Since(start))
	}
	// Orphan record: work ignored cancellation past join.
	orphans := laneDEvents(t, dir, events.TypeOrphanGoroutine)
	if len(orphans) != 1 {
		t.Fatalf("orphan rows=%d want 1", len(orphans))
	}
}

// Beat(name,0) is a label, not progress; Beat with a grown
// probe count is.
func TestBeatZeroNotProgressLaneC(t *testing.T) {
	events.ResetProgress()
	s := &Step{}
	s.Beat("arjun", 0)
	if !events.ProgressSnapshot().LastProgress.IsZero() {
		t.Fatal("Beat(name,0) noted progress (fake heartbeat)")
	}
	s.Beat("arjun", 5)
	if events.ProgressSnapshot().LastProgress.IsZero() {
		t.Fatal("Beat with grown probes must note progress")
	}
	before := events.ProgressSnapshot().LastProgress
	time.Sleep(2 * time.Millisecond)
	s.Beat("payload-probe", 0)
	if !events.ProgressSnapshot().LastProgress.Equal(before) {
		t.Fatal("Beat(name,0) after progress noted progress again")
	}
}
