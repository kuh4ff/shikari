package watchdog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/checkpoint"
	"shikari/core/events"
)

// TestPayloadsStepCannotHangSilently is the most important
// Resilience test (DESIGN.md §6.1): a payloads step that never
// makes progress — a gate that never answers, a subprocess that
// never returns — must be timed out by the watchdog, recorded
// as `skipped: watchdog-timeout`, and the hunt must continue to
// the next step (validate). This is the 2026-11-29 stuck hunt
// (1.5 h silent, 0 probes) made impossible.
func TestPayloadsStepCannotHangSilently(t *testing.T) {
	dir := t.TempDir()
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	defer func() {
		events.SetCurrent(nil)
		_ = em.Close()
	}()

	// The stuck step: blocks forever, never calls Beat (the
	// 2026-11-29 payloads step sent zero probes for 1.5 h).
	never := make(chan struct{})
	start := time.Now()
	err = RunStep("hunt", "payloads",
		Options{Timeout: 200 * time.Millisecond, HeartbeatInterval: 50 * time.Millisecond},
		ckpt, dir,
		func(s *Step) error { <-never; return nil })
	elapsed := time.Since(start)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("stuck payloads step must return ErrTimeout, got %v", err)
	}
	// The watchdog must fire near its deadline — not after
	// anything like the 1.5 h silent hang. (Generous upper
	// bound: a loaded CI runner, not a hang.)
	if elapsed > 30*time.Second {
		t.Fatalf("watchdog fired after %s, far past its 200ms deadline", elapsed)
	}

	// Checkpoint: `skipped: watchdog-timeout`.
	found := false
	for _, ev := range ckpt.Events() {
		if ev.Step == "hunt" && ev.Item == "payloads" && ev.Status == "skipped" &&
			strings.Contains(ev.Detail, "watchdog-timeout") {
			found = true
		}
	}
	if !found {
		t.Fatalf("checkpoint must record hunt/payloads skipped: watchdog-timeout, got %+v", ckpt.Events())
	}

	// stuck.json: the diagnosis evidence.
	raw, err := os.ReadFile(filepath.Join(dir, "stuck.json"))
	if err != nil {
		t.Fatalf("stuck.json must be written when the watchdog fires: %v", err)
	}
	var stuck StuckInfo
	if err := json.Unmarshal(raw, &stuck); err != nil {
		t.Fatalf("stuck.json must be valid JSON: %v", err)
	}
	if stuck.Step != "hunt" || stuck.Item != "payloads" {
		t.Fatalf("stuck.json must name hunt/payloads, got %+v", stuck)
	}
	if stuck.TimeoutSec <= 0 || stuck.ElapsedSec <= 0 {
		t.Fatalf("stuck.json must carry elapsed/timeout seconds, got %+v", stuck)
	}

	// Heartbeats: at least one step_heartbeat while stuck.
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	heartbeats := 0
	for _, ev := range evs {
		if ev.Type == events.TypeStepHeartbeat && ev.Step == "hunt" && ev.Item == "payloads" {
			heartbeats++
		}
	}
	if heartbeats == 0 {
		t.Fatalf("a stuck step must emit at least one step_heartbeat event, got %d events total", len(evs))
	}

	// The hunt continues: the next step (validate) runs to
	// completion after the timeout.
	validateRan := false
	err = RunStep("validate", "replay",
		Options{Timeout: 5 * time.Second, HeartbeatInterval: 50 * time.Millisecond},
		ckpt, dir,
		func(s *Step) error { validateRan = true; return nil })
	if err != nil {
		t.Fatalf("validate step after a watchdog timeout must run, got %v", err)
	}
	if !validateRan {
		t.Fatal("validate step must have run after the payloads timeout")
	}
}

// TestWatchdogHeartbeatProgress records Beat values in the
// heartbeat events: the dashboard can show the last probe time
// and the sub-step instead of guessing.
func TestWatchdogHeartbeatProgress(t *testing.T) {
	dir := t.TempDir()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	defer func() {
		events.SetCurrent(nil)
		_ = em.Close()
	}()

	err = RunStep("hunt", "sqli-deep",
		Options{Timeout: 5 * time.Second, HeartbeatInterval: 20 * time.Millisecond},
		nil, dir,
		func(s *Step) error {
			s.Beat("probing point 3/12", 42)
			time.Sleep(60 * time.Millisecond)
			return nil
		})
	if err != nil {
		t.Fatalf("a completing step must not time out: %v", err)
	}
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	saw := false
	for _, ev := range evs {
		if ev.Type == events.TypeStepHeartbeat && ev.Probes == 42 &&
			strings.Contains(ev.Detail, "probing point 3/12") {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("a heartbeat must carry the Beat progress (42 probes, sub-step), got %d events", len(evs))
	}
}

// TestWatchdogNoDeadlineRunsToCompletion: a zero Timeout
// disables the deadline (heartbeat still runs) — a caller
// that forgets a timeout never arms a kill by accident.
func TestWatchdogNoDeadlineRunsToCompletion(t *testing.T) {
	done := make(chan struct{})
	err := RunStep("hunt", "discover",
		Options{Timeout: 0, HeartbeatInterval: 10 * time.Millisecond},
		nil, t.TempDir(),
		func(s *Step) error {
			time.Sleep(30 * time.Millisecond)
			close(done)
			return nil
		})
	if err != nil {
		t.Fatalf("a step with no deadline must run to completion: %v", err)
	}
	select {
	case <-done:
	default:
		t.Fatal("the step's work must have run")
	}
}

// TestWatchdogTimedOutStepSkipsLateDone: work that finishes
// after the deadline must see TimedOut() true, so a final
// checkpoint Done cannot contradict the watchdog skip.
func TestWatchdogTimedOutStepSkipsLateDone(t *testing.T) {
	dir := t.TempDir()
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	observed := make(chan bool, 1)
	release := make(chan struct{})
	err = RunStep("hunt", "payloads",
		Options{Timeout: 50 * time.Millisecond, HeartbeatInterval: 20 * time.Millisecond},
		ckpt, dir,
		func(s *Step) error {
			<-release
			observed <- s.TimedOut()
			return nil
		})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("must time out, got %v", err)
	}
	close(release)
	select {
	case saw := <-observed:
		if !saw {
			t.Fatal("work finishing after the deadline must see TimedOut() true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("abandoned work must observe TimedOut() after the deadline")
	}
}
