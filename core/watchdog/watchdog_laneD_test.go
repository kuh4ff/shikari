package watchdog

import (
	"errors"
	"strings"
	"testing"
	"time"

	"shikari/core/events"
)

func laneDSetup(t *testing.T) string {
	t.Helper()
	events.ResetProgress()
	dir := t.TempDir()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	t.Cleanup(func() {
		_ = em.Close()
		events.SetCurrent(nil)
		events.ResetProgress()
	})
	return dir
}

func laneDEvents(t *testing.T, dir, typ string) []events.Event {
	t.Helper()
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []events.Event
	for _, ev := range evs {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// B1: heartbeat truth - before any probe it may say "no probe
// yet"; after a payload_sent event (Beat never called, the live
// bug) it must report probes>0 and never say "no probe yet".
func TestHeartbeatTruthLaneD(t *testing.T) {
	dir := laneDSetup(t)
	err := RunStep("hunt", "payloads", Options{
		Timeout: 5 * time.Second, HeartbeatInterval: 20 * time.Millisecond,
		StallTimeout: -1,
	}, nil, dir, func(s *Step) error {
		time.Sleep(50 * time.Millisecond) // silent prep, no Beat
		events.Emit(events.Payload("sqli", "q", "magic:sqli", "", "https://example.test/x?q=1", 200, 1))
		time.Sleep(80 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	hbs := laneDEvents(t, dir, events.TypeStepHeartbeat)
	if len(hbs) < 3 {
		t.Fatalf("heartbeats=%d want >=3", len(hbs))
	}
	seenProbe := false
	for _, hb := range hbs {
		if hb.Probes > 0 {
			seenProbe = true
			if strings.Contains(hb.Detail, "no probe yet") {
				t.Fatalf("heartbeat after probe still says no probe yet: %+v", hb)
			}
		}
	}
	if !seenProbe {
		t.Fatalf("no heartbeat reported probes>0: %+v", hbs)
	}
}

// B2: silent step -> step_stall extend-once, then skip-step with
// ErrStall inside 2 stall windows + slack. 14.5 min silence is
// impossible at the default 120s bound.
func TestStallWatchdogLaneD(t *testing.T) {
	dir := laneDSetup(t)
	start := time.Now()
	err := RunStep("hunt", "payloads", Options{
		Timeout: 30 * time.Second, HeartbeatInterval: 10 * time.Millisecond,
		StallTimeout: 60 * time.Millisecond,
	}, nil, dir, func(s *Step) error {
		time.Sleep(5 * time.Second) // silent: no Beat, no events
		return nil
	})
	if !errors.Is(err, ErrStall) {
		t.Fatalf("err=%v want ErrStall", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stall skip took %s, want ~2x60ms", elapsed)
	}
	stalls := laneDEvents(t, dir, events.TypeStepStall)
	if len(stalls) != 2 || stalls[0].Verdict != "extend-once" || stalls[1].Verdict != "skip-step" {
		t.Fatalf("stall events=%+v want extend-once then skip-step", stalls)
	}
}

// B2 recovery: one silent window, then progress resumes - the
// step completes, no skip.
func TestStallExtendOnceRecoversLaneD(t *testing.T) {
	dir := laneDSetup(t)
	err := RunStep("hunt", "payloads", Options{
		Timeout: 30 * time.Second, HeartbeatInterval: 10 * time.Millisecond,
		StallTimeout: 150 * time.Millisecond,
	}, nil, dir, func(s *Step) error {
		time.Sleep(220 * time.Millisecond) // >1 stall window, <2
		events.Emit(events.Payload("xss", "q", "magic:xss", "", "https://example.test/x?q=1", 200, 1))
		time.Sleep(50 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatalf("err=%v want nil after progress resumed", err)
	}
	stalls := laneDEvents(t, dir, events.TypeStepStall)
	if len(stalls) != 1 || stalls[0].Verdict != "extend-once" {
		t.Fatalf("stall events=%+v want one extend-once", stalls)
	}
}
