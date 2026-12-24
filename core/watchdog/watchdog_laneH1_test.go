package watchdog

import (
	"strings"
	"testing"
	"time"

	"shikari/core/events"
)

// P7 (Lane H1): external-tools heartbeat "last probe" stuck at
// the payload step's last payload time (0.143: 09:24:12 repeated
// to 09:31 while external tools ran). The heartbeat must track
// last PROGRESS (tool/request/NoteProgress events in this step),
// labelled as progress, and probes counts only this step.
func TestHeartbeatLastProgressLaneH1(t *testing.T) {
	dir := laneDSetup(t)
	// A payload from a PREVIOUS step, before this step starts.
	events.Emit(events.Payload("sqli", "q", "magic:sqli", "", "https://example.test/x?q=1", 200, 1))
	time.Sleep(1100 * time.Millisecond) // cross a second boundary
	err := RunStep("hunt", "external-tools", Options{
		Timeout: 5 * time.Second, HeartbeatInterval: 20 * time.Millisecond,
		StallTimeout: -1,
	}, nil, dir, func(s *Step) error {
		s.Beat("external-tools", 0)
		time.Sleep(50 * time.Millisecond)
		events.NoteProgress() // tool raw-output growth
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
	last := hbs[len(hbs)-1]
	if !strings.Contains(last.Detail, "last progress") {
		t.Fatalf("heartbeat detail=%q want last-progress label (not stuck last-probe)", last.Detail)
	}
	if last.Probes != 0 {
		t.Fatalf("probes=%d want 0 (previous step payload must not count)", last.Probes)
	}
}
