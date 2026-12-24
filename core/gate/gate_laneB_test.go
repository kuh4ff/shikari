package gate

import (
	"errors"
	"testing"
	"time"

	"shikari/core/watchdog"
)

// Lane B run-2 root cause: the payloads step's arjun card was
// built with plain NewCard (Approve unset), so Consult fell
// through to the prompter and blocked on the TUI dialog; the
// stall watchdog then skipped the whole payloads step with
// 0 probes. PayloadCard must take the audited capability
// pre-approval path and never prompt when --approve payloads
// was typed for the run.
func TestPayloadCardNeverPromptsLaneB(t *testing.T) {
	prompted := false
	g := New(Options{
		RunID: "laneB", Approve: "payloads",
		Prompter: func(card Card) (Decision, error) {
			prompted = true
			return DecisionDeny, nil
		},
	})
	card := PayloadCard("arjun", "param-mine", "GET", "https://example.test", "",
		"magic:arjun", "", "sends probe requests that may be logged by the target", true)
	if card.Approve != "payloads" {
		t.Fatalf("PayloadCard Approve=%q want payloads", card.Approve)
	}
	d, err := g.Check(card, true)
	if err != nil || !d.Allowed() {
		t.Fatalf("Check(PayloadCard)=%v,%v want allowed", d, err)
	}
	if prompted {
		t.Fatal("PayloadCard prompted despite --approve payloads (run-2 bug)")
	}
	// Without the capability on the gate it still prompts:
	// PayloadCard is not a blanket allow.
	g2 := New(Options{
		RunID: "laneB2", Approve: "none",
		Prompter: func(card Card) (Decision, error) {
			prompted = true
			return DecisionDeny, nil
		},
	})
	d, _ = g2.Check(card, true)
	if d.Allowed() || !prompted {
		t.Fatalf("no-capability gate: decision=%v prompted=%v want deny+prompt", d, prompted)
	}
}

// Lane B: waiting on a human gate decision is not a stall.
// A watched step blocked in Consult for several stall windows
// completes normally when GatePending is wired; Pending()
// reports the wait while it lasts.
func TestGatePendingBeatsStallWatchdogLaneB(t *testing.T) {
	var g *Gate
	g = New(Options{
		RunID: "laneB3", Approve: "none",
		Prompter: func(card Card) (Decision, error) {
			// Human takes ~3.5 stall windows to answer.
			deadline := time.Now().Add(350 * time.Millisecond)
			for time.Now().Before(deadline) {
				if !g.Pending() {
					t.Error("Pending()=false while prompter is blocked")
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			return DecisionAllowOnce, nil
		},
	})
	card := NewCard("arjun", "param-mine", "GET", "https://example.test", "",
		"magic:arjun", "", "sends probe requests", true)
	err := watchdog.RunStep("hunt", "payloads", watchdog.Options{
		Timeout:           5 * time.Second,
		StallTimeout:      100 * time.Millisecond,
		HeartbeatInterval: 20 * time.Millisecond,
		GatePending:       g.Pending,
	}, nil, "", func(step *watchdog.Step) error {
		step.Beat("arjun", 0)
		d, err := g.Check(card, true)
		if err != nil {
			return err
		}
		if !d.Allowed() {
			return errors.New("gate denied")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("step waiting on gate failed: %v (stall watchdog must not skip it)", err)
	}
	if g.Pending() {
		t.Fatal("Pending()=true after decision returned")
	}
}

// Lane B lab proof, payloads-step shape: arjun card first,
// then payload probes. With PayloadCard + --approve payloads
// the step reaches the probe loop and probes fly; in run-2
// it died at the card with 0 probes.
func TestPayloadStepReachesProbesLaneB(t *testing.T) {
	prompted := false
	g := New(Options{
		RunID: "laneB4", Approve: "payloads",
		Prompter: func(card Card) (Decision, error) {
			prompted = true
			return DecisionDeny, nil
		},
	})
	probes := 0
	err := watchdog.RunStep("hunt", "payloads", watchdog.Options{
		Timeout:           5 * time.Second,
		StallTimeout:      100 * time.Millisecond,
		HeartbeatInterval: 20 * time.Millisecond,
		GatePending:       g.Pending,
	}, nil, "", func(step *watchdog.Step) error {
		step.Beat("arjun", 0)
		d, err := g.Check(PayloadCard("arjun", "param-mine", "GET",
			"https://example.test", "", "magic:arjun", "",
			"sends probe requests that may be logged by the target", true), true)
		if err != nil || !d.Allowed() {
			return errors.New("arjun gate blocked the payloads step")
		}
		step.Beat("payload-probe", 0)
		for i := 0; i < 10; i++ {
			probes++ // one payload probe sent
		}
		return nil
	})
	if err != nil {
		t.Fatalf("payloads step failed: %v", err)
	}
	if prompted {
		t.Fatal("prompter called inside payloads step (run-2 bug)")
	}
	if probes != 10 {
		t.Fatalf("probes=%d want 10 (run-2 sent 0)", probes)
	}
}
