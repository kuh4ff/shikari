package multiflow

import "testing"

// Lane B: trigger kind present + Match filter + no job record
// is not-triggered on attrs, never eligible-no-record (the
// exact 20 auto-gate Match variants in the 0.160 muse.ai run).
func TestAccountMatchAttrsAbsentNotEligible(t *testing.T) {
	acc := AccountFlows(
		[]FlowAccountInput{{FlowID: "ffuf.vhost", Tool: "ffuf", Gate: "auto", JobDriven: true, HasMatch: true, TriggerSignals: []string{"host.live"}, TriggerAny: true}},
		nil,
		AccountContext{Signals: map[string]bool{"host.live": true}},
	)
	if acc[0].State != StateNotTriggered {
		t.Fatalf("state=%s reason=%s, want not-triggered match-attrs-absent", acc[0].State, acc[0].Reason)
	}
	// Without Match, same shape stays the loud accounting bug.
	acc = AccountFlows(
		[]FlowAccountInput{{FlowID: "x.f1", Tool: "x", Gate: "auto", JobDriven: true, TriggerSignals: []string{"host.live"}, TriggerAny: true}},
		nil,
		AccountContext{Signals: map[string]bool{"host.live": true}},
	)
	if acc[0].State != StateEligibleNoRecord {
		t.Fatalf("state=%s, want eligible-no-record", acc[0].State)
	}
}

// Lane B: a task-card-only record is a real record, not
// eligible-no-record:unrecognised-job-state.
func TestAccountTaskCardRecordPrecedence(t *testing.T) {
	acc := AccountFlows(
		[]FlowAccountInput{{FlowID: "x.f1", Tool: "x", Gate: "auto", JobDriven: true, TriggerSignals: []string{"host.live"}, TriggerAny: true}},
		[]Record{{Job: Job{FlowID: "x.f1"}, State: StateTaskCard, Reason: "manual-task-card:gui"}},
		AccountContext{Signals: map[string]bool{"host.live": true}},
	)
	if acc[0].State != StateTaskCard {
		t.Fatalf("state=%s reason=%s, want task-card", acc[0].State, acc[0].Reason)
	}
}
