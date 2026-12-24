package flow

// order_test.go — out-of-order + replay tests (T3, T4).

import (
	"testing"
	"time"

	"shikari/core/authz"
)

// --- T3: out-of-order bound ---

func TestReorderingsBoundSixSteps(t *testing.T) {
	steps := make([]Step, 6)
	for i := range steps {
		steps[i] = Step{RequestID: "req-" + string(rune('a'+i))}
	}
	re := Reorderings(steps)
	if len(re) != 2 {
		t.Fatalf("Reorderings(6 steps) = %d, want 2 (reverse + rotate-left-1), never 720", len(re))
	}
	if re[0].Kind != "reverse" || re[1].Kind != "rotate-left-1" {
		t.Errorf("reordering kinds = %q/%q, want reverse/rotate-left-1", re[0].Kind, re[1].Kind)
	}
	// Reverse: last step first.
	if re[0].Steps[0].RequestID != "req-f" || re[0].Steps[5].RequestID != "req-a" {
		t.Errorf("reverse order wrong: first=%q last=%q", re[0].Steps[0].RequestID, re[0].Steps[5].RequestID)
	}
	// Rotate-left-1: first step moves to last.
	if re[1].Steps[0].RequestID != "req-b" || re[1].Steps[5].RequestID != "req-a" {
		t.Errorf("rotate-left-1 wrong: first=%q last=%q", re[1].Steps[0].RequestID, re[1].Steps[5].RequestID)
	}
}

func TestReorderingsTwoStepsDeduped(t *testing.T) {
	steps := []Step{{RequestID: "req-a"}, {RequestID: "req-b"}}
	re := Reorderings(steps)
	if len(re) != 1 {
		t.Fatalf("Reorderings(2 steps) = %d, want 1 (reverse IS the rotation)", len(re))
	}
}

func TestReorderingsOneStepNone(t *testing.T) {
	if re := Reorderings([]Step{{RequestID: "req-a"}}); len(re) != 0 {
		t.Errorf("Reorderings(1 step) = %d, want 0", len(re))
	}
	if re := Reorderings(nil); len(re) != 0 {
		t.Errorf("Reorderings(0 steps) = %d, want 0", len(re))
	}
}

func TestOrderEngineBrokenAcceptsEnforcingRejects(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		enforce bool
		want    string
	}{
		{"broken", false, "order-accepted"},
		{"enforcing", true, "order-enforced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFlowFixture(t, tc.enforce, true, "accept")
			dir := writeRunDir(t, flowRequests(fx.url(), base))
			markMacro(t, dir, "req-test-1")
			sum, err := runEngine(t, dir, true)
			if err != nil {
				t.Fatalf("Engine.Run: %v", err)
			}
			orders := recordsOfKind(readReplay(t, dir, sum.RunID), "order")
			if len(orders) != 2 {
				t.Fatalf("order records = %d, want 2 (reverse + rotate)", len(orders))
			}
			// Per-reordering expectations: reverse breaks the
			// dependency chain (access/share before create),
			// so the enforcing fixture rejects it; rotate-left-1
			// [create, share, access, login] PRESERVES the
			// create->share->access chain (only the login moves
			// last, and this fixture does not enforce
			// login-before-create), so it is accepted even on
			// the enforcing fixture. The record's first note
			// names the reordering.
			for _, rec := range orders {
				kind := ""
				if len(rec.Notes) > 0 {
					kind = rec.Notes[0]
				}
				want := tc.want
				if tc.enforce && kind == "reordering: rotate-left-1" {
					want = "order-accepted"
				}
				if rec.Verdict != want {
					t.Errorf("order verdict (%s) = %q, want %q", kind, rec.Verdict, want)
				}
			}
		})
	}
}

// --- T4: replay-a-completed-step ---

func TestReplayVerdictUnit(t *testing.T) {
	first := &authz.ArmResult{Arm: "replay", Status: 200, Body: `{"id":"42","shared":true,"ts":"2026-12-01T10:00:00Z","csrf":"x"}`}
	second := &authz.ArmResult{Arm: "replay", Status: 200, Body: `{"id":"42","shared":true,"ts":"2026-12-01T10:01:00Z","csrf":"y"}`}
	if got := ReplayVerdict(first, second); got != "replay-succeeded" {
		t.Errorf("ReplayVerdict same = %q, want replay-succeeded", got)
	}
	conflict := &authz.ArmResult{Arm: "replay", Status: 409, Body: `{"error":"already shared"}`}
	if got := ReplayVerdict(first, conflict); got != "enforced" {
		t.Errorf("ReplayVerdict 409 = %q, want enforced", got)
	}
	if got := ReplayVerdict(nil, second); got != "inconclusive" {
		t.Errorf("ReplayVerdict nil first = %q, want inconclusive", got)
	}
}

func TestReplayEngineBrokenSucceedsEnforcingEnforced(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		enforce bool
		want    string
	}{
		{"broken", false, "replay-succeeded"},
		{"enforcing", true, "enforced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFlowFixture(t, tc.enforce, true, "accept")
			dir := writeRunDir(t, flowRequests(fx.url(), base))
			markMacro(t, dir, "req-test-1")
			sum, err := runEngine(t, dir, true)
			if err != nil {
				t.Fatalf("Engine.Run: %v", err)
			}
			replays := recordsOfKind(readReplay(t, dir, sum.RunID), "replay")
			if len(replays) != 1 {
				t.Fatalf("replay records = %d, want 1", len(replays))
			}
			if replays[0].Verdict != tc.want {
				t.Errorf("replay verdict = %q, want %q", replays[0].Verdict, tc.want)
			}
		})
	}
}

func TestOrderVerdictUnit(t *testing.T) {
	ok := func() *authz.ArmResult { return &authz.ArmResult{Status: 200, Body: `{"ok":true}`} }
	denied := &authz.ArmResult{Status: 403, Body: `{"error":"no"}`}
	if got := OrderVerdict([]*authz.ArmResult{ok(), ok()}); got != "order-accepted" {
		t.Errorf("OrderVerdict all-2xx = %q, want order-accepted", got)
	}
	if got := OrderVerdict([]*authz.ArmResult{denied, ok()}); got != "order-enforced" {
		t.Errorf("OrderVerdict 403 = %q, want order-enforced", got)
	}
	if got := OrderVerdict(nil); got != "inconclusive" {
		t.Errorf("OrderVerdict empty = %q, want inconclusive", got)
	}
	stale := &authz.ArmResult{Status: 401, Body: `{"error":"expired"}`, Stale: true}
	if got := OrderVerdict([]*authz.ArmResult{stale}); got != "stale-session" {
		t.Errorf("OrderVerdict stale = %q, want stale-session", got)
	}
}
