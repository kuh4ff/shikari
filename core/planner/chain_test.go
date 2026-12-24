package planner

import (
	"strings"
	"testing"

	"shikari/core/detect"
)

func twoSignalFinding(id, endpoint, objectID, sessionID string) Finding {
	return Finding{
		ID: id, Endpoint: endpoint, ObjectID: objectID, SessionID: sessionID,
		Signals:      []detect.Signal{detect.SignalBOLA, detect.SignalSecondAccountReRead},
		EvidenceRefs: []string{"authz-candidates.md#" + id, "authz-candidates.md#" + id + "-b"},
	}
}

func TestChainTwoPlusOneYieldsOneThreeStepChain(t *testing.T) {
	// Two confirmed findings sharing an object + a third
	// sharing the endpoint yield exactly one 3-step chain.
	findings := []Finding{
		twoSignalFinding("f-1", "GET /api/order/1", "order-1", ""),
		twoSignalFinding("f-2", "GET /api/order/1", "order-1", ""),
		twoSignalFinding("f-3", "GET /api/order/1", "order-2", ""),
	}
	chains, notes := BuildChains(confirmCfg, findings)
	if len(notes) != 0 {
		t.Fatalf("notes = %v, want none", notes)
	}
	if len(chains) != 1 {
		t.Fatalf("chains = %d, want exactly 1", len(chains))
	}
	ch := chains[0]
	if len(ch.Steps) != 3 {
		t.Fatalf("chain steps = %d, want 3", len(ch.Steps))
	}
	if len(ch.Links) != 2 {
		t.Fatalf("chain links = %d, want 2", len(ch.Links))
	}
	if !strings.Contains(ch.Links[0], "order-1") {
		t.Fatalf("first link = %q, want it to name the shared object order-1", ch.Links[0])
	}
	if !strings.Contains(ch.Links[1], "GET /api/order/1") {
		t.Fatalf("second link = %q, want it to name the shared endpoint", ch.Links[1])
	}
	// Combined impact is a question, never a severity.
	if !strings.Contains(ch.ImpactQuestion, "?") {
		t.Fatalf("impact question has no question mark: %q", ch.ImpactQuestion)
	}
	if strings.Contains(strings.ToLower(ch.ImpactQuestion), "severity") && !strings.Contains(ch.ImpactQuestion, "no severity") {
		t.Fatalf("impact question assigns a severity: %q", ch.ImpactQuestion)
	}
}

func TestChainTwoStepChain(t *testing.T) {
	findings := []Finding{
		twoSignalFinding("f-1", "GET /api/order/1", "order-1", ""),
		twoSignalFinding("f-2", "GET /api/order/1", "order-1", ""),
	}
	chains, _ := BuildChains(confirmCfg, findings)
	if len(chains) != 1 || len(chains[0].Steps) != 2 {
		t.Fatalf("two linked findings must yield one 2-step chain, got %d chains", len(chains))
	}
}

func TestChainNoSharedLinkNoChain(t *testing.T) {
	findings := []Finding{
		twoSignalFinding("f-1", "GET /api/a", "obj-a", "sess-a"),
		twoSignalFinding("f-2", "GET /api/b", "obj-b", "sess-b"),
		twoSignalFinding("f-3", "GET /api/c", "obj-c", "sess-c"),
	}
	chains, notes := BuildChains(confirmCfg, findings)
	if len(chains) != 0 {
		t.Fatalf("findings with no shared link yielded %d chain(s)", len(chains))
	}
	if len(notes) != 0 {
		t.Fatalf("notes = %v, want none for singletons", notes)
	}
}

func TestChainFourLinkNotChained(t *testing.T) {
	// A 4-link combination is NOT chained: it exceeds the
	// v1 cap of 3 steps.
	findings := []Finding{
		twoSignalFinding("f-1", "GET /api/order/1", "order-1", ""),
		twoSignalFinding("f-2", "GET /api/order/1", "order-1", ""),
		twoSignalFinding("f-3", "GET /api/order/1", "order-1", ""),
		twoSignalFinding("f-4", "GET /api/order/1", "order-1", ""),
	}
	chains, notes := BuildChains(confirmCfg, findings)
	if len(chains) != 0 {
		t.Fatalf("4-link combination chained into %d chain(s) — cap is 3", len(chains))
	}
	if len(notes) != 1 {
		t.Fatalf("notes = %v, want exactly 1 (the oversized component named)", notes)
	}
	if !strings.Contains(notes[0], "cap of 3") {
		t.Fatalf("note = %q, want it to name the v1 cap", notes[0])
	}
}

func TestChainUnconfirmedFindingExcluded(t *testing.T) {
	// f-2 carries only one signal: it is not a chain step,
	// whatever its source claimed. f-1 and f-3 share nothing,
	// so no chain forms.
	findings := []Finding{
		twoSignalFinding("f-1", "GET /api/a", "obj-a", ""),
		{
			ID: "f-2", Endpoint: "GET /api/a", ObjectID: "obj-a",
			Signals:      []detect.Signal{detect.SignalReflection},
			EvidenceRefs: []string{"diff-candidates.md#f-2"},
		},
		twoSignalFinding("f-3", "GET /api/b", "obj-b", ""),
	}
	chains, _ := BuildChains(confirmCfg, findings)
	if len(chains) != 0 {
		t.Fatalf("unconfirmed finding must not chain: got %d chain(s)", len(chains))
	}
}
