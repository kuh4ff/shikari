package planner

import (
	"strings"
	"testing"
)

// Same finding offered twice must not chain with itself.
func TestNext7ChainDuplicateFindingNoSelfChain(t *testing.T) {
	f := twoSignalFinding("f-1", "GET /api/order/1", "order-1", "")
	chains, _ := BuildChains(confirmCfg, []Finding{f, f})
	if len(chains) != 0 {
		t.Fatalf("duplicate finding self-chained: %+v", chains)
	}
}

// Component A-B, B-C where A and C share nothing, IDs sorted
// A,C,B: every consecutive link in the emitted chain must be
// justified (non-empty), whatever the ID order.
func TestNext7ChainEveryLinkJustified(t *testing.T) {
	findings := []Finding{
		twoSignalFinding("f-1", "GET /api/a", "obj-a", ""),       // links f-3 via obj-a
		twoSignalFinding("f-2", "GET /api/b", "obj-b", "sess-1"), // links f-3 via sess-1
		twoSignalFinding("f-3", "GET /api/c", "obj-a", "sess-1"), // bridge
	}
	chains, notes := BuildChains(confirmCfg, findings)
	if len(chains) != 1 || len(notes) != 0 {
		t.Fatalf("chains=%d notes=%v", len(chains), notes)
	}
	ch := chains[0]
	if len(ch.Steps) != 3 || len(ch.Links) != 2 {
		t.Fatalf("steps=%d links=%d", len(ch.Steps), len(ch.Links))
	}
	for i, l := range ch.Links {
		if strings.TrimSpace(l) == "" {
			t.Fatalf("link %d empty: steps=%v links=%q", i, []string{ch.Steps[0].ID, ch.Steps[1].ID, ch.Steps[2].ID}, ch.Links)
		}
		if linkReason(ch.Steps[i], ch.Steps[i+1]) == "" {
			t.Fatalf("consecutive steps %s->%s share no link but chain claims %q",
				ch.Steps[i].ID, ch.Steps[i+1].ID, l)
		}
	}
}
