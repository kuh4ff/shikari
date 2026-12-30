package tui

import (
	"strings"
	"testing"

	"shikari/core/hunters"
)

// NEXT145 K2 band: SignalPacks production caller
// RenderChainLines hai, offer approval ke saath dikhta
// hai, install 0.
func TestNext145K2SignalPacksRendered(t *testing.T) {
	state := hunters.StoreState{
		Predicates: map[string]int{"endpoint:graphql": 1},
		Tech:       map[string]bool{"wordpress": true, "graphql": true},
	}
	lines := RenderChainLines(state)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "signal-pack offer tech:wordpress") ||
		!strings.Contains(joined, "signal-pack offer endpoint:graphql") ||
		!strings.Contains(joined, "approval required, install 0") {
		t.Fatalf("signal pack offer lines nahi: %s", joined)
	}
	empty := RenderChainLines(hunters.StoreState{Predicates: map[string]int{}, Tech: map[string]bool{}})
	if strings.Contains(strings.Join(empty, "\n"), "signal-pack offer") {
		t.Fatalf("bina signal pack offer ban gaya")
	}
}
