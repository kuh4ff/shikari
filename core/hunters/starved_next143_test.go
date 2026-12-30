package hunters

import (
	"errors"
	"strings"
	"testing"
)

// NEXT143 Seam B twin: surface present, hop blocked (received
// 0) -> starved named. Ek hunter chun kar gin-ti exact 1:
// baki sab ko received 1 de do.
func TestStarvedHunterNamedWhenSurfacePresentNoHop(t *testing.T) {
	contracts, err := HunterContracts()
	if err != nil {
		t.Fatal(err)
	}
	received := map[string]int{}
	for _, c := range contracts {
		received[c.ID] = 1
	}
	// labState me endpoint surface hai; ek hunter ka received 0.
	victim := ""
	for _, c := range contracts {
		for _, cons := range c.Consumes {
			if cons == "Endpoint" || strings.HasPrefix(cons, "Endpoint[") {
				victim = c.ID
			}
		}
		if victim != "" {
			break
		}
	}
	if victim == "" {
		t.Fatal("Endpoint consume karne wala hunter nahi mila")
	}
	received[victim] = 0
	starved, unknown := StarvedHuntersChecked(labState(), received)
	if unknown != "" {
		t.Fatalf("unknown %q want khaali", unknown)
	}
	if len(starved) != 1 || !strings.HasPrefix(starved[0], victim+"(") {
		t.Fatalf("starved %v want exactly [%s(...)], gin-ti 1", starved, victim)
	}
}

func TestStarvedHunterAbsentWhenHopReached(t *testing.T) {
	contracts, _ := HunterContracts()
	received := map[string]int{}
	for _, c := range contracts {
		received[c.ID] = 1
	}
	starved, unknown := StarvedHuntersChecked(labState(), received)
	if unknown != "" || len(starved) != 0 {
		t.Fatalf("received>=1 par starved %v unknown %q want khaali", starved, unknown)
	}
}

func TestStarvedAbsentWithoutSurface(t *testing.T) {
	empty := StoreState{Predicates: map[string]int{}, Tech: map[string]bool{}}
	starved, unknown := StarvedHuntersChecked(empty, map[string]int{})
	if unknown != "" || len(starved) != 0 {
		t.Fatalf("surface absent par starved %v unknown %q want 0 (no-surface alag gin-ti)", starved, unknown)
	}
}

func TestStarvedUnknownWhenContractsFail(t *testing.T) {
	old := contractsForStarved
	contractsForStarved = func() ([]HunterContract, error) { return nil, errors.New("twin contracts fail") }
	defer func() { contractsForStarved = old }()
	starved, unknown := StarvedHuntersChecked(labState(), map[string]int{})
	if len(starved) != 0 || unknown != "starved_unknown: contracts unavailable" {
		t.Fatalf("contracts fail par starved %v unknown %q want starved_unknown named, khaali-clean nahi", starved, unknown)
	}
	// received nil -> unknown named, sab starved nahi.
	contractsForStarved = old
	starved, unknown = StarvedHuntersChecked(labState(), nil)
	if len(starved) != 0 || !strings.HasPrefix(unknown, "starved_unknown:") {
		t.Fatalf("received nil par starved %v unknown %q want unknown named", starved, unknown)
	}
}

func TestExecuteChainsBoundReceivedCountsPerHunter(t *testing.T) {
	evidence := map[string]map[string]HopOutcome{
		"chain.ssrf-cloud": {"confirm-ssrf": HopEvidenced},
	}
	_, laneCounts, _, received := ExecuteChainsBoundReceived(labState(), evidence, 64, nil)
	if received["H07"] == 0 {
		t.Fatalf("received H07 = 0, hop blocked se aage badha tha (laneCounts %v)", laneCounts)
	}
	total := 0
	for _, n := range received {
		total += n
	}
	laneTotal := 0
	for _, n := range laneCounts {
		laneTotal += n
	}
	if total != laneTotal {
		t.Fatalf("received kul %d != laneCounts kul %d (ek hi jagah gin-ti)", total, laneTotal)
	}
	// Purana signature waisa hi chalta hai.
	results, _, _ := ExecuteChainsBound(labState(), evidence, 64, nil)
	if len(results) == 0 {
		t.Fatal("purana ExecuteChainsBound toota")
	}
}
