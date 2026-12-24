package javarmi

import "testing"

func TestRemainingBTieredDedup(t *testing.T) {
	hits := findRMIHits(`var s="rmi://registry.example:1099/Service"; import java.rmi.registry.LocateRegistry;`)
	// url + LocateRegistry + java.rmi.registry (java.rmi contained, deduped)
	if len(hits) != 3 {
		t.Fatalf("want 3 deduped hits, got %+v", hits)
	}
	if hits[0].host != "registry.example" || hits[0].port != "1099" || !hits[0].placeholder {
		t.Fatalf("host/port/placeholder wrong: %+v", hits[0])
	}
}
