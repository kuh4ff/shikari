package a01_access

import (
	"strings"
	"testing"

	"shikari/discovery"
)

// Lane E: sessions < 2 must be a loud BLOCKED report, never a
// silent empty (clean-looking) one.
func TestLaneEDeepReplayBlockedWithoutTwoSessions(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://x.test/api/deal/123", Path: "/api/deal/123"},
	}}
	cands, rep := DeepReplay(nil, inv, nil, "test")
	if len(cands) != 0 {
		t.Fatalf("cands = %v, want none", cands)
	}
	if rep.Extracted != 1 || len(rep.Endpoints) != 1 {
		t.Fatalf("rep extracted=%d endpoints=%d, want 1/1", rep.Extracted, len(rep.Endpoints))
	}
	if rep.SentinelState != "blocked-sessions" || !strings.Contains(rep.Endpoints[0].Skipped, "BLOCKED") {
		t.Fatalf("rep = %+v", rep)
	}
	if rep.Tested != 0 || rep.Leaked != 0 {
		t.Fatalf("tested/leaked must stay 0: %+v", rep)
	}
}
