package discovery

import (
	"testing"

	"shikari/core"
)

// Regression (tools lane, 2026-11-27): the enum chain
// (subfinder -> amass -> assetfinder) cannot yield names for an IP
// target, yet the twin discover burned ~43s on it to end at the
// seed target anyway. An IP target must skip the chain outright.
func TestRunSubdomainChainIPTarget(t *testing.T) {
	s := &core.Scope{Target: "127.0.0.1"}
	names := map[string]bool{s.Target: true}
	got := runSubdomainChain(s, t.TempDir(), names, SubdomainStrats{})
	if len(got) != 1 || got[0].Ran {
		t.Fatalf("IP target chain = %+v, want exactly one not-run status", got)
	}
	if len(names) != 1 || !names["127.0.0.1"] {
		t.Fatalf("IP target names = %v, want seed target only", names)
	}
}
