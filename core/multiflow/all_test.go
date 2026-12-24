package multiflow

import "testing"

// DistinctFlowIDs on synthetic tables (the real
// pilot+recon+scan table distinct assert belongs to the
// integration lane, where all three tables exist together;
// a stub table here would prove nothing).
func TestDistinctFlowIDsSynthetic(t *testing.T) {
	clean := []Variant{
		{FlowID: "nmap.fast-top20", Tool: "nmap"},
		{FlowID: "subfinder.passive-union", Tool: "subfinder"},
		{FlowID: "nuclei.tech-shard", Tool: "nuclei"},
	}
	distinct, dupes := DistinctFlowIDs(clean)
	if distinct != 3 || len(dupes) != 0 {
		t.Fatalf("clean table distinct=%d dupes=%v, want 3/[]", distinct, dupes)
	}

	dup := []Variant{
		{FlowID: "nmap.fast-top20", Tool: "nmap"},
		{FlowID: "nmap.fast-top20", Tool: "nmap"},
		{FlowID: "httpx.live", Tool: "httpx"},
		{FlowID: "", Tool: "broken"},
		{FlowID: "", Tool: "broken2"},
	}
	distinct, dupes = DistinctFlowIDs(dup)
	if distinct != 3 {
		t.Fatalf("dup table distinct=%d, want 3 (deduped, not raw len 5)", distinct)
	}
	if len(dupes) != 2 || dupes[0] != "<empty>" || dupes[1] != "nmap.fast-top20" {
		t.Fatalf("dupes=%v, want [<empty> nmap.fast-top20] sorted", dupes)
	}

	distinct, dupes = DistinctFlowIDs(nil)
	if distinct != 0 || len(dupes) != 0 {
		t.Fatalf("empty table distinct=%d dupes=%v, want 0/[]", distinct, dupes)
	}
}
