package discovery

import "testing"

// NEXT147 lease AK4 census: chaaron flow all-approve
// template par dry-run-built, lease 45->41.
func TestNext147LeaseCensusAK4(t *testing.T) {
	req := fullFlowExecTemplate()
	req.Approvals = allApprovals()
	req.ApproveConfirmed = true
	req.AllowUnverified = true
	cls := ClassifySeededFlows(req)
	built := map[string]bool{}
	for _, id := range cls.BuiltIDs {
		built[id] = true
	}
	for _, id := range []string{
		"dnsrecon.f1-t-std-axfr-records",
		"dnsrecon.f2-t-srv-service-surface",
		"jwt_tool.f2-live-playbook",
		"subjs.f2-live-check-js-urls",
	} {
		if !built[id] {
			t.Errorf("%s not built, gaps=%v", id, cls.GapFlows)
		}
	}
	if cls.Total != 443 || cls.Built != 351 ||
		cls.ByGapKind["lease-uncovered"] != 41 {
		t.Fatalf("total=%d built=%d gaps=%v, want 443/351 lease 41",
			cls.Total, cls.Built, cls.ByGapKind)
	}
}
