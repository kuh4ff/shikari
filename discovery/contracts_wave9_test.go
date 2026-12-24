package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

// Phase 2 lab/sim: contract ingest routes into asset store with
// scope-at-ingest; WSL-lane tool output uses the same path.
func TestWave9Phase2IngestRoutesToAssetStore(t *testing.T) {
	st := NewAssetStore("example.com")
	s := wave9Scope()
	// W1 enum hosts: 2 in-scope routed, 1 OOS counted drop
	f, err := IngestToolOutput(st, s, "chaos", "api.example.com\nwww.example.com\nevil.other.com\n")
	if err != nil {
		t.Fatal(err)
	}
	if f.Parsed != 3 || f.InScope != 2 || f.Routed != 2 || f.Orphaned != 0 {
		t.Fatalf("chaos funnel %+v want parsed3 inscope2 routed2 orphan0", f)
	}
	// W3 webanalyze tech -> host.tech + tech routes
	f, err = IngestToolOutput(st, s, "webanalyze", "api.example.com [WordPress, PHP]\n")
	if err != nil || f.Routed != 2 { // Tech + Host records both route
		t.Fatalf("webanalyze funnel %+v err %v", f, err)
	}
	// L1 WSL scanner candidate (same parser/ingest as windows lane)
	f, err = IngestToolOutput(st, s, "nikto", "[{\"host\":\"api.example.com\",\"vulnerabilities\":[{\"id\":1234,\"url\":\"/admin\",\"msg\":\"admin finding\"}]}]") // batch07: nikto parser is nikto-json (batch04); plain-line fixture parsed 0
	if err != nil || f.Routed != 1 {
		t.Fatalf("nikto funnel %+v err %v", f, err)
	}
	// Service producer (naabu-jsonl, IP-only): the IP must be
	// explicitly in scope to route.
	sIP := &core.Scope{Target: "example.com", InScope: []string{"*.example.com", "93.184.216.34"}, RateLimitPerSec: 5}
	f, err = IngestToolOutput(st, sIP, "naabu", "{\"ip\":\"93.184.216.34\",\"port\":8443,\"protocol\":\"tcp\",\"tls\":false}\n")
	if err != nil || f.Routed != 1 {
		t.Fatalf("naabu funnel %+v err %v", f, err)
	}
	st.RouteAll(s)
	h, svc, _, _ := st.DistinctCounts()
	if h != 2 || svc != 1 {
		t.Fatalf("distinct hosts=%d services=%d want 2/1 (OOS host must not enter store)", h, svc)
	}
	if len(st.Candidates) != 1 || st.Candidates[0].Sources[0] != "nikto" {
		t.Fatalf("candidates %+v want 1 nikto candidate", st.Candidates)
	}
	var api *HostAsset
	for i := range st.Hosts {
		if st.Hosts[i].Name == "api.example.com" {
			api = &st.Hosts[i]
		}
	}
	if api == nil || !strings.Contains(strings.Join(api.Tech, ","), "WordPress") {
		t.Fatalf("webanalyze tech not merged: %+v", api)
	}
	if !strings.Contains(strings.Join(api.Routes, ","), "wordpress") {
		t.Fatalf("tech route missing: %v", api.Routes)
	}
	// manual-only routes nothing, counted orphan, never green
	f, err = IngestToolOutput(st, s, "gowitness", "https://api.example.com\n")
	if err != nil || f.Routed != 0 || f.Orphaned != 1 {
		t.Fatalf("gowitness funnel %+v err %v want routed0 orphan1", f, err)
	}
	if ToolFeedLabel("webanalyze") != "CONNECTED" || ToolFeedLabel("puredns") != "CONNECTED" ||
		ToolFeedLabel("uro") != "DEAD-END" {
		t.Fatal("phase2 feed labels wrong")
	}
}
