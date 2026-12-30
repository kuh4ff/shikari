package tools

import "testing"

// NEXT123 batch-4 live shape: wafw00f 2.4.2 -f json -o - emits a
// pretty array of {detected, firewall, manufacturer, trigger_url,
// url} rows (localhost twin, 28 Dec 2026). The parser only knew the
// waf_name shape, so a definitive verdict parsed shape-invalid /
// records 0 and the run was recorded degraded empty-unproven.
func TestNext123Wafw00fRealShape(t *testing.T) {
	f := ToolFlow{ID: "wafw00f.f1-auto-single", Gate: FlowGateAuto, Parser: "parseLaneN4", Consumer: "asset-store"}
	neg := "[\n  {\n    \"detected\": false,\n    \"firewall\": \"None\",\n    \"manufacturer\": \"None\",\n    \"trigger_url\": null,\n    \"url\": \"http://localhost:8080\"\n  }\n]\n"
	recs := parseLaneN4("wafw00f", f, neg)
	if len(recs) != 1 || recs[0].Kind != "negative" || recs[0].Host != "localhost" {
		t.Fatalf("wafw00f definitive no-WAF verdict must parse 1 negative record, got %+v", recs)
	}
	pos := `[{"detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare Inc.","trigger_url":"https://app.example.test/","url":"https://app.example.test"}]`
	recs = parseLaneN4("wafw00f", f, pos)
	if len(recs) != 1 || recs[0].Kind != "tech" || recs[0].Value != "Cloudflare" || recs[0].Host != "app.example.test" {
		t.Fatalf("wafw00f detected verdict must parse 1 tech record, got %+v", recs)
	}
	// detected:false beside a firewall name is a negative, never tech.
	fp := `[{"detected":false,"firewall":"Cloudflare","url":"https://app.example.test"}]`
	recs = parseLaneN4("wafw00f", f, fp)
	if len(recs) != 1 || recs[0].Kind != "negative" {
		t.Fatalf("wafw00f detected:false must stay negative, got %+v", recs)
	}
	// LaneN4 runner exact flow shape must parse, not shape-invalid.
	runner := ToolFlow{ID: "wafw00f.lanen4", Parser: "parseLaneN4", Gate: FlowGateAuto}
	res := ParseFlowOutput("wafw00f", runner, neg)
	if res.Status == FlowParseShapeInvalid || len(res.Records) != 1 {
		t.Fatalf("runner flow parse = %s records=%+v gap=%s", res.Status, res.Records, res.GapReason)
	}
	// Empty array stays 0 records (degraded upstream, not clean).
	if recs := parseLaneN4("wafw00f", f, "[]"); len(recs) != 0 {
		t.Fatalf("wafw00f empty array must yield 0, got %+v", recs)
	}
}
