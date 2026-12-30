package main

import (
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
)

// NEXT123: wafw00f 2.4.2 pretty-JSON firewall/detected shape must
// mint surface.waf/proxy only on a detected verdict; the definitive
// no-WAF row mints nothing (chain proof, no FP).
func TestNext123Wafw00fVerdictSignal(t *testing.T) {
	scope := &core.Scope{Target: "example.test",
		InScope: []string{"*.example.test", "example.test"}}
	parse := func(out string) map[string][]multiflow.Signal {
		job := multiflow.Job{FlowID: "wafw00f.f1-auto-single", Tool: "wafw00f", Target: "app.example.test"}
		return lane3Kinds(multiflowParseLane3Output(job, []byte(out), scope, nil))
	}
	pos := "[\n  {\n    \"detected\": true,\n    \"firewall\": \"Cloudflare\",\n    \"manufacturer\": \"Cloudflare Inc.\",\n    \"trigger_url\": \"https://app.example.test/\",\n    \"url\": \"https://app.example.test\"\n  }\n]\n"
	k := parse(pos)
	if len(k["surface.waf"]) != 1 || len(k["surface.proxy"]) != 1 {
		t.Fatalf("wafw00f detected pretty JSON must mint waf+proxy: %+v", k)
	}
	neg := "[\n  {\n    \"detected\": false,\n    \"firewall\": \"None\",\n    \"manufacturer\": \"None\",\n    \"trigger_url\": null,\n    \"url\": \"https://app.example.test\"\n  }\n]\n"
	k = parse(neg)
	if len(k["surface.waf"]) != 0 || len(k["surface.proxy"]) != 0 {
		t.Fatalf("wafw00f no-WAF verdict minted: %+v", k)
	}
	fp := `[{"detected":false,"firewall":"Cloudflare","url":"https://app.example.test"}]`
	k = parse(fp)
	if len(k["surface.waf"]) != 0 || len(k["surface.proxy"]) != 0 {
		t.Fatalf("wafw00f detected:false minted: %+v", k)
	}
}
