package tools

import "testing"

// Lane I1: convert34 seed flip. 13 live-pass flows (H2 benign
// control proof) are auto/approve:replay with laneE2.converted
// builder; 21 fixture-only stay manual task cards. Lane K1:
// convert21 harness flipped 3 more (gpg.f2, httpie.f1/f2);
// 16 live / 18 fixture-only now.
func TestLaneI1Convert34SeedFlip(t *testing.T) {
	reg := SeedFlowRegistry()
	live := map[string]string{
		"burpsuite.f3-import-burp-site-map":          "auto",
		"curl.f1-single-request-replay-own":          "approve:replay",
		"curl.f2-header-method-differential":         "approve:replay",
		"curl.f3-redirect-tls-trace":                 "approve:replay",
		"git.f1-clone-staged-own-repo":               "auto",
		"git.f2-history-secret-scan-input":           "auto",
		"gpg.f1-verify-signed-tool-template":         "auto",
		"interactsh-server.f3-callback-store-review": "auto",
		"jq.f1-pipeline-glue-for-json":               "auto",
		"jq.f2-hunter-query-over-session":            "auto",
		"ncat.f1-banner-grab-single-in":              "approve:replay",
		"gpg.f2-encrypt-evidence-bundle-for":         "auto",
		"httpie.f1-json-api-replay":                  "approve:replay",
		"httpie.f2-auth-variant-diff":                "approve:replay",
	}
	fixtureOnly := []string{

		"fping.f2-in-scope-ip-list",
		"massdns.f1-bulk-dns-resolution-backend",
		"mitmproxy.f2-scripted-replay-of-captured", "p0f.f1-passive-os-fingerprint-from",
		"socat.f2-tls-connect-diagnostic-single",
		"tcpdump.f1-staged-pcap-filter-extract",
		"traceroute.f1-path-diagnostic-to-in", "tshark.f1-staged-pcap-protocol-stats",
		"tshark.f2-extract-http-dns-objects",
		"wget.f1-single-file-fetch-diagnostic",
	}
	byID := map[string]ToolFlow{}
	toolOf := map[string]string{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			byID[f.ID] = f
			toolOf[f.ID] = set.Tool
		}
	}
	if len(live) != 14 || len(fixtureOnly) != 10 {
		t.Fatalf("distinct live=%d fixture=%d want 14/10 (delete-catalog: gdb live + 8 fixture deleted)", len(live), len(fixtureOnly))
	}
	for id, gate := range live {
		f, ok := byID[id]
		if !ok {
			t.Fatalf("%s missing from seed", id)
		}
		if f.Gate != gate || f.ArgvBuilder != "laneE2.converted" || f.ManualReason != "" {
			t.Fatalf("%s flip wrong: gate=%s builder=%s manualReason=%q", id, f.Gate, f.ArgvBuilder, f.ManualReason)
		}
	}
	for _, id := range fixtureOnly {
		f, ok := byID[id]
		if !ok {
			t.Fatalf("%s missing from seed", id)
		}
		if f.Gate != FlowGateManual {
			t.Fatalf("%s fixture-only must stay manual, gate=%s", id, f.Gate)
		}
		if _, err := BuildFlowArgv(toolOf[id], f, fullFlowArgvInput()); err == nil {
			t.Fatalf("%s fixture-only must never build argv", id)
		}
	}
	// Flipped flows build argv under full input except jq x2
	// (query-id allowlist refuses synthetic Query) and gpg.f2
	// (recipient fingerprint absent from synthetic input).
	built, gaps := 0, 0
	for id := range live {
		if _, err := BuildFlowArgv(toolOf[id], byID[id], fullFlowArgvInput()); err != nil {
			gaps++
			if id != "jq.f1-pipeline-glue-for-json" && id != "jq.f2-hunter-query-over-session" &&
				id != "gpg.f2-encrypt-evidence-bundle-for" {
				t.Fatalf("%s flipped flow argv gap: %v", id, err)
			}
			continue
		}
		built++
	}
	if built != 11 || gaps != 3 {
		t.Fatalf("flipped argv built=%d gaps=%d want 11/3 (jq query-id, gpg fingerprint)", built, gaps)
	}
}
