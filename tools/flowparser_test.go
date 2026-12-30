package tools

// Per-flow parser fixture harness (Lane A, 19 Dec 2026).
//
// Every seeded flow is accounted exactly once:
//   - non-manual flow: its parser id must have a representative
//     fixture below; the fixture input must parse to >=1 typed
//     record containing the expected value/kind, and empty
//     input must be degraded-empty (never parsed, never clean).
//   - manual flow: must be a named gap (manual:<reason>) with
//     zero records, even when handed fixture-shaped input.
//
// Counts are logged, not hard-coded, so seed growth in another
// lane keeps this harness green as long as invariants hold:
// parser-bound + manual-gap-named == flows total, unbound == 0,
// and FlowParserIDs == RegisteredParsers exactly.

import (
	"sort"
	"strings"
	"testing"
)

type flowFixture struct {
	input string
	want  string // substring required in some record Value or Fields
	kind  string // required Kind of that record ("" = any)
}

var flowParserFixtures = map[string]flowFixture{
	// dedicated
	"parseSubfinderJSON": {
		input: "{\"host\":\"api.example.com\",\"source\":\"crtsh\"}\n{\"host\":\"www.example.com\",\"source\":\"chaos\"}\n",
		want:  "api.example.com", kind: KindHost},
	"parseHttpxJSON": {
		input: "{\"url\":\"https://api.example.com\",\"host\":\"api.example.com\",\"status_code\":200,\"tech\":[\"nginx\"],\"title\":\"API\"}\n",
		want:  "https://api.example.com", kind: KindEndpoint},
	"parseDnsxJSON": {
		input: "{\"host\":\"api.example.com\",\"a\":[\"192.0.2.10\"],\"cname\":[\"lb.example.net\"]}\n",
		want:  "api.example.com", kind: KindHost},
	"parseNaabuJSON": {
		input: "{\"host\":\"api.example.com\",\"ip\":\"192.0.2.10\",\"port\":443,\"protocol\":\"tcp\"}\n",
		want:  "api.example.com:443", kind: KindService},
	"parseNmapXML": {
		input: `<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="api.example.com"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/></port><port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port></ports></host></nmaprun>`,
		want:  "api.example.com:443", kind: KindService},
	"parseKatanaJSONL": {
		input: "{\"request\":{\"method\":\"GET\",\"endpoint\":\"https://example.com/admin\"}}\n",
		want:  "https://example.com/admin", kind: KindEndpoint},
	"parseFfufJSON": {
		input: `{"results":[{"url":"https://example.com/.git/HEAD","status":200,"length":23}]}`,
		want:  "https://example.com/.git/HEAD", kind: KindCandidate},
	"parseArjunJSON": {
		input: `{"https://example.com/search":["debug","admin"]}`,
		// Secret-bearing arjun flows strip the query in
		// ParseFlowOutput redaction, so want is the bare URL;
		// param identity is in Fields (lane F1 fb3 proof).
		want: "https://example.com/search", kind: KindParam},
	"parseX8Lines": {
		input: "param: debug 200 -> 500\nGET https://example.com/ summary\n",
		want:  "debug", kind: KindCandidate},
	"parseNucleiJSONL": {
		input: "{\"template-id\":\"exposed-panel\",\"matched-at\":\"https://example.com/panel\",\"info\":{\"severity\":\"medium\"}}\n",
		want:  "https://example.com/panel", kind: KindCandidate},
	"parseDalfoxJSON": {
		input: `[{"type":"V","data":"https://example.com/?q=%3Cscript%3E"}]`,
		want:  "https://example.com/?q=", kind: KindCandidate},
	"parseSqlmapLog": {
		input: "URL: https://example.com/item?id=1\nParameter: id (GET)\n    Type: boolean-based blind\n",
		want:  "id", kind: KindCandidate},
	"parseGitleaksJSON": {
		input: `[{"RuleID":"generic-api-key","File":"config.js","StartLine":12,"Secret":"fixture-secret-value-123"}]`,
		want:  "generic-api-key@config.js", kind: KindSecret},
	"parseTrufflehogJSON": {
		input: "{\"DetectorName\":\"AWS\",\"Verified\":false,\"Raw\":\"fixture-raw-secret-456\"}\n",
		want:  "trufflehog:AWS", kind: KindSecret},
	"parseInteractshJSON": {
		input: "{\"protocol\":\"dns\",\"full-id\":\"abc123.oast.example\",\"remote-address\":\"192.0.2.99\"}\n",
		want:  "oob:dns:abc123.oast.example", kind: KindCandidate},
	"parseHydraJSON": {
		input: "[443][https-get] host: example.com   login: admin   password: fixture-pass-789\n",
		want:  "example.com|admin", kind: KindCandidate},
	"parseHashcatPotfile": {
		input: "5f4dcc3b5aa765d61d8327deb882cf99:fixture-plain-000\n",
		want:  "cracked:sha256:", kind: KindSecret},
	// family-generic
	"parseHostLines": {
		input: "api.example.com\nwww.example.com\nnot a host line\n",
		want:  "api.example.com", kind: KindHost},
	"parseURLLines": {
		input: "https://example.com/a?x=1\nhttps://example.com/b\n",
		want:  "https://example.com/a", kind: KindEndpoint},
	"parseJSONLines": {
		input: "{\"url\":\"https://example.com/x\",\"template-id\":\"t1\"}\n{\"host\":\"api.example.com\"}\n",
		want:  "https://example.com/x", kind: KindCandidate},
	"parseDNSRecords": {
		input: "api.example.com. 300 IN A 192.0.2.10\nwww.example.com. 300 IN CNAME lb.example.net.\n",
		want:  "api.example.com", kind: KindHost},
	"parsePortLines": {
		input: "api.example.com:443\napi.example.com:80\n",
		want:  "api.example.com:443", kind: KindService},
	"parseCandidateRows": {
		input: "https://example.com/.env exposed\n",
		want:  "https://example.com/.env", kind: KindCandidate},
	// lane N4 naye tools + metasploit aux (twin-recorded shapes
	// replace this synthetic multi-marker fixture at twin proof).
	"parseLaneN4": {
		input: "SHIKARI_MSF_BEGIN\n[+] example.com engine detected alg none vulnerable payload reflection query field introspection enabled\n[!] Found GraphQL at https://example.com/graphql\n[VLN] https://example.com/?q=1\nhttps://example.com/search?q=1\nSHIKARI_MSF_END\n",
		want:  "example.com", kind: ""},
	// NEXT114 P1 dedicated
	"parseGetJSLines": {
		input: "https://example.com/static/app.js?v=2\nhttps://example.com/style.css\n",
		want:  "app.js", kind: KindEndpoint},
	"parseCloudlistJSONL": {
		input: "{\"provider\":\"aws\",\"service\":\"s3\",\"dns_name\":\"lab-backup.s3.amazonaws.com\",\"public\":true}\n",
		want:  "lab-backup.s3.amazonaws.com", kind: KindCandidate},
	"parseCorsyJSON": {
		input: "{\"https://example.com/api/me\":{\"class\":\"Origin reflected\"}}\n",
		want:  "Origin reflected", kind: "candidate:cors"},
	"parseFeroxJSONL": {
		input: "{\"type\":\"response\",\"url\":\"https://example.com/admin\",\"status\":200,\"content_length\":1234}\n",
		want:  "https://example.com/admin", kind: "candidate:exposed-path"},
	"parseS3EnumLines": {
		input: "lab-backup\nlab-assets\n",
		want:  "lab-backup", kind: KindCandidate},
	"parseWhoisLines": {
		input: "Domain Name: EXAMPLE.COM\nRegistrant Organization: Lab Example Pvt Ltd\n",
		want:  "Lab Example", kind: KindContext},
	// NEXT116 P2 dedicated
	"parseArchiveURLLines": {
		input: "https://example.com/item?id=3\nhttps://example.com/backup.sql\n",
		want:  "archived-param", kind: KindEndpoint},
	"parseMassdns": {
		input: "www.example.com. A 192.0.2.10\n",
		want:  "www.example.com", kind: KindHost},
	"parseCewlWords": {
		input: "portal\ninvoice\nadmin\n",
		want:  "target-wordlist", kind: KindContext},
	"parseAssetfinderLines": {
		input: "api.example.com\nsibling.other.test\n",
		want:  "assetfinder-host", kind: KindHost},
	"parseFindomainLines": {
		input: "api.example.com\n[FATAL] source failed\n",
		want:  "findomain-host", kind: KindHost},
	"parseSigsubsLines": {
		input: "[ INF ] sources\napi.example.com\n",
		want:  "sigsubs-host", kind: KindHost},
	"parseSubEXLines": {
		input: "api.example.com\n",
		want:  "search-engine-host", kind: KindHost},
	// NEXT119 P3/P4 dedicated
	"parseUncoverJSON": {
		input: "{\"host\":\"api.example.com\",\"ip\":\"192.0.2.7\",\"port\":8443,\"source\":\"shodan\"}\n",
		want:  "uncover-host", kind: KindHost},
	"parseBannerLine": {
		input: "SSH-2.0-OpenSSH_9.6\n",
		want:  "service-banner", kind: KindContext},
	"parseHarvesterJSON": {
		input: "{\"hosts\":[\"api.example.com:192.0.2.9\"],\"emails\":[\"a@example.com\"]}",
		want:  "harvester-host", kind: KindHost},
	// NEXT148 shape-4 dedicated
	"parseTracerouteHops": {
		input: "traceroute to 127.0.0.1 (127.0.0.1), 2 hops max\n 1  127.0.0.1  0.037 ms\n",
		want:  "127.0.0.1", kind: KindHost},
	"parseUnewLines": {
		input: "https://example.com/a\nhttps://example.com/a\n",
		want:  "https://example.com/a", kind: KindCandidate},
	"parseUrlcrazyLines": {
		input: "examp1e.com registered\n",
		want:  "examp1e.com", kind: KindCandidate},
	"parseWhoisReferral": {
		input: "Registrant Organization: Lab Example\nReferralServer: whois://whois.example.test\n",
		want:  "Lab Example", kind: KindContext},
	// NEXT149 verdict/banner dedicated (asal lab shape)
	"parseCdncheckVerdict": {
		input: "{\"input\":\"cdn.twin.lab\",\"ip\":\"\",\"waf\":true,\"waf_name\":\"amazon\"}\n",
		want:  "amazon", kind: KindHost},
	"parseSwaksFlow": {
		input: "<-  220 twin.lab ESMTP SHIKARI-twin (seeded lab)\n<-  250-twin.lab\n<-  250-STARTTLS\n<-  250 AUTH PLAIN LOGIN\n",
		want:  "twin.lab", kind: KindContext},
	// NEXT167 jq dedicated
	"parseJqArtifactRows": {
		input: "\"api.example.com\"\nnull\n",
		want:  "jq-artifact-row", kind: KindHost},
	// manual-import
	"parseManualImport": {
		input: "operator note: staged pcap reviewed, 3 http objects extracted\n",
		want:  "staged pcap reviewed", kind: KindContext},
}

func fixtureHit(recs []ParsedRecord, fx flowFixture) bool {
	for _, r := range recs {
		if fx.kind != "" && r.Kind != fx.kind {
			continue
		}
		if strings.Contains(r.Value, fx.want) {
			return true
		}
		for _, v := range r.Fields {
			if strings.Contains(v, fx.want) {
				return true
			}
		}
	}
	return false
}

func TestFlowParserRegistryComplete(t *testing.T) {
	impl := FlowParserIDs()
	var registered []string
	for id := range RegisteredParsers {
		registered = append(registered, id)
	}
	sort.Strings(registered)
	if strings.Join(impl, ",") != strings.Join(registered, ",") {
		t.Fatalf("parser impls %v != registered %v", impl, registered)
	}
	for id := range flowParserFixtures {
		if !RegisteredParsers[id] {
			t.Fatalf("fixture for unregistered parser %q", id)
		}
	}
	if len(flowParserFixtures) != len(registered) {
		t.Fatalf("fixtures %d != registered parsers %d: every parser id needs a fixture",
			len(flowParserFixtures), len(registered))
	}
}

func TestEverySeededFlowParserFixtureOrNamedGap(t *testing.T) {
	reg := SeedFlowRegistry()
	audit := AuditFlowParsers(reg)
	t.Logf("flows=%d tools=%d gates=%v byParserClass=%v bound=%d manualGapNamed=%d unbound=%d",
		audit.FlowsTotal, audit.ToolsTotal, audit.ByGateClass, audit.ByParserClass,
		audit.ParserBound, audit.ManualGapNamed, audit.UnboundNonManual)
	if audit.UnboundNonManual != 0 {
		t.Fatalf("non-manual flows without parser implementation: %d", audit.UnboundNonManual)
	}
	if audit.ManualGapUnnamed != 0 {
		t.Fatalf("manual flows without named reason: %d", audit.ManualGapUnnamed)
	}
	if audit.ParserBound+audit.ManualGapNamed != audit.FlowsTotal {
		t.Fatalf("bound %d + gap-named %d != flows %d",
			audit.ParserBound, audit.ManualGapNamed, audit.FlowsTotal)
	}

	fixtureProven, gapNamed := 0, 0
	seenFlows := map[string]bool{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if seenFlows[f.ID] {
				t.Fatalf("duplicate flow id %q", f.ID)
			}
			seenFlows[f.ID] = true
			fx, ok := flowParserFixtures[f.Parser]
			if !ok {
				t.Fatalf("%s: no fixture for parser %q", f.ID, f.Parser)
			}
			if f.Gate == FlowGateManual {
				res := ParseFlowOutput(set.Tool, f, fx.input)
				if res.Status != FlowParseManualGap || len(res.Records) != 0 ||
					!strings.HasPrefix(res.GapReason, "manual:") || f.ManualReason == "" {
					t.Fatalf("%s: manual flow must be named gap with 0 records, got %+v", f.ID, res)
				}
				gapNamed++
				continue
			}
			res := ParseFlowOutput(set.Tool, f, fx.input)
			if res.Status != FlowParseParsed || len(res.Records) == 0 {
				t.Fatalf("%s (%s): fixture input -> status %q records %d, want parsed >=1",
					f.ID, f.Parser, res.Status, len(res.Records))
			}
			// parseJSONLines kind depends on consumer; fixture
			// kind check applies only where the shape fixes it.
			if f.Parser == "parseJSONLines" && !strings.HasPrefix(f.Consumer, "candidate:") {
				fx.kind = ""
			}
			if !fixtureHit(res.Records, fx) {
				t.Fatalf("%s (%s): fixture want %q kind %q not in %+v",
					f.ID, f.Parser, fx.want, fx.kind, res.Records)
			}
			for _, r := range res.Records {
				if r.Source != set.Tool {
					t.Fatalf("%s: record source %q != tool %q", f.ID, r.Source, set.Tool)
				}
			}
			// Empty output is degraded-empty for every
			// executable flow: never parsed, never clean.
			empty := ParseFlowOutput(set.Tool, f, "  \n\n")
			if empty.Status != FlowParseDegradedEmpty || len(empty.Records) != 0 {
				t.Fatalf("%s: empty input -> %+v, want degraded-empty 0 records", f.ID, empty)
			}
			fixtureProven++
		}
	}
	t.Logf("fixture-proven=%d gap-named=%d total=%d", fixtureProven, gapNamed, len(seenFlows))
	if fixtureProven+gapNamed != audit.FlowsTotal {
		t.Fatalf("fixture-proven %d + gap-named %d != flows %d",
			fixtureProven, gapNamed, audit.FlowsTotal)
	}
}

func TestFlowParserStrictShapesNoRecords(t *testing.T) {
	// Format drift must surface as no-records, not invented
	// candidates: strict JSON/XML parsers reject prose.
	cases := []struct{ parser, raw string }{
		{"parseJSONLines", "plain prose, no json here\n"},
		{"parseNucleiJSONL", "{\"matched-at\":\"https://example.com\"}\n"}, // no template-id
		{"parseNmapXML", "not xml at all"},
		{"parseDalfoxJSON", "[]"},
		{"parseGitleaksJSON", "[]"},
		{"parseTrufflehogJSON", "{\"Verified\":true}\n"}, // no detector
	}
	for _, tc := range cases {
		f := ToolFlow{ID: "x.y", Gate: FlowGateAuto, Parser: tc.parser, Consumer: "candidate:test"}
		res := ParseFlowOutput("x", f, tc.raw)
		if res.Status != FlowParseNoRecords || len(res.Records) != 0 {
			t.Errorf("%s raw %q -> %+v, want no-records", tc.parser, tc.raw, res)
		}
	}
	// Unknown parser id is a named gap, never a silent pass.
	f := ToolFlow{ID: "x.y", Gate: FlowGateAuto, Parser: "parseDoesNotExist", Consumer: "evidence"}
	res := ParseFlowOutput("x", f, "anything\n")
	if res.Status != FlowParseUnknownParser || res.GapReason != "no-parser-yet:parseDoesNotExist" {
		t.Errorf("unknown parser -> %+v", res)
	}
}

func TestFlowParserSecretRedaction(t *testing.T) {
	secrets := []string{"fixture-secret-value-123", "fixture-raw-secret-456",
		"fixture-pass-789", "fixture-plain-000"}
	for parser, fx := range flowParserFixtures {
		f := ToolFlow{ID: "x.y", Gate: FlowGateAuto, Parser: parser, Consumer: "candidate:secret",
			Evidence: FlowEvidence{Record: "hash-only", SecretHandling: "hash-only"}}
		res := ParseFlowOutput("x", f, fx.input)
		for _, r := range res.Records {
			blob := r.Value
			for _, v := range r.Fields {
				blob += "|" + v
			}
			for _, s := range secrets {
				if strings.Contains(blob, s) {
					t.Errorf("%s: raw secret %q leaked in record %+v", parser, s, r)
				}
			}
		}
	}
	// Manual-import secret lines are hash-only even without
	// flow-level secret handling.
	f := ToolFlow{ID: "x.y", Gate: FlowGateAuto, Parser: "parseManualImport", Consumer: "evidence"}
	res := ParseFlowOutput("x", f, "api_key = fixture-secret-value-123\nplain note\n")
	for _, r := range res.Records {
		if strings.Contains(r.Value, "fixture-secret-value-123") {
			t.Errorf("manual-import leaked secret: %+v", r)
		}
	}
}

func TestFlowParserDedupAndApproveGateUnchanged(t *testing.T) {
	// Dedup: same host twice = one record.
	f := ToolFlow{ID: "x.y", Gate: FlowGateAuto, Parser: "parseHostLines", Consumer: "asset-store"}
	res := ParseFlowOutput("x", f, "api.example.com\napi.example.com\n")
	if len(res.Records) != 1 {
		t.Fatalf("dedup: got %d records %+v", len(res.Records), res.Records)
	}
	// Approve-gated flows parse fixtures offline; parsing does
	// not approve execution. Gate string is untouched and the
	// flow still needs its approve class at selection time.
	// NEXT39 fixture sach: approve contract bounded bhi
	// maangta hai, parser parity par bhi.
	af := ToolFlow{ID: "x.y", Gate: "approve:payloads", Parser: "parseCandidateRows",
		Consumer: "candidate:xss", Budget: FlowBudget{MaxRequests: 100},
		Evidence: FlowEvidence{Control: "marker-canary-control"}}
	res = ParseFlowOutput("x", af, flowParserFixtures["parseCandidateRows"].input)
	if res.Status != FlowParseParsed || af.Gate != "approve:payloads" {
		t.Fatalf("approve fixture parse: %+v gate %q", res, af.Gate)
	}
}
