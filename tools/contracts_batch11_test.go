package tools

import "testing"

// Batch11 P129-P136 contracts + parser real shapes (lab 16 Dec).
func TestBatch11Contracts(t *testing.T) {
	want := map[string]string{
		"subjack": "subjack-json", "SubOver": "subover-lines",
		"subzy":  "subzy-json",
		"sslyze": "sslyze-json", "cloudlist": "cloudlist-jsonl",
		"s3scanner": "s3scanner-jsonl", "interactsh-client": "interactsh-jsonl",
	}
	for name, kind := range want {
		c, ok, err := ContractByName(name)
		if err != nil || !ok {
			t.Fatalf("%s contract missing: %v %v", name, ok, err)
		}
		if !c.FeedsHunt || c.ParserKind != kind || len(c.Deps) == 0 || c.RateFlag == "" {
			t.Errorf("%s feeds=%v parser=%s deps=%v rate=%q", name, c.FeedsHunt, c.ParserKind, c.Deps, c.RateFlag)
		}
	}
	// sslyze/cloudlist are context, never candidates.
	for _, name := range []string{"sslyze", "cloudlist"} {
		c, _, _ := ContractByName(name)
		for _, p := range c.Produces {
			if p == KindCandidate {
				t.Errorf("%s must not produce Candidate", name)
			}
		}
	}
}

func TestBatch11Parsers(t *testing.T) {
	parse := func(name, raw string) []ParsedRecord {
		c, _, _ := ContractByName(name)
		return ParseToolOutput(c, raw)
	}
	if recs := parse("subjack", `[{"subdomain":"a.example.com","vulnerable":true,"service":"github"},{"subdomain":"b.example.com","vulnerable":false,"service":""}]`); len(recs) != 1 || recs[0].Kind != KindCandidate {
		t.Fatalf("subjack %v", recs)
	}
	// subzy lab shape: http error row is not a hit.
	if recs := parse("subzy", `[{"subdomain":"a.example.invalid","status":"http error","vulnerable":false}]`); len(recs) != 0 {
		t.Fatalf("subzy %v", recs)
	}
	if recs := parse("SubOver", "[VULNERABLE] a.example.com (github)\n[NOT VULNERABLE] b.example.com\n"); len(recs) != 1 {
		t.Fatalf("subover %v", recs)
	}
	recs := parse("sslyze", `{"server_scan_results":[{"server_location":{"hostname":"h.example.com","port":443},"scan_result":{"tls_1_2_cipher_suites":{"status":"COMPLETED","result":{"accepted_cipher_suites":[{"cipher_suite":{"name":"TLS_AES"}}]}},"heartbleed":{"status":"COMPLETED","result":{"is_vulnerable_to_heartbleed":false}}}}]}`)
	if len(recs) != 1 || recs[0].Kind != KindContext {
		t.Fatalf("sslyze %v", recs)
	}
	if recs := parse("cloudlist", "{\"provider\":\"aws\",\"service\":\"s3\",\"dns_name\":\"api.example.com.\",\"public\":true}\n"); len(recs) != 1 || recs[0].Kind != KindContext {
		t.Fatalf("cloudlist %v", recs)
	}
	// s3scanner lab shape: exists 0 / perm 2 unknown is NOT public;
	// exists 1 + perm_all_users_read 1 is.
	raw := "{\"bucket\":{\"name\":\"fake-zz\",\"exists\":0,\"perm_all_users_read\":2,\"owner_id\":\"123\"}}\n" +
		"{\"bucket\":{\"name\":\"open-bucket\",\"region\":\"us-east-1\",\"exists\":1,\"perm_all_users_read\":1,\"perm_all_users_write\":0,\"owner_id\":\"123\"}}\n" +
		"{\"bucket\":{\"name\":\"closed-bucket\",\"exists\":1,\"perm_all_users_read\":0}}\n"
	if recs := parse("s3scanner", raw); len(recs) != 1 || recs[0].Value != "open-bucket" {
		t.Fatalf("s3scanner %v", recs)
	}
	if recs := parse("interactsh-client", "{\"protocol\":\"dns\",\"full-id\":\"abc.oast.pro\",\"remote-address\":\"203.0.113.7\"}\n"); len(recs) != 1 || recs[0].Kind != KindContext {
		t.Fatalf("interactsh %v", recs)
	}
}
