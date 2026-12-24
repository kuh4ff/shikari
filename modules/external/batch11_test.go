package external

import (
	"strings"
	"testing"
)

// Batch11 P133-P136 external runner truth.
func TestBatch11SSLyzeParseAndArgv(t *testing.T) {
	argv := strings.Join(sslyzeArgv("/tmp/x.json", "h.example.com"), " ")
	for _, want := range []string{"--json_out /tmp/x.json", "--certinfo", "--tlsv1_2", "h.example.com:443"} {
		if !strings.Contains(argv, want) {
			t.Errorf("sslyze argv missing %q: %s", want, argv)
		}
	}
	for _, banned := range []string{"--regular", "--robot", "--update_trust_stores"} {
		if strings.Contains(argv, banned) {
			t.Errorf("sslyze argv must never pin %s", banned)
		}
	}
	recs, err := parseSSLyze([]byte(`{"server_scan_results":[{"server_location":{"hostname":"h.example.com","port":443},"scan_result":{"tls_1_0_cipher_suites":{"status":"COMPLETED","result":{"accepted_cipher_suites":[{}]}},"tls_1_3_cipher_suites":{"status":"COMPLETED","result":{"accepted_cipher_suites":[{}]}},"heartbleed":{"status":"COMPLETED","result":{"is_vulnerable_to_heartbleed":true}}}}]}`))
	if err != nil || len(recs) != 1 || len(recs[0].WeakProtos) != 1 || !recs[0].Heartbleed {
		t.Fatalf("sslyze parse %v %v", recs, err)
	}
	if _, err := parseSSLyze([]byte(`{"server_scan_results":[]}`)); err == nil {
		t.Fatal("empty sslyze results must error, never clean")
	}
}

func TestBatch11CloudS3InteractshArgv(t *testing.T) {
	if got := strings.Join(cloudlistArgvWithConfig("cloudlist", "o.json", ""), " "); !strings.Contains(got, "-duc") || !strings.Contains(got, "-ep") {
		t.Fatalf("cloudlist argv must pin -duc -ep: %s", got)
	}
	if got := strings.Join(s3scannerArgv("s3scanner", "b.txt"), " "); !strings.Contains(got, "-threads 2") || strings.Contains(got, "-enumerate") {
		t.Fatalf("s3scanner argv: %s", got)
	}
	// Lab real shape: nested bucket, exists/perm tri-state.
	out := []byte("{\"bucket\":{\"name\":\"fake-zz\",\"exists\":0,\"perm_all_users_read\":2,\"owner_id\":\"999\"}}\n" +
		"{\"bucket\":{\"name\":\"open-bucket\",\"exists\":1,\"perm_all_users_read\":1,\"owner_id\":\"999\"}}\n" +
		"{\"bucket\":{\"name\":\"unknown-bucket\",\"exists\":1,\"perm_all_users_read\":2}}\n")
	if pub := parseS3Scanner(out); len(pub) != 1 || pub[0] != "open-bucket" {
		t.Fatalf("s3scanner public=%v", pub)
	}
	argv := strings.Join(interactshClientArgv("interactsh-client", "oast.example", "o.jsonl", "p.txt"), " ")
	if !strings.Contains(argv, "-auth=false") || !strings.Contains(argv, "-duc") || !strings.Contains(argv, "-pi 5") {
		t.Fatalf("interactsh argv must pin -auth=false -duc -pi 5: %s", argv)
	}
}
