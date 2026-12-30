package external

import "testing"

// NEXT125: real tlsx JSON (twin journal 28 Dec) carries
// "port":"8443" as a STRING and host without port. Parser read
// port as float64 only and RunTLSX matched host against the
// host:port input set, so 2 answered probes became
// "0 hosts answered". Same host on two ports = two results.
func TestNext125TLSXRealShape(t *testing.T) {
	out := []byte(`{"host":"localhost","ip":"127.0.0.1","port":"8443","tls_version":"tls13","cipher":"TLS_AES_128_GCM_SHA256","self_signed":true,"subject_an":["localhost","admin.localhost","internal.localhost","vault.internal.localhost"]}
{"host":"localhost","ip":"127.0.0.1","port":"9443","tls_version":"tls12","expired":true,"self_signed":true,"mismatched":true,"subject_an":["legacy.other.localhost"]}
`)
	res := parseTLSX(out)
	if len(res) != 2 {
		t.Fatalf("want 2 results (same host, two ports), got %d: %+v", len(res), res)
	}
	if res[0].Port != 8443 || res[1].Port != 9443 {
		t.Fatalf("string port not parsed: %+v", res)
	}
	if !res[1].Expired || !res[1].Mismatched {
		t.Fatalf("weak flags lost: %+v", res[1])
	}
	if len(res[0].SANs) != 4 {
		t.Fatalf("SANs lost: %+v", res[0])
	}
}
