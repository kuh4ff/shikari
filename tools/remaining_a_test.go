package tools

import "testing"

func TestRemainingADNSReconAXFR(t *testing.T) {
	recs, err := ParseDnsreconJSON([]byte(`[{"domain":"example.com","type":"AXFR"},{"domain":"www.example.com","type":"A","address":"192.0.2.1"}]`), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range recs {
		if r.Kind == KindCandidate && r.Fields["axfr_records"] == "1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("AXFR candidate missing: %+v", recs)
	}
}
