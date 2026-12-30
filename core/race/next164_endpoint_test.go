package race

import "testing"

// NEXT164: ledger endpoint query/fragment/userinfo kabhi
// nahi le jaata; khaali/unparsable par "" (gap named).
func TestNext164RaceEndpointOf(t *testing.T) {
	if got := raceEndpointOf([]RequestSpec{{URL: "https://user:pass@example.test/api/coupon?token=abc#frag"}}); got != "https://example.test/api/coupon" {
		t.Fatalf("endpoint strip galat: %q", got)
	}
	if got := raceEndpointOf(nil); got != "" {
		t.Fatalf("nil specs want empty got %q", got)
	}
	if got := raceEndpointOf([]RequestSpec{{URL: "/relative"}}); got != "" {
		t.Fatalf("relative want empty got %q", got)
	}
}
