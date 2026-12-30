package discovery

// NEXT127 FAIL-probe pehle: profile score tha hi nahi --
// hypothesis wajah sirf paramroute class, surface order
// profile-blind. Ye test pehle compile FAIL hua
// (undefined: ProfileScore/ProfileIndex/ProfileKeyForEndpoint),
// phir implementation ke baad PASS.

import (
	"strings"
	"testing"
)

func next127Inv() Inventory {
	return Inventory{Target: "example.test", Endpoints: []Endpoint{
		{Method: "GET", Path: "/api/orders/123", URL: "https://example.test/api/orders/123?amount=1",
			Params: []string{"amount"}, Kind: "api", Auth: true, AuthRoles: []string{"test-a", "test-b"}},
		{Method: "GET", Path: "/search", URL: "https://example.test/search?q=x",
			Params: []string{"q"}, Kind: "route"},
		{Method: "GET", Path: "/cb", URL: "https://example.test/cb?token=x",
			Params: []string{"token"}, Kind: "route"},
		{Method: "GET", Path: "/", URL: "https://example.test/", Kind: "route"},
	}}
}

func TestNext127ProfileScoreCombos(t *testing.T) {
	profiles, _ := BuildProfiles(next127Inv())
	idx := ProfileIndex(next127Inv())
	if len(idx) != len(profiles) {
		t.Fatalf("ProfileIndex %d != profiles %d", len(idx), len(profiles))
	}
	orders, ok := idx[ProfileKeyForEndpoint(next127Inv().Endpoints[0])]
	if !ok {
		t.Fatalf("orders profile key match nahi: %v", idx)
	}
	score, reasons := ProfileScore(orders)
	joined := strings.Join(reasons, ",")
	for _, want := range []string{"auth-required", "auth-pair-seen", "combo:object-id+financial", "combo:object-id+auth-pair"} {
		if !strings.Contains(joined, want) {
			t.Errorf("orders wajah me %q nahi: %s", want, joined)
		}
	}
	search, _ := ProfileScore(idx[ProfileKeyForEndpoint(next127Inv().Endpoints[1])])
	home, _ := ProfileScore(idx[ProfileKeyForEndpoint(next127Inv().Endpoints[3])])
	if score <= search || search <= home {
		t.Errorf("score kram orders=%d search=%d home=%d, want orders>search>home", score, search, home)
	}
	// Deterministic: dobara wahi score+wajah.
	s2, r2 := ProfileScore(orders)
	if s2 != score || strings.Join(r2, ",") != joined {
		t.Errorf("determinism toota: %d/%v vs %d/%v", score, reasons, s2, r2)
	}
}

func TestNext127ProfileScoreSecretSprayZero(t *testing.T) {
	idx := ProfileIndex(next127Inv())
	cb := idx[ProfileKeyForEndpoint(next127Inv().Endpoints[2])]
	score, reasons := ProfileScore(cb)
	if !strings.Contains(strings.Join(reasons, ","), "secret-noted-spray-0") {
		t.Errorf("secret wajah named nahi: %v", reasons)
	}
	search, _ := ProfileScore(idx[ProfileKeyForEndpoint(next127Inv().Endpoints[1])])
	if score >= search {
		t.Errorf("secret-only endpoint score %d >= search %d -- spray surface upar gaya", score, search)
	}
	if score != 0 {
		t.Errorf("secret-only endpoint score %d, want 0 (state-changing hint bhi secret se nahi)", score)
	}
}
