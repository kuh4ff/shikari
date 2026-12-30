package pack

// NEXT127: surface ordering profile score padhti hai --
// param-heavy plain API page object-id+financial+auth-pair
// route se pehle budget nahi khayegi.

import (
	"testing"

	"shikari/discovery"
)

func TestNext127SurfaceOrderProfileScore(t *testing.T) {
	ResetSurfaceSelections()
	inv := discovery.Inventory{Target: "example.test", Endpoints: []discovery.Endpoint{
		// Plain API, 5 any-param: purana score 80+10=90.
		{Method: "GET", Path: "/api/plain", URL: "https://example.test/api/plain",
			Params: []string{"a", "b", "c", "d", "e"}, Kind: "api"},
		// Route par object-id+financial+auth+pair: purana
		// score 40+20+20+4=84 -- profile bina peeche tha.
		{Method: "GET", Path: "/orders", URL: "https://example.test/orders?order_id=1&amount=2",
			Params: []string{"order_id", "amount"}, Kind: "route", Auth: true,
			AuthRoles: []string{"test-a", "test-b"}},
		{Method: "GET", Path: "/", URL: "https://example.test/",
			Params: []string{"q"}, Kind: "route"},
	}}
	eps := huntSurfaceEndpoints(inv, "next127-runner")
	if len(eps) != 3 {
		t.Fatalf("selected %d, want 3", len(eps))
	}
	if eps[0].Path != "/orders" {
		t.Fatalf("pehla endpoint %s, want /orders (profile score jeeta)", eps[0].Path)
	}
	if eps[len(eps)-1].Path != "/" {
		t.Fatalf("aakhri endpoint %s, want homepage /", eps[len(eps)-1].Path)
	}
	sels := SurfaceSelections()
	if len(sels) != 1 || sels[0].ProfileScoredEndpoints != 3 || sels[0].TopProfileScore <= 0 {
		t.Fatalf("selection me profile hisaab nahi: %+v", sels)
	}
}
