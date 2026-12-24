package clientprice

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestRemainingBPriceTokensAndFlow(t *testing.T) {
	for _, n := range []string{"payableAmount", "mrp", "shippingFee", "grand_total"} {
		if !isPriceField(n) {
			t.Errorf("want %q price-like", n)
		}
	}
	for _, n := range []string{"quantity", "unitCount", "username"} {
		if isPriceField(n) {
			t.Errorf("want %q not price-like", n)
		}
	}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Path: "/donate", URL: "https://x.example/donate", Forms: []discovery.Form{{Action: "/donate", Method: "POST", Inputs: []string{"amount"}}}},
		{Path: "/checkout", URL: "https://x.example/checkout", Forms: []discovery.Form{{Action: "/checkout", Method: "POST", Inputs: []string{"payableAmount"}}}},
	}}
	got, skips := Hunter{}.Run(nil, inv, &core.Scope{Target: "x.example", InScope: []string{"x.example"}})
	if len(got) != 1 || len(skips) == 0 {
		t.Fatalf("want 1 commerce candidate + intended skip, got %+v %v", got, skips)
	}
}
