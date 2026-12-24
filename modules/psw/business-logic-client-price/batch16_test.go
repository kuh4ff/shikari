package clientprice

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch16PriceFieldFPs(t *testing.T) {
	for _, n := range []string{"creditCardNumber", "taxId", "shippingAddress", "couponCode", "totalCount", "costCenter", "amountOfItems", "payrollAmount2"} {
		_ = n
	}
	for _, n := range []string{"creditCardNumber", "taxId", "shippingAddress", "couponCode", "totalCount", "costCenter", "amountOfItems"} {
		if isPriceField(n) {
			t.Errorf("want %q NOT price-like", n)
		}
	}
	for _, n := range []string{"shippingFee", "taxAmount", "couponDiscount", "creditBalance", "payableAmount"} {
		if !isPriceField(n) {
			t.Errorf("want %q price-like", n)
		}
	}
	if flowClass("/payroll") == "commerce" || flowClass("/cartoon") == "commerce" || flowClass("/buyer-guide") == "commerce" {
		t.Fatal("substring flow FP")
	}
	if flowClass("/checkout") != "commerce" {
		t.Fatal("checkout must be commerce")
	}
}

func TestBatch16QueryParamAndDedup(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/checkout", URL: "https://x.example/checkout?price=1&token=SECRET", Params: []string{"price"}},
		{Method: "GET", Path: "/checkout/confirm", URL: "https://x.example/checkout/confirm", Params: []string{"price"}},
		{Method: "GET", Path: "/api/search", URL: "https://x.example/api/search", JSONFields: []string{"price"}},
	}}
	got, _ := Hunter{}.Run(nil, inv, &core.Scope{Target: "x.example", InScope: []string{"x.example"}})
	if len(got) != 1 {
		t.Fatalf("want 1 deduped query-price candidate, got %+v", got)
	}
	if strings.Contains(got[0].URL, "SECRET") {
		t.Fatalf("query leaked: %s", got[0].URL)
	}
}
