package clientprice

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestIsPriceField(t *testing.T) {
	for _, name := range []string{"price", "Total", "amount", "discount", "unit_price"} {
		if !isPriceField(name) {
			t.Errorf("want %q price-like", name)
		}
	}
	for _, name := range []string{"quantity", "username", "productId", "colour"} {
		if isPriceField(name) {
			t.Errorf("want %q NOT price-like", name)
		}
	}
}

func TestHunterRun(t *testing.T) {
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/cart", URL: "http://127.0.0.1/cart", Forms: []discovery.Form{{Action: "/cart", Method: "POST", Inputs: []string{"productId", "quantity", "price"}}}},
		{Method: "GET", Path: "/search", URL: "http://127.0.0.1/search", Forms: []discovery.Form{{Action: "/search", Method: "GET", Inputs: []string{"q"}}}},
	}}
	scope := &core.Scope{Target: "127.0.0.1"}
	got, _ := Hunter{}.Run(nil, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_business-logic-client-price" || cd.Severity != "Info" || cd.ID != "EV-PSW03-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(nil, cd); ok {
		t.Fatal("identify hunter must not reconfirm")
	}
	m := Hunter{}.Meta()
	if m.ID != "PSW03" || m.Mode != "identify" {
		t.Fatalf("bad meta: %+v", m)
	}
}
