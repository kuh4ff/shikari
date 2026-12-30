package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT126 profile offline charan: FAIL probe pehle -- profile
// tha hi nahi, hypothesis wajah sirf paramroute class thi.
func TestNext126ProfileOffline(t *testing.T) {
	inv := Inventory{Endpoints: []Endpoint{
		{Method: "GET", Path: "/api/orders/{id}", URL: "https://example.test/api/orders/123?order_id=987654321&api_key=SECRETVALUE123", Params: []string{"order_id", "api_key"}, Auth: true, AuthRoles: []string{"test-a", "test-b"}, Kind: "api", Protocol: "rest", Sources: []string{"katana"}},
		{Method: "POST", Path: "/api/pay/confirm", URL: "https://example.test/api/pay/confirm", JSONFields: []string{"amount"}, Kind: "api", Protocol: "rest"},
		{Method: "GET", Path: "/static/app.js", URL: "https://example.test/static/app.js", Kind: "static"},
		{Method: "/api/chats/102", Path: "", URL: "https://example.test/api/chats/102", Kind: "api", Protocol: "rest"},
		{Method: "GET", Path: "/search", URL: "https://example.test/search?q=hello", Params: []string{"q"}, Kind: "route"},
	}}
	profiles, sum := BuildProfiles(inv)
	if sum.Profiles != 4 || sum.StaticSkipped != 1 || sum.Total != 5 {
		t.Fatalf("hisaab galat: %+v profiles=%d", sum, len(profiles))
	}
	if sum.AuthRequired != 1 || sum.AuthUnknown != 3 {
		t.Fatalf("auth hisaab galat (offline anon-ok daava kabhi nahi): %+v", sum)
	}
	var orders *EndpointProfile
	for i := range profiles {
		if strings.Contains(profiles[i].PathTemplate, "orders") {
			orders = &profiles[i]
		}
		if profiles[i].Stage != "offline" || profiles[i].LiveEnriched {
			t.Fatalf("offline charan jhootha live daava: %+v", profiles[i])
		}
		if len(profiles[i].Provenance) == 0 || profiles[i].Confidence == "" {
			t.Fatalf("provenance/confidence khaali: %+v", profiles[i])
		}
	}
	if orders == nil || orders.AuthState != "auth-required" {
		t.Fatalf("orders profile galat: %+v", orders)
	}
	foundSecret := false
	for _, p := range orders.Params {
		if p.Name == "api_key" {
			foundSecret = true
			if p.Route.Budget != 0 || len(p.Route.Families) != 0 {
				t.Fatalf("secret param spray route: %+v", p.Route)
			}
		}
		if p.Name == "order_id" && p.ObjectTypeHint != "order" {
			t.Fatalf("object hint galat: %+v", p)
		}
	}
	if !foundSecret {
		t.Fatalf("secret param note gayab: %+v", orders.Params)
	}
	// profiles.jsonl hash-chained, observed value kabhi nahi.
	dir := t.TempDir()
	n, err := WriteProfiles(dir, profiles)
	if err != nil || n != 4 {
		t.Fatalf("WriteProfiles n=%d err=%v", n, err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "profiles.jsonl"))
	if strings.Contains(string(data), "SECRETVALUE123") || strings.Contains(string(data), "987654321") {
		t.Fatalf("observed value profile me leak:\n%s", data)
	}
	loaded, verify, corrupt, err := ReadProfiles(dir)
	if err != nil || corrupt != 0 || !verify.OK || len(loaded) != 4 {
		t.Fatalf("ReadProfiles len=%d corrupt=%d verify=%+v err=%v", len(loaded), corrupt, verify, err)
	}
	if err := AssertProfileAccounting(loaded); err != nil {
		t.Fatalf("accounting: %v", err)
	}
	// Supersede: wahi endpoint dobara likho, distinct gin-ti wahi.
	if _, err := WriteProfiles(dir, profiles[:1]); err != nil {
		t.Fatal(err)
	}
	loaded2, verify2, _, _ := ReadProfiles(dir)
	if !verify2.OK || len(FoldProfiles(loaded2)) != 4 {
		t.Fatalf("fold distinct galat: rows=%d folded=%d verify=%+v", len(loaded2), len(FoldProfiles(loaded2)), verify2)
	}
}
