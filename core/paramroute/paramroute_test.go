package paramroute

import "testing"

func TestTokens(t *testing.T) {
	cases := map[string][]string{
		"userId":       {"user", "id"},
		"user_id":      {"user", "id"},
		"URLValue":     {"url", "value"},
		"X-CSRF-Token": {"x", "csrf", "token"},
		"address2":     {"address", "2"},
		"valid":        {"valid"},
		"curl":         {"curl"},
	}
	for in, want := range cases {
		got := Tokens(in)
		if len(got) != len(want) {
			t.Fatalf("Tokens(%q)=%v want %v", in, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("Tokens(%q)=%v want %v", in, got, want)
			}
		}
	}
}

// The substring classifier's false positives must stay dead:
// valid/grid/paid are not object ids, curl is not url-like,
// page is pagination not file-path.
func TestClassifyKillsSubstringFPs(t *testing.T) {
	for _, name := range []string{"valid", "grid", "paid", "curl", "page", "identity", "video"} {
		r := Classify(Input{Name: name, Value: "2"})
		if r.Class == ClassObjectID || r.Class == ClassURLLike || r.Class == ClassFilePath {
			t.Errorf("%s classified %s (%s), want no specific spray class", name, r.Class, r.Reason)
		}
	}
	if r := Classify(Input{Name: "page", Value: "2"}); r.Class != ClassEnum {
		t.Errorf("page=%s want enum", r.Class)
	}
}

func TestClassifyRouting(t *testing.T) {
	cases := []struct {
		in    Input
		class Class
	}{
		{Input{Name: "userId", Value: "42"}, ClassObjectID},
		{Input{Name: "order_id"}, ClassObjectID},
		{Input{Name: "id", Location: "graphql-arg", Path: "/graphql"}, ClassGraphQL},
		{Input{Name: "redirect_uri", Value: "https://evil.example/"}, ClassRedirect},
		{Input{Name: "next", Value: "/dashboard"}, ClassRedirect},
		{Input{Name: "callbackUrl", Value: "https://x.example/hook"}, ClassURLLike},
		{Input{Name: "imageUrl"}, ClassURLLike},
		{Input{Name: "q", Value: "shoes"}, ClassSearchText},
		{Input{Name: "search"}, ClassSearchText},
		{Input{Name: "file", Value: "../../etc/passwd"}, ClassFilePath},
		{Input{Name: "template"}, ClassFilePath},
		{Input{Name: "password"}, ClassSecret},
		{Input{Name: "accessToken"}, ClassSecret},
		{Input{Name: "apiKey"}, ClassSecret},
		{Input{Name: "otp"}, ClassSecret},
		{Input{Name: "amount", Value: "10.00"}, ClassAmount},
		{Input{Name: "email", Path: "/login"}, ClassEmail},
		{Input{Name: "status"}, ClassEnum},
		{Input{Name: "avatar", Location: "form"}, ClassUpload},
		{Input{Name: "zzz"}, ClassAny},
	}
	for _, tc := range cases {
		if r := Classify(tc.in); r.Class != tc.class {
			t.Errorf("Classify(%+v)=%s (%s) want %s", tc.in, r.Class, r.Reason, tc.class)
		}
	}
}

// Search params must feed the reflective/injectable hunter
// contracts — the old "search" class matched no contract.
func TestSearchFeedsContracts(t *testing.T) {
	r := Classify(Input{Name: "q"})
	found := map[string]bool{}
	for _, c := range r.RouteClasses {
		found[c] = true
	}
	if !found["reflective"] || !found["injectable"] {
		t.Fatalf("search route classes %v, want reflective+injectable", r.RouteClasses)
	}
	if r.LegacyClass != "search" {
		t.Fatalf("legacy=%q want search", r.LegacyClass)
	}
}

// Secret params get zero families and zero budget: no spray.
func TestSecretNoSpray(t *testing.T) {
	r := Classify(Input{Name: "password", Value: "hunter2"})
	if len(r.Families) != 0 || len(r.RouteClasses) != 0 || r.Budget != 0 {
		t.Fatalf("secret route %+v must carry no families/classes/budget", r)
	}
}

// Object-id routes demand a session pair (own test-a/test-b),
// never stranger enumeration.
func TestObjectIDNeedsPair(t *testing.T) {
	if r := Classify(Input{Name: "accountId"}); !r.NeedsSessionPair {
		t.Fatal("object-id route must set NeedsSessionPair")
	}
}

func TestClassifyAssetKey(t *testing.T) {
	cases := map[string]Class{
		"a.example.com/fetch?url=https://x": ClassURLLike,
		"a.example.com/orders?orderId=9":    ClassObjectID,
		"a.example.com/search?q=shoes":      ClassSearchText,
		"a.example.com/list?page=2":         ClassEnum,
		"a.example.com/list?valid=1":        ClassAny,
		"url-like:a.example.com/x?u=1":      ClassURLLike,
		"a.example.com/graphql":             ClassGraphQL,
		"a.example.com/login":               ClassAuth,
	}
	for key, want := range cases {
		if r := ClassifyAssetKey(key); r.Class != want {
			t.Errorf("ClassifyAssetKey(%q)=%s (%s) want %s", key, r.Class, r.Reason, want)
		}
	}
}

func TestRouteParamsDistinctBudgetOrder(t *testing.T) {
	routes := RouteParams([]string{"q", "userId", "q", "page", ""}, "/api/search")
	if len(routes) != 3 {
		t.Fatalf("distinct routes=%d want 3: %v", len(routes), routes)
	}
	if routes[0].Name != "userId" {
		t.Fatalf("highest budget first, got %v", routes)
	}
	counts := ClassCounts(routes)
	if counts["object-id"] != 1 || counts["search-text"] != 1 || counts["enum"] != 1 {
		t.Fatalf("counts=%v", counts)
	}
}
