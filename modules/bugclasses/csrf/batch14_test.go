package csrf

import (
	"strings"
	"testing"

	"shikari/discovery"
)

func TestBatch14CSRFTokenShapesDedupSearch(t *testing.T) {
	if !hasAntiCSRFToken([]string{"csrfToken"}) || !hasAntiCSRFToken([]string{"_csrfToken"}) {
		t.Fatal("camelCase token names must count")
	}
	if hasAntiCSRFToken([]string{"csrf_token_old", "token_hint"}) {
		t.Fatal("token-prefixed names must not count")
	}
	form := discovery.Form{Action: "/settings", Method: "POST", Inputs: []string{"email"}}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/a", URL: "https://x.test/a", Forms: []discovery.Form{form}},
		{Method: "GET", Path: "/b", URL: "https://x.test/b", Forms: []discovery.Form{form}},
		{Method: "GET", Path: "/search", URL: "https://x.test/search", Forms: []discovery.Form{
			{Action: "/search", Method: "POST", Inputs: []string{"q"}},
		}},
		{Method: "GET", Path: "/account/delete", URL: "https://x.test/account/delete", Params: []string{"id"}},
	}}
	got, _ := Hunter{}.Run(nil, inv, nil)
	if len(got) != 2 {
		t.Fatalf("want deduped form note + GET delete note, got %+v", got)
	}
	for _, cd := range got {
		if !strings.Contains(cd.Proof, "NOT chain-eligible") {
			t.Fatalf("identify proof must say NOT chain-eligible: %+v", cd)
		}
	}
}
