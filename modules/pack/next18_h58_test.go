package pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// NEXT18 H58 primary probe pins. Pehle H58 ka primary probe tha
// hi nahi (hardcoded not-wired skip, sirf altflow census
// alternate). Ab inventory-only primary hai, pack presence bar
// par: NHI/key surface present -> Info custody note + ran;
// surface absent -> named no-surface skip. Census counts alone
// (named accounts) kabhi ran nahi mint karte -- wo alternate ko
// relabel karna hota. Secret value kabhi candidate me nahi.

func h58Scope() *core.Scope {
	return &core.Scope{Target: "x.example", InScope: []string{"x.example"},
		Accounts: []string{"test-a", "test-b"}}
}

func h58Cands(cands []core.Candidate) []core.Candidate {
	var out []core.Candidate
	for _, cd := range cands {
		if cd.Module == "h58_census" {
			out = append(out, cd)
		}
	}
	return out
}

func TestNext18H58TokenRouteRuns(t *testing.T) {
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/token", URL: "https://x.example/api/token", Subdomain: "x.example"},
		{Method: "GET", Path: "/", URL: "https://x.example/", Subdomain: "x.example"},
	}}
	cands, skips := RunInventory(nil, inv, h58Scope())
	got := h58Cands(cands)
	if len(got) != 1 {
		t.Fatalf("h58_census candidates=%d want 1 (%v)", len(got), cands)
	}
	if got[0].Severity != "Info" || got[0].CWE != "CWE-798" {
		t.Fatalf("H58 note must stay Info/catalog-CWE: %+v", got[0])
	}
	if !strings.Contains(got[0].Proof, "2 named account(s)") ||
		!strings.Contains(got[0].Proof, "no key was read, used, or validity-checked") {
		t.Fatalf("H58 proof census/gate sach gayab: %q", got[0].Proof)
	}
	for _, sk := range skips {
		if strings.HasPrefix(sk, "h58:") {
			t.Fatalf("surface present par h58 skip line jhooth hai: %q", sk)
		}
	}
}

func TestNext18H58NoSurfaceSkipsDespiteNamedAccounts(t *testing.T) {
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/search", URL: "https://x.example/api/search", Subdomain: "x.example", Params: []string{"q"}},
		{Method: "GET", Path: "/tokenize", URL: "https://x.example/tokenize", Subdomain: "x.example"},
		{Method: "GET", Path: "/tokens-guide", URL: "https://x.example/tokens-guide", Subdomain: "x.example"},
		{Method: "POST", Path: "/login", URL: "https://x.example/login", Subdomain: "x.example",
			Forms: []discovery.Form{{Action: "/login", Method: "POST", Inputs: []string{"username", "password", "csrf_token"}}}},
	}}
	cands, skips := RunInventory(nil, inv, h58Scope())
	if got := h58Cands(cands); len(got) != 0 {
		t.Fatalf("no-surface par h58 candidate fake hai: %v", got)
	}
	found := ""
	for _, sk := range skips {
		if strings.HasPrefix(sk, "h58:") {
			found = sk
		}
	}
	if !strings.Contains(found, "no NHI/key-custody surface") ||
		!strings.Contains(found, "(no-surface)") ||
		!strings.Contains(found, "2 named account(s)") ||
		!strings.Contains(found, "never clean custody") {
		t.Fatalf("h58 no-surface skip sach gayab: %q", found)
	}
	if strings.Contains(found, "not wired") {
		t.Fatalf("purana not-wired jhooth ab bhi hai: %q", found)
	}
}

func TestNext18H58QuerySecretNameOnlyValueNeverStored(t *testing.T) {
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/data", URL: "https://x.example/api/data?api_key=SECRETVALUE123", Subdomain: "x.example", Params: []string{"api_key"}},
		{Method: "POST", Path: "/api/hook", URL: "https://x.example/api/hook", Subdomain: "x.example", JSONFields: []string{"webhook_secret", "name"}},
		// H15 ka surface hai, H58 double-claim nahi karega.
		{Method: "POST", Path: "/oauth/token", URL: "https://x.example/oauth/token", Subdomain: "x.example"},
	}}
	cands, _ := RunInventory(nil, inv, h58Scope())
	got := h58Cands(cands)
	if len(got) != 2 {
		t.Fatalf("h58 candidates=%d want 2 (query-secret + body-secret, oauth/token excluded): %v", len(got), got)
	}
	for _, cd := range got {
		if strings.Contains(cd.URL, "SECRETVALUE123") || strings.Contains(cd.Proof, "SECRETVALUE123") ||
			strings.Contains(cd.Title, "SECRETVALUE123") {
			t.Fatalf("secret value candidate me leak: %+v", cd)
		}
	}
	joined := got[0].Title + "|" + got[1].Title
	if !strings.Contains(joined, "query string (api_key") ||
		!strings.Contains(joined, "request body (webhook_secret") {
		t.Fatalf("custody transport class galat: %q", joined)
	}
}

func TestNext18H58OutOfScopeOnlySkips(t *testing.T) {
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api-keys", URL: "https://other.example/api-keys", Subdomain: "other.example"},
	}}
	cands, skips := RunInventory(nil, inv, h58Scope())
	if got := h58Cands(cands); len(got) != 0 {
		t.Fatalf("OOS surface noted: %v", got)
	}
	found := false
	for _, sk := range skips {
		if strings.HasPrefix(sk, "h58:") && strings.Contains(sk, "out-of-scope") {
			found = true
		}
	}
	if !found {
		t.Fatalf("OOS-only h58 skip named nahi: %v", skips)
	}
}

func TestNext18H58SecretNameTable(t *testing.T) {
	for _, name := range []string{"api_key", "X-Api-Key", "access_token", "client_secret", "token", "bot_token"} {
		if !h58SecretName(name) {
			t.Fatalf("%q secret-shaped hona chahiye", name)
		}
	}
	for _, name := range []string{"csrf_token", "xsrf_token", "password", "q", "monkey", "keyboard", "tokenize"} {
		if h58SecretName(name) {
			t.Fatalf("%q secret-shaped nahi hai", name)
		}
	}
	for seg, want := range map[string]string{
		"api-keys": "key-management", "service-accounts": "key-management",
		"webhooks": "webhook", "token": "token", "credentials": "credential",
		"bots": "bot", "tokenize": "", "tokens-guide": "", "keyboard": "", "keys": "",
	} {
		if got := h58RouteClass(seg); got != want {
			t.Fatalf("h58RouteClass(%q)=%q want %q", seg, got, want)
		}
	}
}
