package authz

import (
	"strings"
	"testing"

	"shikari/core/intercept"
)

func TestSentinelSamePrincipalInvalid(t *testing.T) {
	sr := EvaluateSentinel("test-a", []string{"test-b"},
		map[string]string{"test-a": "fp1", "test-b": "fp1"}, "")
	if sr.State != "invalid-same-principal" {
		t.Fatalf("state %s", sr.State)
	}
	sr = EvaluateSentinel("test-a", []string{"test-b"},
		map[string]string{"test-a": "fp1", "test-b": "fp1"}, "fp1")
	if sr.State != "unknown-route" {
		t.Fatalf("public route must be unknown, got %s", sr.State)
	}
	died := SentinelDiedArms(map[string]string{"test-b": "fp1"}, map[string]string{"test-b": ""})
	if len(died) != 1 {
		t.Fatalf("died %v", died)
	}
}

func TestSemanticDiffRules(t *testing.T) {
	// Volatile body leak (exact-body would miss).
	r := SemanticVerdict(SemanticInput{BaselineStatus: 200, CrossStatus: 200,
		BaselineBody: `{"id":100,"owner":"alice","amount":50,"ts":"2026-12-17T10:00:00Z"}`,
		CrossBody:    `{"id":100,"owner":"alice","amount":50,"ts":"2026-12-17T11:00:00Z"}`,
		GuestStatus:  401, ObjectKnown: true})
	if r.Verdict != "leak" {
		t.Fatalf("volatile leak: %+v", r)
	}
	// Identical empty = uncertain.
	r = SemanticVerdict(SemanticInput{BaselineStatus: 200, CrossStatus: 200, BaselineBody: "{}", CrossBody: "{}"})
	if r.Verdict != "uncertain" {
		t.Fatalf("empty: %+v", r)
	}
	// UUID/gated no control, no marker = uncertain never leak.
	r = SemanticVerdict(SemanticInput{BaselineStatus: 200, CrossStatus: 200,
		BaselineBody: `{"data":"same generic shell content here"}`,
		CrossBody:    `{"data":"same generic shell content here"}`,
		GuestStatus:  401, ObjectKnown: false})
	if r.Verdict != "uncertain" {
		t.Fatalf("unconfirmed ownership: %+v", r)
	}
	// Seeded marker hit.
	r = SemanticVerdict(SemanticInput{BaselineStatus: 200, CrossStatus: 200,
		BaselineBody: `{"title":"shikari-marker-test-a-0123abcd"}`,
		CrossBody:    `{"title":"shikari-marker-test-a-0123abcd","extra":1}`,
		GuestStatus:  401, SeededMarkers: []string{"shikari-marker-test-a-0123abcd"}})
	if r.Verdict != "leak" || !r.SeededHit {
		t.Fatalf("marker: %+v", r)
	}
	// Status only.
	r = SemanticVerdict(SemanticInput{BaselineStatus: 200, CrossStatus: 200,
		BaselineBody: `{"a":"owner private data fields here"}`, CrossBody: `{"b":"totally other content entirely"}`, ObjectKnown: true})
	if r.Verdict == "leak" {
		t.Fatalf("status-only leak: %+v", r)
	}
}

func TestObjectDiscoveryWiden(t *testing.T) {
	req := &intercept.RecordedRequest{
		ID: "req-1", URL: "https://api.example.com/v2/orders/2026?userId=42&slug=my-order-1",
		Headers:   map[string]string{"X-Account-Id": "9001", "Authorization": "Bearer secret"},
		BodyRaw:   `{"order_id":555,"nested":{"docId":"doc-12345"},"variables":{"id":"550e8400-e29b-41d4-a716-446655440000"}}`,
		SessionID: "run:test-a",
	}
	objs := HarvestFromRequest(req)
	byID := map[string]HarvestedObject{}
	for _, o := range objs {
		byID[o.ID] = o
		if o.OwnerAccount != "test-a" {
			t.Fatalf("owner label missing: %+v", o)
		}
	}
	for _, want := range []string{"42", "555", "9001", "550e8400-e29b-41d4-a716-446655440000"} {
		if _, ok := byID[want]; !ok {
			t.Fatalf("missing %s in %+v", want, objs)
		}
	}
	if _, ok := byID["2026"]; ok {
		t.Fatal("year segment harvested as object")
	}
	if byID["550e8400-e29b-41d4-a716-446655440000"].Location != "graphql-variables" {
		t.Fatalf("graphql location %+v", byID["550e8400-e29b-41d4-a716-446655440000"])
	}
	if len(OwnerLabelled([]HarvestedObject{{ID: "1"}})) != 0 {
		t.Fatal("unlabelled must be filtered")
	}
}

func TestVariantURLsAndListScan(t *testing.T) {
	vs := VariantURLs("https://api.example.com/v1/orders/100")
	names := map[string]bool{}
	for _, v := range vs {
		names[v.Name] = true
		if !strings.Contains(v.URL, "100") {
			t.Fatalf("variant lost object id: %s", v.URL)
		}
	}
	if !names["export"] || !names["api-v2"] {
		t.Fatalf("variants %v", names)
	}
	if ScanListBody(`[{"title":"shikari-marker-test-a-ff"}]`, []string{"shikari-marker-test-a-ff"}) == "" {
		t.Fatal("list scan missed marker")
	}
}

func TestWriteBOLAConfirmLane(t *testing.T) {
	state := "original"
	owner := func(method, u string, body []byte) (int, string, error) {
		if method == "GET" {
			return 200, `{"id":"clone1","title":"` + state + `"}`, nil
		}
		state = strings.Trim(string(body), `"`)
		return 200, `{}`, nil
	}
	peer := func(method, u string, body []byte) (int, string, error) {
		state = strings.Trim(string(body), `"`)
		return 200, `{}`, nil
	}
	build := func(v string) []byte { return []byte(`"` + v + `"`) }
	// Unapproved refused, nothing sent.
	r := ConfirmWriteBOLA(WriteBOLARequest{CloneDeclared: true, CloneObjectID: "clone1", OriginalID: "orig1",
		Method: "PATCH", URL: "https://x/orders/clone1", MarkerValue: "pwned", OriginalValue: "original",
		PeerSend: peer, OwnerSend: owner, BuildBody: build})
	if r.Verdict != "refused" || state != "original" {
		t.Fatalf("unapproved: %+v state=%s", r, state)
	}
	r = ConfirmWriteBOLA(WriteBOLARequest{Approved: true, CloneDeclared: true, CloneObjectID: "clone1", OriginalID: "orig1",
		Method: "PATCH", URL: "https://x/orders/clone1", MarkerValue: "pwned", OriginalValue: "original",
		PeerSend: peer, OwnerSend: owner, BuildBody: build})
	if r.Verdict != "confirmed" || !r.Reverted || state != "original" {
		t.Fatalf("confirm+revert: %+v state=%s", r, state)
	}
}

func TestSwapPairIDVariantBodyCells(t *testing.T) {
	eng := &SwapEngine{
		Arms: []SwapArm{{Name: "test-a", Expected: "allow"}, {Name: "test-b", Expected: "deny"}, {Name: "no-session", Expected: "deny"}},
		Templates: []SwapTemplate{{
			ID: "r1", Method: "POST", URL: "https://api.example.com/graphql", OwnerArm: "test-a",
			ObjectID: "100", OtherObjectIDs: []string{"200", "300"},
			ObjectOwners: map[string]string{"200": "test-b"}, // 300 unlabelled: no cell
			Body:         []byte(`{"variables":{"id":"100"}}`), Variants: true,
		}},
	}
	cells := eng.PlanCells()
	var bodyCell, variantCell bool
	for _, c := range cells {
		if c.PairID == "" {
			t.Fatal("cell without pair id")
		}
		if c.ObjectID == "300" {
			t.Fatal("unlabelled object planned")
		}
		if c.ObjectClass == "other" && strings.Contains(string(c.Body), `"200"`) {
			bodyCell = true
		}
		if strings.HasPrefix(c.ObjectClass, "variant:") {
			variantCell = true
		}
	}
	if !bodyCell || !variantCell {
		t.Fatalf("body=%v variant=%v cells=%d", bodyCell, variantCell, len(cells))
	}
}

func TestSwapSentinelInvalidSendsNothing(t *testing.T) {
	sent := 0
	send := func(method, u string, body []byte) *ArmResult {
		sent++
		return &ArmResult{Status: 200, Body: `{"id":100}`}
	}
	eng := &SwapEngine{
		Arms:      []SwapArm{{Name: "test-a", Expected: "allow", Send: send}, {Name: "test-b", Expected: "deny", Send: send}},
		Templates: []SwapTemplate{{ID: "r1", Method: "GET", URL: "https://x/orders/100", OwnerArm: "test-a", ObjectID: "100"}},
		OwnerArm:  "test-a",
		IdentityProbe: func(phase string) map[string]string {
			return map[string]string{"test-a": "fp", "test-b": "fp", "no-session": ""}
		},
	}
	sum, cells, _ := eng.Run()
	if sent != 0 || sum.SentinelState != "invalid-same-principal" {
		t.Fatalf("sent=%d state=%s", sent, sum.SentinelState)
	}
	for _, c := range cells {
		if c.Verdict != "invalid" {
			t.Fatalf("cell verdict %s", c.Verdict)
		}
	}
}
