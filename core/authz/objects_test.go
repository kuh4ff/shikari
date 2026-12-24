package authz

// objects_test.go — harvester + substitution tests (DESIGN §4.8).

import (
	"strings"
	"testing"
	"time"

	"shikari/core/intercept"
)

func TestHarvestExactDistinctIDs(t *testing.T) {
	// Responses containing numeric IDs + UUIDs + slugs must
	// yield exactly the distinct IDs (dedup asserted).
	text := `{"id":123,"user_id":456,"order_id":123,"uuid":"550e8400-e29b-41d4-a716-446655440000","slug":"my-order-42","ref":"QUJDREVGR0hJSktMTU5PUFFSUw=="}` +
		`{"id":123,"uuid":"550E8400-E29B-41D4-A716-446655440000"}`
	got := DedupObjects(HarvestFromText(text, "req-1", "A", "2026-12-01T00:00:00Z"))
	byKind := map[string]map[string]bool{}
	for _, o := range got {
		if byKind[o.Kind] == nil {
			byKind[o.Kind] = map[string]bool{}
		}
		byKind[o.Kind][o.ID] = true
	}
	// numeric: 123 (id + order_id dedup), 456.
	if len(byKind[KindNumeric]) != 2 || !byKind[KindNumeric]["123"] || !byKind[KindNumeric]["456"] {
		t.Errorf("numeric IDs = %v, want {123 456}", byKind[KindNumeric])
	}
	// uuid: one distinct (case-insensitive dedup).
	if len(byKind[KindUUID]) != 1 || !byKind[KindUUID]["550e8400-e29b-41d4-a716-446655440000"] {
		t.Errorf("UUIDs = %v, want 1 distinct", byKind[KindUUID])
	}
	// slug + base64 ref.
	if !byKind[KindSlug]["my-order-42"] {
		t.Errorf("slugs = %v, want my-order-42", byKind[KindSlug])
	}
	if !byKind[KindBase64]["QUJDREVGR0hJSktMTU5PUFFSUw=="] {
		t.Errorf("base64 refs = %v, want the ref value", byKind[KindBase64])
	}
	// Total distinct rows.
	if len(got) != 5 {
		t.Errorf("distinct objects = %d, want 5 (2 numeric + 1 uuid + 1 slug + 1 base64)", len(got))
	}
}

func TestHarvestFromRequestURL(t *testing.T) {
	req := &intercept.RecordedRequest{
		ID: "req-9", Ts: time.Now(), SessionID: "test:A",
		Method: "GET", URL: "http://127.0.0.1/api/users/42/orders/7?ref=abc",
		Host: "127.0.0.1", Path: "/api/users/42/orders/7",
		Query: map[string][]string{"ref": {"abc"}},
		Body:  intercept.ParsedBody{Kind: "empty"},
	}
	got := DedupObjects(HarvestFromRequest(req))
	ids := map[string]bool{}
	for _, o := range got {
		ids[o.ID] = true
	}
	if !ids["42"] || !ids["7"] {
		t.Errorf("harvested IDs = %v, want 42 and 7 from path segments", ids)
	}
}

func TestNoNeighbourEnumeration(t *testing.T) {
	// P0-1: substitutions must never contain a neighbour ID
	// (N+-1/+-2/+-10) or a nonexistent guess — only IDs
	// harvested from the operator's own traffic.
	req := &intercept.RecordedRequest{
		ID: "req-nb", Ts: time.Now(), SessionID: "test:A",
		Method: "GET", URL: "http://127.0.0.1/api/orders/100?user_id=42",
		Host: "127.0.0.1", Path: "/api/orders/100",
		Query:   map[string][]string{"user_id": {"42"}},
		Headers: map[string]string{},
		Body:    intercept.ParsedBody{Kind: "empty"},
	}
	pool := []HarvestedObject{{ID: "777", Kind: KindNumeric, OwnerAccount: "B"}}
	subs := SubstitutionsForRequest(req, pool, 10)
	if len(subs) == 0 {
		t.Fatal("harvested numeric substitution missing")
	}
	forbidden := map[string]bool{"90": true, "98": true, "99": true, "101": true, "102": true, "110": true,
		"32": true, "40": true, "41": true, "43": true, "44": true, "52": true, "999999999": true, "888888888": true}
	for _, sub := range subs {
		if forbidden[sub.Mutation.New] {
			t.Errorf("neighbour/guess substitution generated: %s -> %s", sub.Mutation.Old, sub.Mutation.New)
		}
		if sub.Mutation.New != "777" {
			t.Errorf("substitution new value %q is not a harvested ID", sub.Mutation.New)
		}
	}
	// Empty pool: no substitutions at all for numeric IDs.
	if subs := SubstitutionsForRequest(req, nil, 10); len(subs) != 0 {
		t.Errorf("empty pool produced %d substitutions, want 0", len(subs))
	}
	// Swap plan: no nonexistent cell.
	eng := &SwapEngine{
		Arms:      []SwapArm{{Name: "test-a", Expected: "allow"}},
		Templates: []SwapTemplate{{ID: "t1", Method: "GET", URL: "http://127.0.0.1/api/orders/100", OwnerArm: "test-a", ObjectID: "100"}},
	}
	for _, c := range eng.PlanCells() {
		if c.ObjectClass == "nonexistent" || strings.Contains(c.URL, "999999999") {
			t.Errorf("nonexistent-guess cell planned: %+v", c)
		}
	}
}

func TestSubstitutionIsOneField(t *testing.T) {
	req := &intercept.RecordedRequest{
		ID: "req-sub-1", Ts: time.Now(), SessionID: "test:A",
		Method: "GET", URL: "http://127.0.0.1/api/orders/100?user_id=42",
		Host: "127.0.0.1", Path: "/api/orders/100",
		Query:   map[string][]string{"user_id": {"42"}},
		Headers: map[string]string{},
		Body:    intercept.ParsedBody{Kind: "empty"},
	}
	pool := []HarvestedObject{
		{ID: "777", Kind: KindNumeric, SourceRequestID: "req-x", OwnerAccount: "B"},
		{ID: "550e8400-e29b-41d4-a716-446655440000", Kind: KindUUID, SourceRequestID: "req-x", OwnerAccount: "B"},
		{ID: "alice@example.com", Kind: KindEmail, SourceRequestID: "req-x", OwnerAccount: "A"},
		{ID: "bob@example.com", Kind: KindEmail, SourceRequestID: "req-y", OwnerAccount: "B"},
	}
	subs := SubstitutionsForRequest(req, pool, 10)
	if len(subs) == 0 {
		t.Fatalf("no substitutions built for a request with numeric IDs")
	}
	base := SendParams{
		Method: "GET", URL: req.URL,
		Headers: map[string]string{"Cookie": "session=sess-a"},
	}
	for _, sub := range subs {
		mutated := sub.Apply(base)
		if n := CountSendDiffs(base, mutated); n != 1 {
			t.Errorf("substitution %s (%s -> %s) changed %d fields, want exactly 1 (mutated URL %s)",
				sub.Field, sub.Mutation.Old, sub.Mutation.New, n, mutated.URL)
		}
		if mutated.URL == base.URL && string(mutated.Body) == string(base.Body) {
			t.Errorf("substitution %s changed nothing", sub.Field)
		}
	}
	// Harvested numeric substitutions only, bounded.
	numeric := 0
	for _, sub := range subs {
		if sub.Field == "object-id" {
			numeric++
			if sub.Mutation.New != "777" {
				t.Errorf("numeric substitution to non-harvested %q", sub.Mutation.New)
			}
		}
	}
	if numeric == 0 || numeric > 10 {
		t.Errorf("numeric substitutions = %d, want 1..10", numeric)
	}
}

func TestCountSendDiffs(t *testing.T) {
	a := SendParams{Method: "GET", URL: "http://127.0.0.1/x?id=1", Headers: map[string]string{"Cookie": "a=b"}}
	b := a
	b.URL = "http://127.0.0.1/x?id=2"
	if n := CountSendDiffs(a, b); n != 1 {
		t.Errorf("one URL change counts %d, want 1", n)
	}
	c := cloneSendParams(a)
	c.Headers["Cookie"] = "a=c"
	c.Method = "POST"
	if n := CountSendDiffs(a, c); n != 2 {
		t.Errorf("method + header change counts %d, want 2", n)
	}
	if n := CountSendDiffs(a, a); n != 0 {
		t.Errorf("identical sends count %d, want 0", n)
	}
}
