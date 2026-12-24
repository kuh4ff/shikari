package authz

import (
	"testing"

	"shikari/core/intercept"
)

// next20261222: registry-outside IDs refused, canonical diff
// catches partial field leak, volatile excluded, soft-401.
func TestNextOwnObjectGateAndCanonDiff(t *testing.T) {
	reg := NewOwnRegistry([]OwnObject{{ObjectID: "111", OwnerRole: "test-a"}, {ObjectID: "222", OwnerRole: "test-b"}})
	subs := []Substitution{
		{Mutation: intercept.Mutation{New: "222"}},
		{Mutation: intercept.Mutation{New: "223"}}, // neighbour guess
		{Mutation: intercept.Mutation{New: "999999999"}},
	}
	kept, refused := FilterOwnSubstitutions(subs, reg)
	if len(kept) != 1 || refused != 2 {
		t.Fatalf("kept=%d refused=%d want 1/2", len(kept), refused)
	}
	if NewOwnRegistry(nil).AllowID("111") {
		t.Fatal("empty registry must fail closed")
	}
	vol := LearnVolatile(`{"id":1,"ts":"a","email":"a@x.test"}`, `{"id":1,"ts":"b","email":"a@x.test"}`)
	if len(vol) != 1 || vol[0] != "ts" {
		t.Fatalf("volatile=%v want [ts]", vol)
	}
	d := DiffCanon(`{"id":2,"email":"b@x.test","ts":"c"}`, `{"id":1,"email":"a@x.test","title":"shikari-a-marker","ts":"d"}`, "shikari-a-marker", vol)
	if !d.MarkerLeak || len(d.LeakedFields) == 0 {
		t.Fatalf("partial leak missed: %+v", d)
	}
	d2 := DiffCanon(`{"id":2}`, `<form><input type="password"></form>`, "", nil)
	if !d2.Soft401 {
		t.Fatal("soft-401 not detected")
	}
}
