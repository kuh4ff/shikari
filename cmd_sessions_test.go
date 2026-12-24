package main

// Tests for the plan/73 idor→store fixes (cmd_sessions.go):
// colliding EV-A01-R IDs and the store recording of merged
// candidates. Live idor runs are covered by the twin tests in
// modules/a01_access; these test the pure ID/merge helpers.
import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
)

func TestReassignCollidingIDs(t *testing.T) {
	prior := []core.Candidate{
		{ID: "EV-A01-R001", URL: "http://127.0.0.1:12777/api/deal/123"},
		{ID: "EV-A01-R002", URL: "http://127.0.0.1:12777/api/order/77"},
	}
	// DeepReplay restarts its counter at R001: R001/R002 collide
	// with the hunt's rows, R004 is free until a renumbered row
	// takes it first.
	news := []core.Candidate{
		{ID: "EV-A01-R001", URL: "http://127.0.0.1:12777/api/deal/456"},
		{ID: "EV-A01-R002", URL: "http://127.0.0.1:12777/api/deal/789"},
		{ID: "EV-A01-R004", URL: "http://127.0.0.1:12777/api/user/me"},
		{ID: "EV-PSW11-001", URL: "http://127.0.0.1:12777/api/other"},
	}
	reassignCollidingIDs(prior, news)
	want := []string{"EV-A01-R003", "EV-A01-R004", "EV-A01-R005", "EV-PSW11-001"}
	for i, w := range want {
		if news[i].ID != w {
			t.Fatalf("new[%d]: want ID %s, got %s", i, w, news[i].ID)
		}
	}
	// No collisions: IDs are left exactly as issued.
	news2 := []core.Candidate{{ID: "EV-A01-R003"}, {ID: "EV-A01-R004"}}
	reassignCollidingIDs(prior, news2)
	if news2[0].ID != "EV-A01-R003" || news2[1].ID != "EV-A01-R004" {
		t.Fatalf("non-colliding IDs must not move: %+v", news2)
	}
	// Empty prior: nothing collides, nothing moves.
	news3 := []core.Candidate{{ID: "EV-A01-R001"}, {ID: "EV-A01-R002"}}
	reassignCollidingIDs(nil, news3)
	if news3[0].ID != "EV-A01-R001" || news3[1].ID != "EV-A01-R002" {
		t.Fatalf("empty prior must not move IDs: %+v", news3)
	}
}

func TestMergeCandidatesReturnsAdded(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	prior := []core.Candidate{
		{ID: "EV-A01-R001", Module: "a01_access", URL: "http://127.0.0.1:12777/api/deal/123"},
	}
	data, err := json.Marshal(prior)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "candidates.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	added := mergeCandidates([]core.Candidate{
		{ID: "EV-A01-R001", Module: "a01_access", URL: "http://127.0.0.1:12777/api/deal/123"},
		{ID: "EV-A01-R003", Module: "a01_access", URL: "http://127.0.0.1:12777/api/deal/456"},
	})
	if len(added) != 1 || added[0].ID != "EV-A01-R003" {
		t.Fatalf("want exactly the new row returned, got %+v", added)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
	if err != nil {
		t.Fatal(err)
	}
	var after []core.Candidate
	if err := json.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	if len(after) != 2 {
		t.Fatalf("want 2 rows in candidates.json, got %d", len(after))
	}
}
