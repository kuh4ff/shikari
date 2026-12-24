package javarmi

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch16RMIDedupAndQuery(t *testing.T) {
	if hits := findRMIHits(`rmi://h.example:99999/Svc`); len(hits) != 0 {
		t.Fatalf("invalid port accepted: %+v", hits)
	}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/redir", URL: "https://x.example/redir?next=rmi://internal:1099/Svc"},
	}}
	got, _ := Hunter{}.Run(nil, inv, &core.Scope{Target: "x.example", InScope: []string{"x.example"}})
	if len(got) != 0 {
		t.Fatalf("rmi in query value flagged: %+v", got)
	}
}
