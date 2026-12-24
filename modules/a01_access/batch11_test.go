package a01_access

import (
	"testing"

	"shikari/core"
)

// Batch11 H01: identical sessions are not two accounts -- a
// same-cookie pair must never mint a cross-account candidate.
func TestBatch11ReplaySameSessionNoCandidate(t *testing.T) {
	srv := stubServer("vuln")
	defer srv.Close()
	sessions := []core.Session{{Role: "a", Cookie: "session-a"}, {Role: "b", Cookie: "session-a"}}
	if got := Replay(testClient(srv), invFor(srv), sessions); len(got) != 0 {
		t.Fatalf("same-cookie pair minted candidate: %+v", got)
	}
}
