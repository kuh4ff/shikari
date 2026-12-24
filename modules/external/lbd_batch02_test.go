package external

import "testing"

// Batch02: lbd real output (Kali docs) uses hyphenated
// "Load-balancing" verdict lines; the old parser searched for
// "load balanc" (space) so the verdict was always unknown. It
// also took the FIRST matching line, but lbd prints per-method
// lines before its conclusion.
func TestBatch02ParseLBDRealOutput(t *testing.T) {
	found := []byte("lbd - load balancing detector 0.1 - Checks if a given domain uses load-balancing.\n" +
		"Written by Stefan Behte (http://ge.mine.nu)\n" +
		"Proof-of-concept! Might give false positives.\n" +
		"Checking for DNS-Loadbalancing: NOT FOUND\n" +
		"Checking for HTTP-Loadbalancing [Server]: ECS (sea/55ED)\nECS (sea/1C15)\nFOUND\n" +
		"example.com does Load-balancing. Found via Methods: HTTP[Server]\n")
	r := parseLBD(found)
	if !r.Known || !r.UsesLB {
		t.Fatalf("found verdict = %+v, want Known+UsesLB", r)
	}
	notFound := []byte("Checking for DNS-Loadbalancing: NOT FOUND\n" +
		"Checking for HTTP-Loadbalancing [Server]: nginx\nNOT FOUND\n" +
		"example.com does NOT use Load-balancing.\n")
	r = parseLBD(notFound)
	if !r.Known || r.UsesLB {
		t.Fatalf("not-found verdict = %+v, want Known+not UsesLB", r)
	}
	r = parseLBD([]byte("usage: /usr/bin/lbd [domain]\n"))
	if r.Known {
		t.Fatalf("usage output must stay unknown, got %+v", r)
	}
}
