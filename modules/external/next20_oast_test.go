package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT20: managed payload host harvests the managed log,
// spawns no duplicate client, distinct rows only.
func TestNext20ManagedPayloadHarvest(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "oast-interactions.jsonl")
	lines := strings.Join([]string{
		`{"protocol":"http","full-id":"abc","raw-request":"GET /oast/s1-aaa HTTP/1.1"}`,
		`{"protocol":"http","full-id":"abc","raw-request":"GET /oast/s1-aaa HTTP/1.1"}`,
		`{"protocol":"dns","full-id":"abc","q-type":"A","raw-request":"query"}`,
		`not an interaction`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	stats, skips := RunInteractshClientLaneH2Logs("abc123.oast.fun", dir, nil, []string{logPath})
	if stats.Skipped || !stats.Ran || stats.Channel != "managed-log" || len(skips) != 0 {
		t.Fatalf("stats=%+v skips=%v", stats, skips)
	}
	if len(stats.Callbacks) != 2 {
		t.Fatalf("callbacks=%v want 2 distinct", stats.Callbacks)
	}
}

// NEXT20: managed payload host with no readable log is a
// named degraded skip, not a 60s own-payload poll.
func TestNext20ManagedPayloadNoLogDegraded(t *testing.T) {
	stats, skips := RunInteractshClientLaneH2Logs("abc123.oast.fun", t.TempDir(), nil, nil)
	if !stats.Skipped || !stats.Degraded || len(skips) != 1 || !strings.Contains(stats.Reason, "degraded") {
		t.Fatalf("stats=%+v skips=%v", stats, skips)
	}
}

// NEXT20: token match folds case; DNS-only never confirms.
func TestNext20InteractionTokenMatch(t *testing.T) {
	httpHit := InteractshInteraction{Protocol: "http", RawRequest: "GET /oast/S1-AbC123 HTTP/1.1"}
	if !interactionMatchesToken(httpHit, "s1-abc123") {
		t.Fatal("case-folded HTTP token must match")
	}
	dnsHit := InteractshInteraction{Protocol: "dns", RawRequest: ";s1-abc123.payload.oast.fun. IN A"}
	if interactionMatchesToken(dnsHit, "s1-abc123") {
		t.Fatal("DNS-only interaction must never confirm")
	}
}
