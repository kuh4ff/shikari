package oast

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Wave4: per-point opaque tokens, persisted correlation store,
// log polling, burst dedup, evidence rung, FP tags.

func TestWave4PointTokenOpaqueLabelSafe(t *testing.T) {
	a := PointToken("s3")
	b := PointToken("s3")
	if a == b {
		t.Fatal("point tokens must be unique per injection point")
	}
	if !strings.HasPrefix(a, "s3-") {
		t.Fatalf("token %q must carry the opaque class/sequence code", a)
	}
	if len(a) > 63 {
		t.Fatalf("token label %d chars exceeds DNS label limit", len(a))
	}
	for _, r := range a {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			t.Fatalf("token %q not lowercase label-safe", a)
		}
	}
	if strings.Contains(a, "example") || strings.Contains(a, "url") {
		t.Fatal("token must not encode target/param plaintext")
	}
}

func TestWave4CorrelationStoreRoundTripAndLateHit(t *testing.T) {
	home := t.TempDir()
	rec := Record{Token: "s1-aaaa1111bbbb2222", Class: "ssrf", Hunter: "h07_ssrf",
		Method: "GET", Endpoint: "https://target.test/fetch", Param: "url",
		MarkerHost: "abc.oast.fun", SentAt: time.Now().UTC().Format(time.RFC3339)}
	if err := AppendRecord(home, rec); err != nil {
		t.Fatal(err)
	}
	// A second point, never hit.
	rec2 := rec
	rec2.Token = "s2-cccc3333dddd4444"
	rec2.Param = "next"
	if err := AppendRecord(home, rec2); err != nil {
		t.Fatal(err)
	}
	pending, err := PendingRecords(home)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending=%d err=%v, want 2", len(pending), err)
	}
	// Late callback lands in the managed log after the hunt.
	logPath := filepath.Join(home, "config", "oast-client.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	line := `{"protocol":"http","unique-id":"u1","full-id":"abc","raw-request":"GET /oast/s1-aaaa1111bbbb2222 HTTP/1.1\r\nHost: abc.oast.fun\r\nUser-Agent: python-requests/2.31\r\n\r\n","remote-address":"203.0.113.9","timestamp":"2026-12-15T10:00:00Z"}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	late, err := ScanLateHits(home, []string{logPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(late) != 1 || late[0].Token != rec.Token || late[0].Param != "url" {
		t.Fatalf("late hits = %+v, want exactly the url point", late)
	}
	if late[0].Rung != "http" {
		t.Fatalf("rung=%q want http", late[0].Rung)
	}
	pending, _ = PendingRecords(home)
	if len(pending) != 1 || pending[0].Token != rec2.Token {
		t.Fatalf("after late hit pending=%+v", pending)
	}
	// Rescan is idempotent: no double-count.
	late2, _ := ScanLateHits(home, []string{logPath})
	if len(late2) != 0 {
		t.Fatalf("rescan late=%d want 0 (dedup)", len(late2))
	}
}

func TestWave4SelfTestCanaryNeverPendingFinding(t *testing.T) {
	home := t.TempDir()
	rec := Record{Token: "shikari-setup-deadbeef", Class: "self-test", Hunter: "setup"}
	if err := AppendRecord(home, rec); err != nil {
		t.Fatal(err)
	}
	pending, _ := PendingRecords(home)
	if len(pending) != 0 {
		t.Fatalf("self-test canary must be excluded from pending findings, got %+v", pending)
	}
	if !IsSelfTestToken(rec.Token) {
		t.Fatal("setup canary token must be recognised")
	}
}

func TestWave4BurstDedupAndRung(t *testing.T) {
	its := []Interaction{
		{Protocol: "dns", QType: "A", RemoteAddress: "198.51.100.1", FullID: "abc", Timestamp: "2026-12-15T10:00:00Z"},
		{Protocol: "dns", QType: "AAAA", RemoteAddress: "198.51.100.1", FullID: "abc", Timestamp: "2026-12-15T10:00:01Z"},
		{Protocol: "dns", QType: "A", RemoteAddress: "198.51.100.1", FullID: "abc", Timestamp: "2026-12-15T10:00:02Z"},
		{Protocol: "http", RemoteAddress: "203.0.113.9", FirstLine: "GET /oast/s1-x HTTP/1.1", Timestamp: "2026-12-15T10:00:03Z"},
	}
	groups := CollapseInteractions(its)
	// A+AAAA+A from one resolver collapse to one dns group; http separate.
	if len(groups) != 2 {
		t.Fatalf("groups=%d want 2: %+v", len(groups), groups)
	}
	var dns *InteractionGroup
	for i := range groups {
		if groups[i].Protocol == "dns" {
			dns = &groups[i]
		}
	}
	if dns == nil || dns.Count != 3 {
		t.Fatalf("dns group = %+v want count 3", dns)
	}
	if RungFor("dns", "ssrf") != "dns-only" {
		t.Fatal("dns rung must be dns-only lead, never confirmed SSRF")
	}
	if RungFor("http", "ssrf") != "http" {
		t.Fatal("http ssrf rung")
	}
	if RungFor("http", "blind-xss-fetch") != "fetch-only" {
		t.Fatal("blind XSS fetch alone is not execution")
	}
	if RungFor("http", "blind-xss-beacon") != "executed" {
		t.Fatal("JS beacon is execution rung")
	}
}

func TestWave4FPTags(t *testing.T) {
	if tag := FPTag("Mozilla/5.0 (compatible; Slackbot-LinkExpanding 1.0)"); tag != "unfurler" {
		t.Fatalf("slackbot tag=%q", tag)
	}
	if tag := FPTag("SHIKARI/0.119"); tag != "self" {
		t.Fatalf("own UA tag=%q", tag)
	}
	if tag := FPTag("python-requests/2.31"); tag != "" {
		t.Fatalf("target-stack UA must not be FP-tagged, got %q", tag)
	}
}

func TestWave4WaitForHitLogChannel(t *testing.T) {
	home := t.TempDir()
	logPath := filepath.Join(home, "interactions.jsonl")
	_ = os.WriteFile(logPath, []byte{}, 0o600)
	go func() {
		time.Sleep(300 * time.Millisecond)
		line := `{"protocol":"http","raw-request":"GET /oast/s9-zzzz HTTP/1.1\r\nUser-Agent: curl/8\r\n\r\n","remote-address":"203.0.113.7","timestamp":"2026-12-15T10:01:00Z"}` + "\n"
		f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
		_, _ = f.WriteString(line)
		_ = f.Close()
	}()
	hit, err := WaitForHit("https://abc.oast.fun", "s9-zzzz", []string{logPath}, 5*time.Second)
	if err != nil || hit == nil {
		t.Fatalf("hit=%+v err=%v", hit, err)
	}
	if hit.Protocol != "http" || hit.RemoteAddress != "203.0.113.7" {
		t.Fatalf("hit evidence = %+v", hit)
	}
	// No hit in window: nil, nil (evidence against, not error).
	hit, err = WaitForHit("https://abc.oast.fun", "s9-absent", []string{logPath}, 400*time.Millisecond)
	if hit != nil || err != nil {
		t.Fatalf("absent hit=%+v err=%v want nil,nil", hit, err)
	}
}

func TestWave4InteractshPayloadHost(t *testing.T) {
	if !IsInteractshPayloadURL("https://abc123.oast.fun") {
		t.Fatal("managed payload subdomain must be recognised")
	}
	if IsInteractshPayloadURL("https://oast.fun") {
		t.Fatal("bare server host is not a payload")
	}
	if IsInteractshPayloadURL("https://webhook.site/uuid") {
		t.Fatal("webhook is not interactsh payload")
	}
}
