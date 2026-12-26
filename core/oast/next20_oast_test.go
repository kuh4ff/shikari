package oast

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// NEXT20 live repro: fresh HOME + public oast.fun, setup
// callback landed as DNS with a 0x20-case-mangled token
// label and the exact-case search reported FAIL.
func TestNext20CaseMangledDNSTokenFound(t *testing.T) {
	home := t.TempDir()
	logPath := filepath.Join(home, "oast-client.log")
	line := "[SHikARi-sETUP-26e99B76a7d694Dc.dCnPD0jOQRTB7296kP40oT6f93haMWeou] Received DNS interaction (A) from 74.125.179.16 at 2026-12-26 10:27:19\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	hit := FindInLogs([]string{logPath}, "shikari-setup-26e99b76a7d694dc")
	if hit == nil {
		t.Fatal("case-mangled DNS token must be found")
	}
	if hit.Protocol != "dns" || hit.QType != "A" || hit.RemoteAddress != "74.125.179.16" {
		t.Fatalf("verbose banner parse wrong: %+v", hit)
	}
	if RungFor(hit.Protocol, "blind-oast") != "dns-only" {
		t.Fatalf("DNS callback must grade dns-only, got %q", RungFor(hit.Protocol, "blind-oast"))
	}
}

// A non-banner log line must not invent an HTTP rung.
func TestNext20UnknownProtocolNotInventedHTTP(t *testing.T) {
	home := t.TempDir()
	logPath := filepath.Join(home, "x.log")
	_ = os.WriteFile(logPath, []byte("something s9-abcdef0123456789 happened\n"), 0o600)
	hit := FindInLogs([]string{logPath}, "s9-abcdef0123456789")
	if hit == nil || hit.Protocol != "" {
		t.Fatalf("protocol must stay unknown, got %+v", hit)
	}
	if RungFor(hit.Protocol, "blind-oast") != "unknown" {
		t.Fatalf("rung=%q want unknown", RungFor(hit.Protocol, "blind-oast"))
	}
}

// No observable channel = named degraded error immediately,
// never a full-window nil/nil read as evidence-against.
func TestNext20WaitForHitNoChannelDegraded(t *testing.T) {
	start := time.Now()
	hit, err := WaitForHit("https://abc123.oast.fun", "s1-abcdef0123456789", nil, 30*time.Second)
	if hit != nil || err == nil || !strings.Contains(err.Error(), "degraded") {
		t.Fatalf("hit=%v err=%v want named degraded", hit, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("no-channel must return immediately, not burn the window")
	}
}

// One DNS burst with per-query case variants is one lead.
func TestNext20CollapseCaseVariants(t *testing.T) {
	groups := CollapseInteractions([]Interaction{
		{Protocol: "dns", QType: "A", FullID: "Tok.ABC", RemoteAddress: "1.2.3.4"},
		{Protocol: "dns", QType: "AAAA", FullID: "tok.abc", RemoteAddress: "1.2.3.4"},
	})
	if len(groups) != 1 || groups[0].Count != 2 {
		t.Fatalf("groups=%+v want 1 group count 2", groups)
	}
}
