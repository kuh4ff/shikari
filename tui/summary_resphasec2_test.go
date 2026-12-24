// Resilience Phase C (C2) — finished-summary proxy section
// tests (tui/summary.go).
package tui

import (
	"strings"
	"testing"
)

// TestResPhaseC2ProxySummaryPresent: LoadSummary reads
// proxy-stats.json and PlainText carries the proxy section
// (totals + one line per proxy).
func TestResPhaseC2ProxySummaryPresent(t *testing.T) {
	dir := fixtureDir(t)
	writeFile(t, dir, "proxy-stats.json", resPhaseC2ProxyStats)
	s := LoadSummary(dir)
	if !s.ProxyOK {
		t.Fatal("LoadSummary must report ProxyOK with proxy-stats.json present")
	}
	if s.Proxy.Total != 3 || s.Proxy.Healthy != 2 || s.Proxy.Active != "p1.example" || s.Proxy.Rotations != 4 {
		t.Fatalf("proxy snapshot wrong: %+v", s.Proxy)
	}
	if len(s.Proxy.Proxies) != 3 || s.Proxy.Proxies[1].Host != "p2.example" || s.Proxy.Proxies[1].Status != "cooling" {
		t.Fatalf("per-proxy rows wrong: %+v", s.Proxy.Proxies)
	}
	text := s.PlainText()
	for _, want := range []string{
		"proxy: 3 total · 2 healthy · active p1.example · 4 rotations · 120 requests via proxy · 5 direct",
		"p1.example: score 90 · reqs 60 · ok 55 · 429s 2 · fails 0 · healthy",
		"p2.example: score 40 · reqs 40 · ok 20 · 429s 15 · fails 2 · cooling",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("finished summary must contain %q:\n%s", want, text)
		}
	}
}

// TestResPhaseC2ProxySummaryAbsent: no proxy-stats.json means
// no proxy section (quiet-when-zero).
func TestResPhaseC2ProxySummaryAbsent(t *testing.T) {
	s := LoadSummary(fixtureDir(t))
	if s.ProxyOK {
		t.Fatal("LoadSummary must report ProxyOK=false without proxy-stats.json")
	}
	if strings.Contains(s.PlainText(), "proxy:") {
		t.Fatalf("finished summary must not mention proxies without a pool:\n%s", s.PlainText())
	}
}

// TestResPhaseC2StrategyAuditWAFFields: readStrategyAudit
// carries the WAF fields (waf_signal / bypass_attempts) the
// WAF detail dialog reads.
func TestResPhaseC2StrategyAuditWAFFields(t *testing.T) {
	dir := fixtureDir(t)
	writeFile(t, dir, "strategy.json", `[{"tool":"sqli-deep","variants":["double-encode"],"seed":"a3f9c21e","outcome":"confirmed","waf_signal":"rate-limit","bypass_attempts":2}]`)
	recs := readStrategyAudit(dir)
	if len(recs) != 1 {
		t.Fatalf("expected 1 audit record, got %d", len(recs))
	}
	if recs[0].WAFSignal != "rate-limit" || recs[0].BypassAttempts != 2 {
		t.Fatalf("audit WAF fields wrong: %+v", recs[0])
	}
}
