package orchestrate

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/strategy"
)

// Flow P0.1: one ingest funnel, fail-closed. Apex scope drops
// sibling/OOS; wildcard scope keeps subdomains, OOS wins;
// no scope = target only. Live-host membership never widens.
func TestFlowP0IngestFunnelFailClosed(t *testing.T) {
	apex := &runnerEnv{cfg: Config{Target: "example.com", Scope: &core.Scope{Target: "example.com", InScope: []string{"example.com"}}}, base: "https://example.com"}
	kept, dropped := apex.ingestHosts([]string{"example.com", "api.example.com", "evil.com", "example.com.evil.com"})
	if len(kept) != 1 || kept[0] != "example.com" || dropped != 3 {
		t.Fatalf("apex ingest kept=%v dropped=%d", kept, dropped)
	}
	wild := &runnerEnv{cfg: Config{Target: "example.com", Scope: &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}, OutOfScope: []string{"admin.example.com"}}}, base: "https://example.com"}
	kept, dropped = wild.ingestHosts([]string{"api.example.com", "admin.example.com", "other.com"})
	if len(kept) != 1 || kept[0] != "api.example.com" || dropped != 2 {
		t.Fatalf("wildcard ingest kept=%v dropped=%d", kept, dropped)
	}
	noscope := &runnerEnv{cfg: Config{Target: "example.com"}, base: "https://example.com"}
	kept, _ = noscope.ingestHosts([]string{"example.com", "api.example.com"})
	if len(kept) != 1 {
		t.Fatalf("no-scope ingest kept=%v want target only", kept)
	}
	urls, dropped := apex.ingestURLs([]string{"https://example.com/a", "https://api.example.com/b", "https://evil.com/c"})
	if len(urls) != 1 || dropped != 2 {
		t.Fatalf("url ingest kept=%v dropped=%d", urls, dropped)
	}
	// filterScopeURLs: OOS live host does not pass.
	st := &State{Target: "example.com", BaseURL: "https://example.com", LiveHosts: []string{"evil.com"}}
	if got := apex.filterScopeURLs([]string{"https://evil.com/x"}, st); len(got) != 0 {
		t.Fatalf("live-host blanket allow survived: %v", got)
	}
}

// Flow P0.2: scope rate 1 honoured in ffuf strategy argv;
// strategy fragments cannot raise rate or widen scope.
func TestFlowP0RateKnobsAndMergeClamp(t *testing.T) {
	r := &runnerEnv{cfg: Config{Target: "example.com", Scope: &core.Scope{Target: "example.com", RateLimitPerSec: 1}}, base: "https://example.com"}
	if r.rate() != 1 {
		t.Fatalf("rate %d want 1", r.rate())
	}
	st := &State{Target: "example.com", BaseURL: "https://example.com"}
	args, _ := ffufArgvFromStrategyRate(st, &strategy.Strategy{Picks: map[string]string{}}, r.rate())
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-rate 1") || strings.Contains(joined, "-rate 5") {
		t.Fatalf("ffuf strategy argv rate not scope-bound: %v", args)
	}
	// katana fragment -rl 150 / -fs rdn / -aff must not survive.
	base := []string{"-u", "https://example.com", "-rl", "1", "-fs", "fqdn", "-c", "2"}
	out := mergeStrategyArgs(base, []string{"-rl", "150", "-fs", "rdn", "-aff", "-intensive", "-t", "50"})
	joined = strings.Join(out, " ")
	if strings.Contains(joined, "150") || strings.Contains(joined, "rdn") ||
		strings.Contains(joined, "-aff") || strings.Contains(joined, "-intensive") ||
		strings.Contains(joined, "-t 50") {
		t.Fatalf("strategy fragment widened scope/rate: %v", out)
	}
	if !strings.Contains(joined, "-rl 1") || !strings.Contains(joined, "-fs fqdn") {
		t.Fatalf("base rate/scope lost: %v", out)
	}
}
