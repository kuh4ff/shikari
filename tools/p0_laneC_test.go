package tools

import (
	"strings"
	"testing"
)

// P0 lane C: fragments cannot negate safety pins or replace
// nuclei exclude pins, even when the pin is absent from base.
func TestP0LaneCFragmentSafetyPins(t *testing.T) {
	out := ApplyFragments(
		[]string{"trufflehog", "filesystem", "--json", "--no-verification", "dir"},
		[]string{"--no-no-verification=true", "--filter-entropy", "4.5"})
	joined := strings.Join(out, " ")
	if strings.Contains(joined, "no-no-verification") {
		t.Fatalf("trufflehog negation survived: %v", out)
	}
	if !strings.Contains(joined, "--no-verification") || !strings.Contains(joined, "--filter-entropy 4.5") {
		t.Fatalf("pin/legit fragment lost: %v", out)
	}
	out = ApplyFragments(
		[]string{"nuclei", "-l", "targets.txt"},
		[]string{"-etags", "", "-exclude-tags", "x", "-ept", "http", "-tags", "cve"})
	joined = strings.Join(out, " ")
	for _, bad := range []string{"-etags", "-exclude-tags", "-ept"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("nuclei exclude pin fragment %q survived: %v", bad, out)
		}
	}
	out = ApplyFragments(
		[]string{"gitleaks", "dir", "staged", "--redact=100"},
		[]string{"--log-opts", "--since=2026-01-01", "--redact=0", "--no-redact"})
	joined = strings.Join(out, " ")
	for _, bad := range []string{"--log-opts", "--since", "--redact=0", "--no-redact"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("gitleaks fragment %q survived: %v", bad, out)
		}
	}
	if !strings.Contains(joined, "--redact=100") {
		t.Fatalf("gitleaks redact pin lost: %v", out)
	}
}

// P0 lane C: loader-level banned fragments per tool.
func TestP0LaneCLoaderBannedFragments(t *testing.T) {
	cases := []struct {
		tool string
		frag []string
	}{
		{"trufflehog", []string{"--no-no-verification"}},
		{"trufflehog", []string{"--verifier=x"}},
		{"gitleaks", []string{"--log-opts", "--since=2026-01-01"}},
		{"nuclei", []string{"-etags", "intrusive"}},
		{"nuclei", []string{"-exclude-protocols=http"}},
		{"dalfox", []string{"--no-no-verification=true"}},
	}
	for _, c := range cases {
		if err := validateBannedFragments("test", &StrategyProfile{Name: c.tool}, c.frag); err == nil {
			t.Fatalf("loader accepted banned %s fragment %v", c.tool, c.frag)
		}
	}
	if err := validateBannedFragments("test", &StrategyProfile{Name: "trufflehog"}, []string{"--filter-entropy", "4.5"}); err != nil {
		t.Fatalf("loader refused legit fragment: %v", err)
	}
	// The shipped profiles must load clean under the new gate
	// (gitleaks log-since argv was the live offender).
	if _, err := LoadStrategyProfiles(); err != nil {
		t.Fatalf("shipped strategy profiles fail loader gate: %v", err)
	}
}
