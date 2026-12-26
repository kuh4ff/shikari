package tools

import (
	"os"
	"strings"
	"testing"
)

// next6 (23 Dec 2026): VM-present tools verified against
// their exact --help argv shape flip; nikto 2.1.5 did NOT
// match (-Format has no json, -Tuning 123bde letters absent,
// -h not listed) and stays unverified by name. The help
// excerpts are pinned in testdata/help_next6.txt.
func TestPipelinesNext6HelpVerifiedFlips(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatalf("LoadPipelines: %v", err)
	}
	flipped := map[string]string{ // tool -> version in verification
		"wfuzz":   "wfuzz 3.1.0",
		"testssl": "testssl 3.2rc3",
		"whatweb": "whatweb 0.5.5",
		"sslscan": "sslscan 2.1.2",
	}
	for name, ver := range flipped {
		pipe, ok := p.PipelineFor(name)
		if !ok || len(pipe.Invocations) == 0 {
			t.Fatalf("%s: pipeline missing/multi (%v, %+v)", name, ok, pipe)
		}
		// Lease next-tranche: testssl header variant add hua;
		// next6 proof default invocation par hai, wahi check.
		inv := pipe.Invocations[0]
		for _, cand := range pipe.Invocations {
			if cand.Variant == "default" {
				inv = cand
			}
		}
		if !inv.FlagsVerified {
			t.Errorf("%s: want flags_verified=true after exact --help match", name)
		}
		for _, want := range []string{ver, "--help", "23 Dec 2026", "exact argv shape match", "help_next6.txt"} {
			if !strings.Contains(inv.Verification, want) {
				t.Errorf("%s verification missing %q: %q", name, want, inv.Verification)
			}
		}
	}
	pipe, ok := p.PipelineFor("nikto")
	if !ok || len(pipe.Invocations) != 2 {
		t.Fatalf("nikto pipeline missing/multi")
	}
	// NEXT12: default (json, 2.5+) stays unverified on 2.1.5;
	// old-xml fallback is verified against the 2.1.5 -Help +
	// live twin scan.
	inv := pipe.Invocations[0]
	if inv.FlagsVerified {
		t.Error("nikto must stay flags_verified=false: 2.1.5 -Help does not match exact argv")
	}
	for _, want := range []string{"unverified", "nikto 2.1.5", "no json", "NOT flipped"} {
		if !strings.Contains(inv.Verification, want) {
			t.Errorf("nikto verification missing %q: %q", want, inv.Verification)
		}
	}
	oldXML := pipe.Invocations[1]
	if oldXML.Variant != "old-xml" || !oldXML.FlagsVerified {
		t.Errorf("nikto old-xml variant=%q verified=%v, want old-xml/true", oldXML.Variant, oldXML.FlagsVerified)
	}
	for _, want := range []string{"--help", "2.1.5", "x4567890ac", "parseNiktoXML"} {
		if !strings.Contains(oldXML.Verification, want) {
			t.Errorf("nikto old-xml verification missing %q: %q", want, oldXML.Verification)
		}
	}
	fixture, err := os.ReadFile("testdata/help_next6.txt")
	if err != nil {
		t.Fatalf("help fixture: %v", err)
	}
	for _, shape := range []string{
		"-z payload", "alias for -z file,wordlist",
		"--jsonfile|-oj <jsonfile>", "--warnings <batch|off>",
		"-a=LEVEL", "--max-threads, -t", "--log-json=FILE", "--no-errors",
		"--xml=<file>", "--no-colour", "--sleep=<msec>",
		"csv   Comma-separated-value", // nikto mismatch evidence
	} {
		if !strings.Contains(string(fixture), shape) {
			t.Errorf("help fixture missing exact shape %q", shape)
		}
	}
}
