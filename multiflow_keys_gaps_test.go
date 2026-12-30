package main

import (
	"strings"
	"testing"
)

// Gaps lane: key:* producer. Seed key naam registry identity
// se map hote hain; passive-sources ka koi registry identity
// nahi, wo named producer-missing rahega. NEXT116:
// findomain-sources env-presence producer ban gaya.
// Signal me sirf presence, kabhi key value nahi.
func TestMultiflowKeySignals(t *testing.T) {
	resolve := func(id string) bool {
		return id == "pdcp" || id == "censys_pat" || id == "shodan"
	}
	present := multiflowSeedKeyPresentWithEnv(resolve, func(string) string { return "" })
	for _, want := range []string{"pdcp", "censys", "shodan", "uncover"} {
		if !present[want] {
			t.Errorf("key %s present hona chahiye (map %v)", want, present)
		}
	}
	for _, absent := range []string{"github", "gitlab", "wpscan", "cloud-provider", "passive-sources", "findomain-sources"} {
		if present[absent] {
			t.Errorf("key %s absent hona chahiye (map %v)", absent, present)
		}
	}
	sigs := multiflowKeySignalsFor(present, []string{"example.test", "lab.example.test"})
	kinds := map[string]int{}
	for _, s := range sigs {
		kinds[s.Kind+"@"+s.Target]++
		if strings.Contains(s.Fingerprint, "secret") {
			t.Fatalf("signal fingerprint me secret: %+v", s)
		}
	}
	if kinds["key:pdcp@example.test"] != 1 || kinds["key:pdcp@lab.example.test"] != 1 {
		t.Fatalf("key:pdcp dono target par chahiye: %v", kinds)
	}
	if multiflowProducerMissingKinds["key:*"] {
		t.Fatal("key:* blanket producer-missing ab jhooth hai; sirf passive named rahe")
	}
	if !multiflowProducerMissingKinds["key:passive-sources"] ||
		multiflowProducerMissingKinds["key:findomain-sources"] {
		t.Fatal("passive-sources named producer-missing, findomain NEXT116 producer wala")
	}
}
