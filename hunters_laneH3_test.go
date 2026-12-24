package main

import "testing"

// Lane H3: pack-generic slugs must never be hunter evidence
// keys (0.143 real test: H11/H20/H57 rows carried the
// pack-inventory checkpoint reason "22 new candidate(s)" and
// status ran while hunter_done said skipped no-surface).
func TestHunterEvidenceKeysExcludePackGeneric(t *testing.T) {
	for _, slug := range []string{"pack-live", "pack-inventory", "ai-pack", "bugclasses", "psw"} {
		keys := hunterEvidenceKeys("H11", slug)
		for _, k := range keys {
			if k == slug || k == "bc_"+slug || k == "psw_"+slug {
				t.Fatalf("generic slug %q leaked into evidence keys %v", slug, keys)
			}
		}
		if len(keys) == 0 || keys[0] != "H11" {
			t.Fatalf("ID key missing for %q: %v", slug, keys)
		}
	}
	keys := hunterEvidenceKeys("BC03", "brute-force-rate-limit")
	want := map[string]bool{"BC03": true, "brute-force-rate-limit": true, "bc_brute-force-rate-limit": true}
	for _, k := range keys {
		delete(want, k)
	}
	if len(want) != 0 {
		t.Fatalf("own-slug keys missing %v from %v", want, keys)
	}
}
