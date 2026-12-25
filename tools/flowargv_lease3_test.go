package tools

// Lease next3 lane (25 Dec 2026): title-sahi variant argv
// (subzy verify / jsubfinder js / gowitness single /
// joomscan component). List flows apni list argv par hi
// rehte hain -- cover sirf naam wale single shape ko hai,
// gate/approve/manual bilkul untouched.

import "testing"

func TestLeaseNext3ArgvRedesigns(t *testing.T) {
	cases := map[string]string{
		"subzy.f2-verify-mode-re-check":              "subzy run --target lab.example.test --https --concurrency 1 --timeout 10 --output staged/out.json",
		"subzy.f1-takeover-check-with-concurrency":   "subzy run --target lab.example.test,api.lab.example.test --https --concurrency 1 --timeout 10 --output staged/out.json", // lease next6 comma-list redesign
		"jsubfinder.f1-js-file-subdomain-extraction": "jsubfinder search -u https://lab.example.test -t 1 -o staged/out.json",
		"jsubfinder.f2-url-list-mode-feeding":        "jsubfinder search -u https://lab.example.test/,https://lab.example.test/a -t 1 -o staged/out.json", // lease next6 comma-list redesign
		"gowitness.f2-single-url-evidence-shot":      "gowitness scan single --url https://lab.example.test --screenshot-path staged/out.json --threads 1",
		"gowitness.f1-screenshot-live-in-scope":      "gowitness scan file -f - --screenshot-path staged/out.json --threads 1", // lease next5 bounded-stdin redesign
		// Title-sahi split, lease phir bhi named.
		"joomscan.f2-component-enumeration":    "joomscan -u https://lab.example.test --enumerate-components",
		"joomscan.f1-fingerprint-gated-detect": "joomscan -u https://lab.example.test",
		"joomscan.f3-config-exposure-checks":   "joomscan -u https://lab.example.test",
	}
	for id, want := range cases {
		if got := lease2Argv(t, id); got != want {
			t.Errorf("%s argv %q, want %q", id, got, want)
		}
	}
	// Gates unchanged: teeno cover flows auto hi hain,
	// koi approve class nahi badla.
	reg := SeedFlowRegistry()
	for _, id := range []string{
		"subzy.f2-verify-mode-re-check",
		"jsubfinder.f1-js-file-subdomain-extraction",
		"gowitness.f2-single-url-evidence-shot",
		"joomscan.f2-component-enumeration",
	} {
		_, f := flowByID(t, reg, id)
		if f.Gate != "auto" {
			t.Errorf("%s gate=%q, want auto (unchanged)", id, f.Gate)
		}
	}
}
