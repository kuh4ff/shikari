package tools

// Lease next6 lane (26 Dec 2026): subzy f1 comma-host-list +
// jsubfinder f2 comma-URL-list argv (bound 20 derivation me),
// gates auto unchanged, single shapes (subzy f2 / jsubfinder
// f1) apni argv par hi -- list argv unse alag hai, dup nahi.

import "testing"

func TestLeaseNext6ArgvRedesigns(t *testing.T) {
	cases := map[string]string{
		"subzy.f1-takeover-check-with-concurrency":   "subzy run --target lab.example.test,api.lab.example.test --https --concurrency 1 --timeout 10 --output staged/out.json",
		"subzy.f2-verify-mode-re-check":              "subzy run --target lab.example.test --https --concurrency 1 --timeout 10 --output staged/out.json",
		"jsubfinder.f2-url-list-mode-feeding":        "jsubfinder search -u https://lab.example.test/,https://lab.example.test/a -t 1 -o staged/out.json",
		"jsubfinder.f1-js-file-subdomain-extraction": "jsubfinder search -u https://lab.example.test -t 1 -o staged/out.json",
	}
	for id, want := range cases {
		if got := lease2Argv(t, id); got != want {
			t.Errorf("%s argv %q, want %q", id, got, want)
		}
	}
	reg := SeedFlowRegistry()
	for id := range cases {
		_, f := flowByID(t, reg, id)
		if f.Gate != "auto" {
			t.Errorf("%s gate=%q, want auto (unchanged)", id, f.Gate)
		}
	}
}
