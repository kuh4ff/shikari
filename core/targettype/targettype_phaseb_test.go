// Phase B tests: Plan v2 (targettype/2) — Strategies in the
// plan (DESIGN.md §4/§5.2). The plan's Strategies are the §4
// target-type → strategy mapping, machine-readable; every class
// has a cell for each of the 15 strategyTools (5 pilots + 10
// C1a profiles in Phase C), none empty.
package targettype

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// planV2Fixtures mirrors the classification fixtures (same
// endpoints, same expected classes).
func planV2Fixtures() map[string]Input {
	return map[string]Input{
		ClassECommerce: inputFor("s.test", ep("/", nil, nil), ep("/cart", nil, nil), ep("/checkout", nil, nil), ep("/products/1", nil, nil)),
		ClassSaaS:      inputFor("s.test", ep("/", nil, nil), ep("/dashboard", nil, nil), ep("/api/v1/users/me", nil, nil), ep("/login", nil, nil)),
		ClassSearch:    inputFor("s.test", ep("/", nil, nil), ep("/search", []string{"q"}, nil), ep("/images", nil, nil)),
		ClassSocial:    inputFor("s.test", ep("/", nil, nil), ep("/feed", nil, nil), ep("/follow", nil, nil), ep("/messages", nil, nil)),
		ClassContent:   inputFor("s.test", ep("/", nil, nil), ep("/blog", nil, nil), ep("/article/x", nil, nil), ep("/news", nil, nil)),
		ClassAPIOnly:   inputFor("s.test", ep("/", nil, nil), ep("/api/v1/a", nil, nil), ep("/api/v1/b", nil, nil), ep("/api/v1/c", nil, nil), ep("/openapi.json", nil, nil)),
		ClassStatic:    inputFor("s.test", ep("/", nil, nil), ep("/app.js", nil, nil), ep("/style.css", nil, nil)),
		ClassAuthGated: inputFor("s.test", ep("/", nil, nil), ep("/login", nil, nil), ep("/register", nil, nil), ep("/forgot-password", nil, nil), ep("/dashboard", nil, nil)),
		ClassUnknown:   inputFor("s.test", ep("/", nil, nil), ep("/about", nil, nil), ep("/contact", nil, nil)),
	}
}

func TestPlanV2StrategiesForAllClasses(t *testing.T) {
	for class, in := range planV2Fixtures() {
		p := BuildPlan(in)
		if p.Class != class {
			t.Fatalf("fixture for %q classified %q", class, p.Class)
		}
		if p.Version != "targettype/2" {
			t.Errorf("class %q: plan version %q, want targettype/2", class, p.Version)
		}
		if len(p.Strategies) != 15 {
			t.Fatalf("class %q: %d strategies, want 15 (5 pilots + 10 C1a)", class, len(p.Strategies))
		}
		for i, want := range []string{"nuclei", "sqlmap", "ffuf", "john", "msfconsole", "dalfox", "katana", "gobuster", "httpx", "subfinder", "amass", "gau", "trufflehog", "gitleaks", "wpscan"} {
			ts := p.Strategies[i]
			if ts.Tool != want {
				t.Errorf("class %q: strategies[%d].Tool %q, want %q", class, i, ts.Tool, want)
			}
			if len(ts.Variants) == 0 {
				t.Errorf("class %q: tool %q has no variants (empty cell)", class, want)
			}
			if ts.Reason == "" {
				t.Errorf("class %q: tool %q has no reason", class, want)
			}
		}
	}
}

func TestPlanV2OmitsS72(t *testing.T) {
	// §4 names S72 (openapi-spec input-source) for nuclei on
	// saas-app and api-only, but the nuclei profile only offers
	// S66/S67/S77 — S72 must be omitted, never invented.
	for _, class := range []string{ClassSaaS, ClassAPIOnly} {
		for _, ts := range StrategiesFor(class) {
			if ts.Tool != "nuclei" {
				continue
			}
			for _, v := range ts.Variants {
				if v == "S72" {
					t.Errorf("class %q: nuclei strategy names S72, which the nuclei profile does not offer", class)
				}
			}
		}
	}
}

func TestPlanV2GenericClasses(t *testing.T) {
	// The 5 classes §4 does not map get the generic mapping
	// (§4.5 rule 2, extended to 15 tools in Phase C): nuclei
	// default, sqlmap U then B, ffuf medium, and the generic
	// first variant of each of the 12 new tools.
	wantFirst := map[string]string{
		"nuclei": "S95", "sqlmap": "S116", "ffuf": "S93",
		"john": "wordlist-rockyou", "msfconsole": "mod-http-version",
		"dalfox": "S15", "katana": "S75", "gobuster": "mode-dir",
		"httpx": "probe-status", "subfinder": "sources-default",
		"amass": "mode-enum", "gau": "provider-wayback",
		"trufflehog": "source-staged", "gitleaks": "source-dir",
		"wpscan": "enum-plugins",
	}
	for _, class := range []string{ClassSearch, ClassSocial, ClassStatic, ClassAuthGated, ClassUnknown} {
		for _, ts := range StrategiesFor(class) {
			if ts.Variants[0] != wantFirst[ts.Tool] {
				t.Errorf("class %q: tool %q first variant %q, want generic %q", class, ts.Tool, ts.Variants[0], wantFirst[ts.Tool])
			}
		}
	}
}

func TestPlanV2JSONRoundTrip(t *testing.T) {
	p := BuildPlan(inputFor("s.test", ep("/", nil, nil), ep("/cart", nil, nil), ep("/checkout", nil, nil), ep("/products/1", nil, nil)))
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back Plan
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Version != "targettype/2" || len(back.Strategies) != 15 {
		t.Fatalf("round trip lost Strategies: version %q, %d strategies", back.Version, len(back.Strategies))
	}
	if back.Strategies[0].Tool != "nuclei" || len(back.Strategies[0].Variants) == 0 {
		t.Fatalf("round trip lost nuclei variants: %+v", back.Strategies[0])
	}
}

func TestPlanV1LoadsWithoutStrategies(t *testing.T) {
	// A v1 plan file (no strategies field) loads fine —
	// Strategies is empty and the engine falls back to its own
	// weights (LoadPlan must not break on old plans).
	dir := t.TempDir()
	v1 := `{"target":"s.test","class":"e-commerce","confidence":"high","scores":{"e-commerce":10},"evidence":[],"reason":"x","hunter_order":[],"payload_classes":[],"tools":[],"notes":[],"advisory":true,"version":"targettype/1","generated_utc":"2026-11-29T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, PlanFile), []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPlan(dir)
	if err != nil {
		t.Fatalf("LoadPlan(v1): %v", err)
	}
	if p.Version != "targettype/1" {
		t.Errorf("v1 plan version %q, want targettype/1", p.Version)
	}
	if len(p.Strategies) != 0 {
		t.Errorf("v1 plan has %d strategies, want 0 (field absent)", len(p.Strategies))
	}
}
