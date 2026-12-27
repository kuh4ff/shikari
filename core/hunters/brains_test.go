package hunters

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBrainsCoverTruth is the load-bearing test: the registry must
// cover exactly the 122 truth hunters (H01–H61 + BC01–BC46 +
// PSW01–PSW15). A hunter without a brain entry fails the build.
func TestBrainsCoverTruth(t *testing.T) {
	r, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("embedded brains registry failed to load: %v", err)
	}
	if got := len(r.Hunters); got != 122 {
		t.Fatalf("brains cover %d hunters, want 122", got)
	}
	if r.TruthTotal != 122 {
		t.Fatalf("truth_total = %d, want 122", r.TruthTotal)
	}
	for _, id := range TruthIDs() {
		if r.ByID(id) == nil {
			t.Errorf("truth hunter %s has no brain entry", id)
		}
	}
	if got, want := r.Counts, map[string]int{"H": 61, "BC": 46, "PSW": 15}; !mapsEqual(got, want) {
		t.Errorf("family counts = %v, want %v", got, want)
	}
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestBrainsMatchDisk checks the embedded registry is the file on
// disk (no stale embed after a regen).
func TestBrainsMatchDisk(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "hunters", "brains.json"))
	if err != nil {
		t.Skipf("brains.json not readable from this package: %v", err)
	}
	r, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("brains.json on disk failed to load: %v", err)
	}
	if len(r.Hunters) != 122 {
		t.Fatalf("brains.json on disk covers %d hunters, want 122", len(r.Hunters))
	}
}

// TestBrainsSkipCodesKnown: every skip a brain records must be in
// the taxonomy — an unnamed skip is a fake result waiting to happen.
func TestBrainsSkipCodesKnown(t *testing.T) {
	r, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, s := range r.SkipTaxonomy {
		known[s.Code] = true
		if s.Meaning == "" || s.Example == "" {
			t.Errorf("skip code %s has no meaning/example", s.Code)
		}
	}
	for _, b := range r.All() {
		if len(b.Skips) == 0 {
			t.Errorf("%s records no named skip", b.ID)
		}
		for _, s := range b.Skips {
			if !known[s.Code] {
				t.Errorf("%s uses unknown skip code %q", b.ID, s.Code)
			}
			if strings.TrimSpace(s.Reason) == "" {
				t.Errorf("%s skip %s has an empty reason", b.ID, s.Code)
			}
		}
	}
}

// TestBrainsPayloadGeneratorsKnown: every generator a brain names
// must be a real magic class in core/payloads.
func TestBrainsPayloadGeneratorsKnown(t *testing.T) {
	r, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{
		"sqli": true, "nosqli": true, "xss-reflected": true, "xss-stored": true,
		"xss-dom": true, "ssti": true, "xxe": true, "ssrf-safe": true,
		"ldap": true, "xpath": true, "cmdi-ident": true, "traversal": true,
		"file-inclusion": true, "open-redirect": true, "crlf": true,
		"csrf-ident": true, "jwt": true, "prototype-pollution": true,
		"graphql": true, "websocket": true, "cache-deception": true,
		"race": true, "upload": true, "business-logic": true, "cors": true,
		"clickjacking-ident": true, "hpp": true, "ssi": true, "xslt": true,
		"xs-leak-ident": true, "csv-latex-ident": true,
		"deserialization-ident": true,
	}
	if len(known) != 32 {
		t.Fatalf("test's magic-class table has %d entries, want 32", len(known))
	}
	for _, b := range r.All() {
		gens := []string{b.Payloads.Generator}
		gens = append(gens, b.Payloads.RelatedGenerators...)
		for _, g := range gens {
			if g == "" {
				continue
			}
			if !known[g] {
				t.Errorf("%s names unknown magic generator %q", b.ID, g)
			}
		}
		if b.Payloads.Generator == "" && len(b.Payloads.Encodings) != 0 {
			t.Errorf("%s has encodings but no generator", b.ID)
		}
	}
}

// TestBrainsIdentifyNeverApproves: an identify-only hunter must never
// carry approval-gated payloads — it sends no confirming probe.
func TestBrainsIdentifyNeverApproves(t *testing.T) {
	r, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range r.All() {
		if b.Mode == "identify" {
			if b.Payloads.Approval != "" {
				t.Errorf("%s is identify-only but carries approval-gated payloads %q",
					b.ID, b.Payloads.Approval)
			}
			if b.Validation.Independent {
				t.Errorf("%s is identify-only but claims independent validation", b.ID)
			}
		}
		if b.Mode == "probe" && !b.Validation.Independent {
			t.Errorf("%s is a probe hunter but its validation is not independent", b.ID)
		}
	}
}

// TestBrainsStepsNonEmpty: every brain has an ordered, non-empty
// pipeline and a non-empty summary.
func TestBrainsStepsNonEmpty(t *testing.T) {
	r, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range r.All() {
		if len(b.Steps) == 0 {
			t.Errorf("%s has no pipeline steps", b.ID)
		}
		if strings.TrimSpace(b.Summary) == "" {
			t.Errorf("%s has no summary", b.ID)
		}
		if b.Module == "" || b.Impl == "" {
			t.Errorf("%s has no module/impl", b.ID)
		}
	}
}

// TestBrainsMissingHunterFailsLoudly: dropping one hunter from the
// document must fail validation (the coverage gate is load-bearing).
func TestBrainsMissingHunterFailsLoudly(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "hunters", "brains.json"))
	if err != nil {
		t.Skipf("brains.json not readable from this package: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	hunters := doc["hunters"].([]any)
	doc["hunters"] = hunters[:len(hunters)-1] // drop PSW15
	dropped, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBytes(dropped); err == nil {
		t.Errorf("LoadBytes accepted a registry missing one hunter; want a loud failure")
	} else if !strings.Contains(err.Error(), "PSW15") {
		t.Errorf("missing-hunter error should name PSW15, got: %v", err)
	}
}

// TestBrainsByModule: hunt module keys resolve to their brains.
func TestBrainsByModule(t *testing.T) {
	r, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"a01":            {"H01"},
		"h02":            {"H02"},
		"h05":            {"H05"},
		"h06":            {"H06"},
		"h08":            {"H08"},
		"h16_clientside": {"H16"},
		"share-link":     {"H61"},
		"ai-pack":        {"H17", "H37", "H38", "H39", "H44", "H45", "H51"},
	}
	for mod, want := range cases {
		got := r.ByModule(mod)
		if len(got) != len(want) {
			t.Errorf("ByModule(%q) = %d brains, want %d", mod, len(got), len(want))
			continue
		}
		for i, id := range want {
			if got[i].ID != id {
				t.Errorf("ByModule(%q)[%d] = %s, want %s", mod, i, got[i].ID, id)
			}
		}
	}
	if b := r.BySlug("xxe-injection"); b == nil || b.ID != "BC45" {
		t.Errorf("BySlug(xxe-injection) should be BC45, got %v", b)
	}
	if b := r.BySlug("sql-injection-blind"); b == nil || b.ID != "PSW01" {
		t.Errorf("BySlug(sql-injection-blind) should be PSW01, got %v", b)
	}
	// Worked-example spot checks (plan/67 §3).
	if b := r.ByID("H16"); b.SkipReason("no-live-browser") == "" {
		t.Errorf("H16 must record the no-live-browser skip")
	}
	if b := r.ByID("H01"); b.SkipReason("no-two-live-sessions") == "" {
		t.Errorf("H01 must record the no-two-live-sessions skip")
	}
	if b := r.ByID("H07"); b.SkipReason("no-oast") == "" {
		t.Errorf("H07 must record the no-oast skip")
	}
	if b := r.ByID("H07"); b.Payloads.Generator != "ssrf-safe" {
		t.Errorf("H07 generator = %q, want ssrf-safe", b.Payloads.Generator)
	}
	if b := r.ByID("H16"); b.Payloads.Generator != "xss-reflected" {
		t.Errorf("H16 generator = %q, want xss-reflected", b.Payloads.Generator)
	}
}
