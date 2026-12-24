package payloads

import (
	"path/filepath"
	"regexp"
	"testing"
)

// or11Re mirrors the vendored-loader deny rule for the bare tautology
// "or 1=1" (plan/82 fix #1): case-insensitive, word-boundary, so
// innocent lines containing "or" or "1=1" on their own are kept.
var or11Re = regexp.MustCompile(`(?i)\bor\s+1\s*=\s*1\b`)

func TestLineAllowedOr11Dropped(t *testing.T) {
	// The 4 lines the plan/81 audit found surviving the loader.
	drop := []string{
		"OR 1=1",
		"OR 1=1#",
		"OR 1=1-- ",
		"1 or 1=1",
		// Variants of the same tautology.
		"Or 1=1",
		"oR 1 = 1",
		"1' OR 1=1--",
		"' OR 1=1 --",
		"UNION SELECT 1 OR 1=1",
	}
	for _, l := range drop {
		if lineAllowed(l) {
			t.Fatalf("want lineAllowed(%q) == false (bare or 1=1)", l)
		}
		if !or11Re.MatchString(l) {
			t.Fatalf("want test regex to match %q", l)
		}
	}
}

func TestLineAllowedOr11Kept(t *testing.T) {
	// Innocent lines: "or" or "1=1" alone, quoted 1s, or 1=1 as a
	// substring of something else must survive the word-boundary rule.
	keep := []string{
		"1=1",
		"' OR '1'='1",
		"' OR 1='1",
		"http://example.com/?x=1",
		"ORDER BY 1",
		"OR 1=12",
		"OR 1=1x",
		"before 1=1",
		"SELECT error FROM t WHERE id=1",
		"color=1",
		"{{7*7}}",
	}
	for _, l := range keep {
		if !lineAllowed(l) {
			t.Fatalf("want lineAllowed(%q) == true (not a bare or 1=1)", l)
		}
		if or11Re.MatchString(l) {
			t.Fatalf("want test regex NOT to match %q", l)
		}
	}
}

func TestVendoredSqliHasNoOr11(t *testing.T) {
	root := filepath.Join(repoRoot(t), DefaultVendorRoot)
	if !VendorAvailable(root) {
		t.Skip("vendored tree not present")
	}
	got, st, err := LoadClass("sqli", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatalf("LoadClass(sqli): want >0 safe payloads, got 0 (%+v)", st)
	}
	for _, p := range got {
		if or11Re.MatchString(p.Text) {
			t.Fatalf("sqli payload %s still contains bare or 1=1", p.Ref())
		}
	}
	// First sampled probe: interleaveMagic puts MAGIC first (plan/85)
	// and sample() takes the first ProbeSample, so the first probe sent
	// at every injectable point IS a magic sqli payload. The vendored
	// half is still guarded below: the first loaded vendored sqli
	// payload must not be the tautology, by text or by the deny regex
	// (the plan/81 audit found it was bare "OR 1=1").
	first := got[0]
	if first.Text == "OR 1=1" || or11Re.MatchString(first.Text) {
		t.Fatalf("first sqli payload must not be or 1=1, got %q (%s)", first.Text, first.Ref())
	}
	// The magic half of the first sample is tautology-free by
	// construction (genSQLi builds OR 7*7=49 etc.); check the sampled
	// magic sqli payloads too, so the whole first sample is covered.
	magic, err := Sample("sqli", true, 3)
	if err != nil {
		t.Fatalf("Sample(sqli): %v", err)
	}
	if len(magic) == 0 {
		t.Fatal("Sample(sqli): want >0 magic payloads")
	}
	for _, mp := range magic {
		if or11Re.MatchString(mp.Text) {
			t.Fatalf("magic sqli payload %q contains bare or 1=1", mp.Text)
		}
	}
	t.Logf("sqli: %d vendored payloads, first is %s; %d magic sampled, none or 1=1", len(got), first.Ref(), len(magic))
}

func TestVendoredTotalConsistent(t *testing.T) {
	root := filepath.Join(repoRoot(t), DefaultVendorRoot)
	if !VendorAvailable(root) {
		t.Skip("vendored tree not present")
	}
	want := 0
	for _, m := range Mapped {
		got, _, err := Load(m.Hunter, root)
		if err != nil {
			t.Fatalf("Load(%s): %v", m.Hunter, err)
		}
		want += len(got)
	}
	for _, m := range InjectionMapped {
		got, _, err := LoadClass(m.Class, root)
		if err != nil {
			t.Fatalf("LoadClass(%s): %v", m.Class, err)
		}
		want += len(got)
	}
	if got := VendoredTotal(root); got != want {
		t.Fatalf("VendoredTotal = %d, want %d (sum of per-hunter/per-class loads)", got, want)
	}
	t.Logf("vendored total: %d payloads (magic total is separate, from GenerateAll)", want)
}
