package a05_injection

import (
	"strings"
	"testing"
)

func TestDetectSQLiError(t *testing.T) {
	base := `<html><body>welcome</body></html>`
	probe := `<html><body>You have an error in your SQL syntax near ''1''</body></html>`
	hit, sig := DetectSQLiError(base, probe)
	if !hit || sig == "" {
		t.Fatalf("want SQLi error hit, got hit=%v sig=%q", hit, sig)
	}
	// Signature already in the baseline: not a hit (page always errors).
	if hit, _ := DetectSQLiError(probe, probe); hit {
		t.Fatal("want no hit when the baseline already contains the signature")
	}
	// Clean probe: no hit.
	if hit, _ := DetectSQLiError(base, `<html><body>welcome back</body></html>`); hit {
		t.Fatal("want no hit on a clean response")
	}
}

func TestParseSSTIMath(t *testing.T) {
	p, ok := ParseSSTIMath("{{7*7}}")
	if !ok || p != 49 {
		t.Fatalf("want product 49, got %d ok=%v", p, ok)
	}
	if _, ok := ParseSSTIMath("{{config.__class__}}"); ok {
		t.Fatal("want no match for a config-dump template")
	}
	if _, ok := ParseSSTIMath("{{7*'7'}}"); ok {
		t.Fatal("want no match for a string-repeat template (integer math only)")
	}
	if _, ok := ParseSSTIMath("hello"); ok {
		t.Fatal("want no match for a non-template line")
	}
}

func TestDetectSSTIMath(t *testing.T) {
	// Evaluated: product present, literal absent.
	if !DetectSSTIMath("{{7*7}}", "result: 49", 49) {
		t.Fatal("want hit when the product is present and the literal is absent")
	}
	// Reflected literally: not evaluation.
	if DetectSSTIMath("{{7*7}}", "you typed {{7*7}}", 49) {
		t.Fatal("want no hit when the template is reflected literally")
	}
	// Product absent: no hit.
	if DetectSSTIMath("{{7*7}}", "result: unknown", 49) {
		t.Fatal("want no hit when the product is absent")
	}
	// Guard against substring coincidence: "49" inside "491" still
	// counts as present (substring check) — the detector is a
	// candidate signal, not proof; validation re-checks live.
	if !DetectSSTIMath("{{7*7}}", "id=491", 49) {
		t.Fatal("want hit on substring presence (candidate signal)")
	}
}

func TestDetectLDAPError(t *testing.T) {
	base := `<html><body>welcome</body></html>`
	probe := `<html><body>LDAP error: invalid filter</body></html>`
	hit, sig := DetectLDAPError(base, probe)
	if !hit || sig == "" {
		t.Fatalf("want LDAP error hit, got hit=%v sig=%q", hit, sig)
	}
	// Signature already in the baseline: not a hit.
	if hit, _ := DetectLDAPError(probe, probe); hit {
		t.Fatal("want no hit when the baseline already contains the signature")
	}
	// Clean probe: no hit.
	if hit, _ := DetectLDAPError(base, `<html><body>welcome back</body></html>`); hit {
		t.Fatal("want no hit on a clean response")
	}
	// The probe's own metacharacters are not a signal.
	if hit, _ := DetectLDAPError(base, `<html><body>you typed *)(uid=*</body></html>`); hit {
		t.Fatal("want no hit when the probe value is merely reflected")
	}
}

func TestDetectNoSQLError(t *testing.T) {
	base := `<html><body>welcome</body></html>`
	probe := `<html><body>MongoError: unknown operator $ne</body></html>`
	hit, sig := DetectNoSQLError(base, probe)
	if !hit || sig == "" {
		t.Fatalf("want NoSQL error hit, got hit=%v sig=%q", hit, sig)
	}
	// Signature already in the baseline: not a hit.
	if hit, _ := DetectNoSQLError(probe, probe); hit {
		t.Fatal("want no hit when the baseline already contains the signature")
	}
	// Clean probe: no hit.
	if hit, _ := DetectNoSQLError(base, `<html><body>welcome back</body></html>`); hit {
		t.Fatal("want no hit on a clean response")
	}
	// The probe's own operator reflected back is NOT a signal
	// (the BC31 note: "$ne" / "$gt" are not signatures).
	if hit, _ := DetectNoSQLError(base, `<html><body>you typed {"$ne": ""}</body></html>`); hit {
		t.Fatal("want no hit when the probe operator is merely reflected")
	}
}

func TestDetectSSI(t *testing.T) {
	base := `<html><body>welcome</body></html>`
	// Evaluated: literal directive gone, date shown, baseline dateless.
	if !DetectSSI(`{"date":"2026-11-22"}`, base) {
		t.Fatal("want hit when the directive was evaluated to a date")
	}
	// Reflected literally: not evaluation.
	if DetectSSI(`you typed <!--#echo var="DATE_LOCAL" -->`, base) {
		t.Fatal("want no hit when the directive is reflected literally")
	}
	// No date in the probe response: no hit.
	if DetectSSI(`{"echo":"hello"}`, base) {
		t.Fatal("want no hit when no date value appears")
	}
	// Baseline already shows a date: no hit (the page is dated anyway).
	if DetectSSI(`{"date":"2026-11-22"}`, `<html><body>posted 2026-11-21</body></html>`) {
		t.Fatal("want no hit when the baseline already shows a date")
	}
	// Identical bodies: no hit.
	if DetectSSI(base, base) {
		t.Fatal("want no hit when probe and baseline bodies are identical")
	}
}

var _ = strings.Contains

func TestDetectXPathError(t *testing.T) {
	base := `<html><body>welcome</body></html>`
	probe := `{"error":"XPath syntax error: invalid expression. SequelizeDatabaseError: syntax error at or near \"'\"","seeded":true}`
	hit, sig := DetectXPathError(base, probe)
	if !hit || sig == "" {
		t.Fatalf("want XPath error hit, got hit=%v sig=%q", hit, sig)
	}
	if hit, _ := DetectXPathError(probe, probe); hit {
		t.Fatal("want no hit when the baseline already contains the signature")
	}
	if hit, _ := DetectXPathError(base, `<html><body>welcome back</body></html>`); hit {
		t.Fatal("want no hit on a clean response")
	}
}

func TestDetectHPP(t *testing.T) {
	base1 := `{"results":[]}`
	base2 := `{"results":[]}`
	dup := `{"results":["q=1","q=2"],"seeded":true}`
	if !DetectHPP(base1, base2, dup) {
		t.Fatal("want HPP hit when the duplicated response differs from both singles")
	}
	// First-value wins: the duplicated response equals baseline1.
	if DetectHPP(base1, base2, base1) {
		t.Fatal("want no HPP hit when the duplicated response equals the first single")
	}
	// Last-value wins: equals baseline2.
	if DetectHPP(base1, base2, base2) {
		t.Fatal("want no HPP hit when the duplicated response equals the second single")
	}
}
