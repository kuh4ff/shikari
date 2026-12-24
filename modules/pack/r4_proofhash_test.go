package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"shikari/core/payloads"
)

// sha256Hex is the direct sha256 of a hand-built value — the OLD
// proof construction (sqli_deep.go / xss_deep.go before R4).
func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// TestR4OldDirectSHA256FailsToResolve is the §1D.1 regression
// test: the OLD path built a "magic:<class> sha256:<hash>"
// proof from the direct sha256 of a hand-built sent value, but
// resolveMagicPayload matches the sha256 of a GENERATED magic
// payload's text. A hand-built value resolves only if that
// exact text happens to be a generated payload — and for the
// values below it is not. The old construction therefore
// claimed "magic:" for proofs that could never be loaded back
// (the 12 rejected SSTI candidates were rejected on exactly
// this). The new deepProofRef falls back to "deep:<class>"
// with the same hash instead of claiming "magic:".
func TestR4OldDirectSHA256FailsToResolve(t *testing.T) {
	cases := []struct{ class, value string }{
		// SSTI templates the ssti_deep runner can emit
		// (gap analysis §1C/§1D.1): only {{7*7}} resolves.
		{"ssti", "{{7*8}}"},
		{"ssti", "${7*7}"},
		{"ssti", "${7*8}"},
		{"ssti", "<%= 7*7 %>"},
		{"ssti", "<%= 7*8 %>"},
		{"ssti", "#{7*7}"},
		{"ssti", "#{7*8}"},
		// SQLi hand-built values the sqli_deep runner sends.
		{"sqli", "'"},
		{"sqli", "\""},
		{"sqli", "' OR '1'='1"},
		{"sqli", "1 AND 1=1"},
		{"sqli", "1 AND 1=2"},
		{"sqli", "' AND '1'='1"},
		{"sqli", "' AND '1'='2"},
		{"sqli", "1 AND 5*5=25"},
		{"sqli", "' AND 5*5=25-- "},
		{"sqli", "' AND '1'='1' AND '%'='"},
		{"sqli", "' AND '1'='2' AND '%'='"},
		{"sqli", "' UNION SELECT 'SHIKARI_UNION_7x9',NULL-- "},
		{"sqli", "' AND SLEEP(5)-- "},
		{"sqli", "' OR 1=1-- "},
	}
	for _, tc := range cases {
		hash := sha256Hex(tc.value)
		if _, err := resolveMagicPayload(tc.class, hash); err == nil {
			t.Errorf("OLD path: hand-built %s %q resolved (hash %s) — the regression is gone or the fixture moved", tc.class, tc.value, hash)
		}
		// The NEW path must not claim "magic:" for it.
		proof := deepProofRef(tc.class, tc.value, "id", "query", "")
		if strings.HasPrefix(proof, "magic:") {
			t.Errorf("NEW path: deepProofRef(%s, %q) = %q — must be deep:, not magic:", tc.class, tc.value, proof)
		}
		if !strings.HasPrefix(proof, "deep:"+tc.class+" sha256:"+hash) {
			t.Errorf("NEW path: deepProofRef(%s, %q) = %q — want deep:<class> sha256:<direct-hash>", tc.class, tc.value, proof)
		}
	}
}

// TestR4SSTILeadResolves is the one exception in the table:
// {{7*7}} IS the first generated ssti payload, so its direct
// sha256 resolves — and deepProofRef honestly keeps the
// "magic:" prefix for it. This is the EV-SSTI-001 / SSTI-017
// lead hash (d095461a…): the FIXTURE resolves; the production
// candidate is still UNVERIFIED until the live re-evaluation
// after laptop apply.
func TestR4SSTILeadResolves(t *testing.T) {
	const lead = "{{7*7}}"
	hash := sha256Hex(lead)
	if !strings.HasPrefix(hash, "d095461a") {
		t.Fatalf("sha256(%q) = %s, want prefix d095461a (fixture drift)", lead, hash)
	}
	p, err := resolveMagicPayload("ssti", hash)
	if err != nil {
		t.Fatalf("OLD path unexpectedly failed for the lead: %v", err)
	}
	if p.Text != lead {
		t.Fatalf("resolved payload text %q, want %q", p.Text, lead)
	}
	proof := deepProofRef("ssti", lead, "q", "query", "")
	if !strings.HasPrefix(proof, "magic:ssti sha256:"+hash) {
		t.Fatalf("deepProofRef(ssti, %q) = %q — want magic:ssti for a genuinely generated payload", lead, proof)
	}
}

// TestR4XSSNoMagicGenerator: there is no magic generator named
// "xss" (the classes are xss-reflected / xss-stored / xss-dom),
// so EVERY magic:xss proof was unresolvable by construction.
// deepProofRef must fall back to deep:xss for all of them.
func TestR4XSSNoMagicGenerator(t *testing.T) {
	if _, err := payloads.Generate("xss", true); err == nil {
		t.Fatal("payloads.Generate(\"xss\") succeeded — a generator named xss now exists; the deep:xss fallback may be wrong")
	}
	for _, v := range []string{"<svg onload=SHIKARI7X7>", "\" onmouseover=SHIKARI7X7", "';SHIKARI7X7;//"} {
		hash := sha256Hex(v)
		if _, err := resolveMagicPayload("xss", hash); err == nil {
			t.Errorf("resolveMagicPayload(xss, %s) unexpectedly resolved", hash)
		}
		proof := deepProofRef("xss", v, "q", "query", "")
		if !strings.HasPrefix(proof, "deep:xss sha256:"+hash) {
			t.Errorf("deepProofRef(xss, %q) = %q — want deep:xss", v, proof)
		}
	}
}

// TestR4GenuineMagicPayloadsResolve is the positive control:
// sampled genuine magic payloads for sqli and ssti resolve
// through resolveMagicPayload, and deepProofRef keeps the
// "magic:" prefix for them.
func TestR4GenuineMagicPayloadsResolve(t *testing.T) {
	for _, class := range []string{"sqli", "ssti"} {
		all, err := payloads.Generate(class, true)
		if err != nil {
			t.Fatalf("payloads.Generate(%q): %v", class, err)
		}
		if len(all) == 0 {
			t.Fatalf("payloads.Generate(%q) returned no payloads", class)
		}
		// Sample the first, a middle and the last payload.
		for _, mp := range []payloads.MagicPayload{all[0], all[len(all)/2], all[len(all)-1]} {
			p := magicPayload(mp)
			got, err := resolveMagicPayload(class, p.SHA256)
			if err != nil {
				t.Fatalf("genuine %s payload %q (sha256 %s) failed to resolve: %v", class, mp.Text, p.SHA256, err)
			}
			if got.Text != mp.Text {
				t.Fatalf("resolved %s payload text %q, want %q", class, got.Text, mp.Text)
			}
			proof := deepProofRef(class, mp.Text, "id", "query", "")
			if !strings.HasPrefix(proof, "magic:"+class+" sha256:"+p.SHA256) {
				t.Fatalf("deepProofRef(%s, genuine) = %q — want magic:%s", class, proof, class)
			}
		}
	}
}
