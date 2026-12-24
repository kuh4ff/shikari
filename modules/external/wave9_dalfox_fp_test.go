package external

import (
	"testing"

	"shikari/core"
)

// FP lane 2026-12-17: dalfox corroboration needs the exact same
// param. Empty param must not wildcard, and param=q must not match
// param=query by substring.
func TestDalfoxCrossConfirmExactParamOnly(t *testing.T) {
	h16 := core.Candidate{Module: "h16_payload", URL: "https://example.com/s?query=1",
		Proof: "scenario=reflected param=query executable context"}
	// Substring trap: dalfox param=q, h16 param=query.
	dalQ := core.Candidate{Module: "tools_dalfox", URL: "https://example.com/s?q=1",
		Proof: "payload-ref=dalfox:abc param=q | dalfox reflected XSS"}
	if DalfoxCrossConfirmed(dalQ, []core.Candidate{dalQ, h16}) {
		t.Fatal("param=q must not substring-match param=query")
	}
	// Empty-param wildcard trap.
	dalNone := core.Candidate{Module: "tools_dalfox", URL: "https://example.com/s",
		Proof: "payload-ref=dalfox:abc | dalfox reflected XSS"}
	if DalfoxCrossConfirmed(dalNone, []core.Candidate{dalNone, h16}) {
		t.Fatal("empty param must not wildcard-match any h16 scenario")
	}
	// Exact param still cross-confirms.
	dalExact := core.Candidate{Module: "tools_dalfox", URL: "https://example.com/s?query=1",
		Proof: "payload-ref=dalfox:abc param=query | dalfox reflected XSS"}
	if !DalfoxCrossConfirmed(dalExact, []core.Candidate{dalExact, h16}) {
		t.Fatal("exact param=query must cross-confirm")
	}
}
