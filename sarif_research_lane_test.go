package main

import (
	"strings"
	"testing"

	"shikari/core"
)

// Research lane R1: CLI SARIF must use valid SARIF 2.1.0 levels and
// carry the same partialFingerprint identity as the bundle SARIF, so
// importers deduplicate the same finding across runs and formats.
func TestSarifResultsValidLevelsAndFingerprint(t *testing.T) {
	findings := []core.Candidate{
		{ID: "F1", Module: "h01", Title: "IDOR", URL: "https://example.com/api/orders/1", Severity: "High", Confidence: "High", CWE: "CWE-639", OWASP: "A01"},
		{ID: "F2", Module: "h01", Title: "IDOR", URL: "https://example.com/api/orders/1", Severity: "Medium", Confidence: "Low", CWE: "CWE-639", OWASP: "A01"},
		{ID: "F3", Module: "h02", Title: "Header", URL: "https://example.com/?token=SECRETVALUE123", Severity: "Info", Confidence: "Low"},
	}
	results := sarifResults(findings)
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	wantLevels := []string{"error", "warning", "note"}
	fps := make([]string, 3)
	for i, r := range results {
		m := r.(map[string]any)
		if m["level"] != wantLevels[i] {
			t.Fatalf("result %d level = %v, want %s", i, m["level"], wantLevels[i])
		}
		pf := m["partialFingerprints"].(map[string]any)
		fp, _ := pf["shikari/v1"].(string)
		if len(fp) != 16 {
			t.Fatalf("result %d fingerprint = %q, want 16 hex chars", i, fp)
		}
		fps[i] = fp
		if _, ok := m["locations"]; !ok {
			t.Fatalf("result %d has no locations", i)
		}
	}
	// Same module|url|title = same identity across runs/formats.
	if fps[0] != fps[1] {
		t.Fatalf("identical finding fingerprints differ: %s vs %s", fps[0], fps[1])
	}
	if fps[0] == fps[2] {
		t.Fatal("different findings share a fingerprint")
	}
	// Secret in URL must not reach the SARIF message or location.
	third := results[2].(map[string]any)
	msg := third["message"].(map[string]any)["text"].(string)
	if strings.Contains(msg, "SECRETVALUE123") {
		t.Fatalf("secret leaked into SARIF message: %s", msg)
	}
	// One rule per distinct module.
	rules := sarifRules(findings)
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2 distinct modules", len(rules))
	}
	if got := sarifLevel("Critical"); got != "error" {
		t.Fatalf("sarifLevel(Critical) = %s", got)
	}
	if got := sarifLevel("bogus"); got != "note" {
		t.Fatalf("sarifLevel(bogus) = %s, want note", got)
	}
	if len(sarifResults(nil)) != 0 || len(sarifRules(nil)) != 0 {
		t.Fatal("empty findings must give empty results/rules, not nil-panic")
	}
}
