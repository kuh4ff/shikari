package hunters

import (
	"strings"
	"testing"
)

// NEXT145 K2: ApplyValidateVerdicts precedence
// confirmed > evidenced > refuted, lines named.
func TestNext145K2ValidateVerdictPrecedence(t *testing.T) {
	evidence := map[string]map[string]HopOutcome{
		"chain.idor-authz": {"idor-read": HopEvidenced, "mass-assign": HopEvidenced},
	}
	updated, lines := ApplyValidateVerdicts(evidence, map[string]string{
		"chain.idor-authz/idor-read":   "confirmed",
		"chain.idor-authz/mass-assign": "refuted",
	})
	if updated["chain.idor-authz"]["idor-read"] != HopConfirmed {
		t.Fatalf("confirmed fold fail: %v", updated)
	}
	if updated["chain.idor-authz"]["mass-assign"] != HopEvidenced {
		t.Fatalf("evidenced hop refuted se gir gaya, precedence toota: %v", updated)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "CONFIRMED") || !strings.Contains(joined, "precedence") {
		t.Fatalf("verdict lines named nahi: %v", lines)
	}
	// Khaali hop par refuted lagta hai.
	updated, _ = ApplyValidateVerdicts(map[string]map[string]HopOutcome{}, map[string]string{
		"chain.idor-authz/idor-read": "refuted",
	})
	if updated["chain.idor-authz"]["idor-read"] != HopRefuted {
		t.Fatalf("refuted fold fail: %v", updated)
	}
}
