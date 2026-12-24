// Package a01_access implements H01 BOLA Hunter, Phase 0 slice, and
// the OWASP:2025 A01 module (see plan/04-TEST-ENGINE.md).
//
// Phase 0 real check — guest-access probe (safe, read-only GET only):
// for each inventory endpoint whose path looks auth-gated, fetch it as
// an unauthenticated guest. A 200 on an auth-gated path is a CANDIDATE
// (needs L8 3-pass validation + Burp Repeater confirm), never a finding.
// Cross-account replay (other user's object with another user's token)
// is Wave 2; Phase 0 records the matrix shape and never pretends to
// have replayed anything.
package a01_access

import (
	"fmt"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

var gatedHints = []string{
	"/admin", "/api/user", "/api/account", "/dashboard",
	"/escrow", "/deal", "/api/deal", "/api/order", "/settings",
	"/api/journey", "/profile",
}

func looksGated(path string) bool {
	p := strings.ToLower(path)
	for _, h := range gatedHints {
		if strings.Contains(p, h) {
			return true
		}
	}
	return false
}

// GuestProbe runs the Phase 0 guest-access check over an inventory.
// It returns candidates and the guest role-matrix rows.
func GuestProbe(c *core.Client, inv discovery.Inventory) ([]core.Candidate, map[string]int) {
	matrix := map[string]int{}
	var out []core.Candidate
	n := 0
	for _, ep := range inv.Endpoints {
		if !looksGated(ep.Path) {
			continue
		}
		n++
		res, err := c.Get(ep.URL)
		if err != nil {
			matrix[ep.Path] = 0
			continue
		}
		matrix[ep.Path] = res.Status
		if res.Status == 200 && !core.IsBlocked(res) {
			out = append(out, core.Candidate{
				ID:         fmt.Sprintf("EV-A01-%03d", n),
				Module:     "a01_access",
				Title:      "Auth-gated path returns 200 to unauthenticated guest (candidate)",
				URL:        ep.URL,
				Severity:   "Medium",
				Confidence: "Low",
				OWASP:      "OWASP:2025 A01",
				CWE:        "CWE-862",
				Proof: fmt.Sprintf("GET %s as guest -> HTTP %d, body %d bytes. "+
					"Requires L8 validation + cross-account replay (Wave 2) before it is a finding.",
					ep.URL, res.Status, res.BodyLength),
			})
		}
	}
	return out, matrix
}
