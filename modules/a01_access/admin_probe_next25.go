package a01_access

// NEXT25: authenticated vertical broken-access-control probe.
// GuestProbe sees admin paths guest can read; DeepReplay sees
// horizontal IDOR. Neither sees the auth-only class where a
// LOW-privilege own session reads an admin surface that guest
// is refused (401/403) - the bug exists only after login, so
// it is invisible until auth capture actually works (user
// order NEXT25: auth/IDOR hunt me asal kaam kare, bugs find
// kare). Read-only GET, own sessions only, test-admin role
// excluded (admin reading admin proves nothing). Candidate,
// never a confirmed finding: severity/role model is the
// program's to confirm.

import (
	"fmt"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

var adminHints = []string{"/admin", "/api/admin", "/admin-panel", "/manage/users", "/internal/admin"}

func looksAdmin(path string) bool {
	p := strings.ToLower(path)
	for _, h := range adminHints {
		if strings.Contains(p, h) {
			return true
		}
	}
	return false
}

// AuthenticatedAdminProbe returns one candidate per admin-hint
// endpoint where guest is refused (401/403) but a low-privilege
// live session gets 200. Clean controls (403 for everyone,
// 200 for guest - GuestProbe's lane) produce nothing here.
func AuthenticatedAdminProbe(c *core.Client, inv discovery.Inventory, live []core.Session) []core.Candidate {
	var lowPriv []core.Session
	for _, s := range live {
		if strings.Contains(strings.ToLower(s.Role), "admin") {
			continue
		}
		lowPriv = append(lowPriv, s)
	}
	if len(lowPriv) == 0 {
		return nil
	}
	var out []core.Candidate
	n := 0
	for _, ep := range inv.Endpoints {
		if !looksAdmin(ep.Path) {
			continue
		}
		guest, err := c.Get(ep.URL)
		if err != nil || (guest.Status != 401 && guest.Status != 403) {
			continue // guest-readable = GuestProbe lane; unreachable = no claim
		}
		for _, s := range lowPriv {
			res, err := getAs(c, ep.URL, s, "", "")
			if err != nil || res.Status != 200 || core.IsBlocked(res) {
				continue
			}
			n++
			out = append(out, core.Candidate{
				ID:         fmt.Sprintf("EV-A01-ADM%03d", n),
				Module:     "a01_access",
				Title:      "Admin surface readable by low-privilege authenticated session (vertical broken access control, candidate)",
				URL:        ep.URL,
				Severity:   "High",
				Confidence: "Medium",
				OWASP:      "OWASP:2025 A01",
				CWE:        "CWE-863",
				Proof: fmt.Sprintf("GET %s as guest -> HTTP %d (refused); same GET as own low-privilege session %s -> HTTP 200, body %d bytes. Auth-only class: invisible without a captured session. Confirm the role model (this account must not be an admin) before reporting; payable 0 claimed.",
					ep.URL, guest.Status, s.Role, res.BodyLength),
			})
			break // one candidate per endpoint, distinct count
		}
	}
	return out
}
