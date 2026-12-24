package a01_access

// idor_remaining.go — IDOR remaining lane wiring for a01:
// Bearer headers, pair-id capture, identity sentinel bracket,
// seeded markers, semantic diff, variant + list scan.
// Own objects only; status alone never leaks.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"

	"shikari/core"
	"shikari/core/authz"
)

func pairIDFor(rawURL, aRole, bRole string) string {
	sum := sha256.Sum256([]byte(rawURL + "|" + aRole + "|" + bRole))
	return "pair-" + hex.EncodeToString(sum[:])[:12]
}

// getAs sends one GET as a session (cookie + Bearer/CSRF
// headers), pair-stamped when pairID is set.
func getAs(c *core.Client, rawURL string, s core.Session, pairID, pairRole string) (*core.Result, error) {
	client := c
	if pairID != "" {
		client = c.WithPairContext(pairID, pairRole, s.Role, "")
	}
	return client.GetWithHeaders(rawURL, s.AuthHeaders(rawURL))
}

func getGuest(c *core.Client, rawURL, pairID string) (*core.Result, error) {
	client := c
	if pairID != "" {
		client = c.WithPairContext(pairID, "control-anon", "no-session", "")
	}
	return client.Get(rawURL)
}

// identityFingerprints probes /me-class routes per session
// plus guest, on the inventory base host. Hash only.
func identityFingerprints(c *core.Client, base string, sessions []core.Session) map[string]string {
	return identityFingerprintsLive(c, base, sessions, false)
}

func identityFingerprintsLive(c *core.Client, base string, sessions []core.Session, live bool) map[string]string {
	fps := map[string]string{}
	if base == "" {
		return fps
	}
	probe := func(role string, s *core.Session) {
		for _, route := range authz.IdentityRoutes {
			var res *core.Result
			var err error
			if s == nil {
				res, err = c.Get(base + route)
			} else {
				if s.IdentityHash != "" && !live {
					fps[role] = s.IdentityHash
					return
				}
				res, err = getAs(c, base+route, *s, "", "")
			}
			if err == nil && res.Status == 200 && !core.IsBlocked(res) {
				if fp := authz.IdentityFingerprint(res.Body); fp != "" {
					fps[role] = fp
					return
				}
			}
		}
	}
	for i := range sessions {
		probe(sessions[i].Role, &sessions[i])
	}
	probe("no-session", nil)
	return fps
}

func baseOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// samePrincipalPair: sentinel says a and b are one principal
// and the route differentiates guest.
func samePrincipalPair(fps map[string]string, a, b core.Session) bool {
	fa, fb := fps[a.Role], fps[b.Role]
	if fa == "" || fa != fb {
		return false
	}
	return fps["no-session"] != fa
}
