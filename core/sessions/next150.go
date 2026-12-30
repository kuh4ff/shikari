package sessions

// NEXT150 /me-absent distinctness fallback (30 Dec 2026 IST).
// Pehla fallback: identity field auth-required owner-response
// me mile + guest refused => hash, provenance
// identity_source: owner-response:<route-class> (/me daava
// nahi). Dusra: shape-only farak kamzor saboot named,
// PairReady ready nahi. Cookie farak = account farak kabhi
// nahi. NEXT141 owner-producer seam: session runner
// baseline/swap observation yahi probe shape deta hai;
// seam bina distinctness mint 0.

import (
	"encoding/json"
	"sort"
	"strings"
)

// OwnerResponseRoutes are auth-required route classes tried
// only after /me-class routes fail.
var OwnerResponseRoutes = []string{
	"/api/account", "/api/orders", "/api/dashboard",
	"/api/settings", "/api/user", "/account",
}

// DistinctnessFallback is hash-only, safe to print/store.
type DistinctnessFallback struct {
	Hash    string
	Source  string // identity_source value
	Verdict string // owner-response | shape-only-unproven | unknown
	Note    string
}

func routeClass(path string) string {
	p := strings.Trim(path, "/")
	p = strings.ReplaceAll(p, "/", "-")
	if p == "" {
		return "root"
	}
	return p
}

func sessionHeaders(s Session, u string) map[string]string {
	h := map[string]string{}
	if c := s.HeaderForURL(u); c != "" {
		h["Cookie"] = c
	}
	if s.targetAllowsHost(ProbeHost(u)) {
		for k, v := range s.Headers {
			h[k] = v
		}
	}
	return h
}

// OwnerResponseIdentity probes owner routes for one session.
func OwnerResponseIdentity(probe IdentityProbeFunc, base string, sess Session) DistinctnessFallback {
	base = strings.TrimSuffix(base, "/")
	for _, path := range OwnerResponseRoutes {
		u := base + path
		gs, _, gerr := probe(u, nil)
		if gerr != nil || gs == 200 || gs == 0 {
			continue // guest not refused: proves nothing
		}
		st, body, err := probe(u, sessionHeaders(sess, u))
		if err != nil || st != 200 {
			continue
		}
		if hash := ExtractIdentityHash(body); hash != "" {
			src := "owner-response:" + routeClass(path)
			return DistinctnessFallback{Hash: hash, Source: src, Verdict: "owner-response",
				Note: "identity_source: " + src + " (guest refused, identity field in owner response; not a /me claim)"}
		}
	}
	return DistinctnessFallback{Verdict: "unknown",
		Note: "no owner-response identity field with guest refused — distinctness unproven"}
}

func shapeHash(body string) string {
	var v any
	if json.Unmarshal([]byte(body), &v) != nil {
		return ""
	}
	var keys []string
	var walk func(x any, prefix string, depth int)
	walk = func(x any, prefix string, depth int) {
		if depth > 4 {
			return
		}
		switch t := x.(type) {
		case map[string]any:
			for k, raw := range t {
				keys = append(keys, prefix+k)
				walk(raw, prefix+k+".", depth+1)
			}
		case []any:
			if len(t) > 0 {
				walk(t[0], prefix+"[].", depth+1)
			}
		}
	}
	walk(v, "", 0)
	sort.Strings(keys)
	return Hash(strings.Join(keys, ","))
}

// ShapeOnlyDistinctness: shape farak account farak ka proof
// nahi — verdict hamesha unproven, hash mint 0, PairReady
// is par ready nahi hoga.
func ShapeOnlyDistinctness(probe IdentityProbeFunc, base string, a, b Session) DistinctnessFallback {
	base = strings.TrimSuffix(base, "/")
	for _, path := range append(append([]string{}, IdentityRoutes...), OwnerResponseRoutes...) {
		u := base + path
		gs, _, gerr := probe(u, nil)
		if gerr != nil || gs == 200 || gs == 0 {
			continue
		}
		sa, bodyA, errA := probe(u, sessionHeaders(a, u))
		sb, bodyB, errB := probe(u, sessionHeaders(b, u))
		if errA != nil || errB != nil || sa != 200 || sb != 200 {
			continue
		}
		ha, hb := shapeHash(bodyA), shapeHash(bodyB)
		if ha != "" && hb != "" && ha != hb {
			return DistinctnessFallback{Verdict: "shape-only-unproven",
				Note: "distinctness shape-only, unproven on " + path + " (guest refused, owner/peer shape differ; shape is not account proof, PairReady stays not-ready)"}
		}
	}
	return DistinctnessFallback{Verdict: "unknown",
		Note: "distinctness shape-only, unproven — no shape difference with guest refused"}
}
