// Package massassignment implements the BC30 mass assignment hunter
// (plan/38).
//
// phase374 BC30 SAFETY: the old hunter hardcoded approved=true and
// POSTed to EVERY API-ish endpoint uncapped, calling echo
// "accepted" at Medium/Medium. Echo is not binding, and the
// approval bypass contradicted the core/api arm's own gate. This
// hunter is now IDENTIFY-ONLY: it lists own-object write-route
// candidates as Info and sends nothing. The real probe lives in
// core/api (massassign.go): --approve-gated, schema-learned benign
// field, persistence follow-up GET, revert.
package massassignment

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC30.
type Hunter struct{}

// Meta returns the BC30 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC30", Slug: "mass-assignment", Name: "Mass Assignment",
		CWE: "CWE-915", Ceiling: "Medium", Mode: "identify",
		Summary: "Identify-only: lists write routes for the core/api mass-assign arm; sends nothing itself.",
	}
}

// extraField is the only extra field ever sent. It is benign by design.
const extraField = "shikari_test_field"

// probeBody is the exact JSON body sent on every probe and re-probe.
var probeBody = []byte(`{"shikari_test_field":"` + spec.Marker + `"}`)

// fieldAccepted reports whether the response echoes the benign extra
// field together with the marker value. The field name alone (e.g. in
// an error message) is not acceptance.
func fieldAccepted(body, field, marker string) bool {
	return strings.Contains(body, `"`+field+`"`) && strings.Contains(body, marker)
}

// isJSONAPIEndpoint reports whether an endpoint is a JSON API target.
func isJSONAPIEndpoint(ep discovery.Endpoint) bool {
	switch strings.ToUpper(ep.Method) {
	case "POST", "PUT", "PATCH":
		return true
	}
	if len(ep.JSONFields) > 0 {
		return true
	}
	return strings.Contains(strings.ToLower(ep.Path), "/api/")
}

// Run lists JSON write routes as Info leads for the core/api arm.
// It sends NO request: mutation probing needs --approve, an own
// test-account session, and persistence+revert (core/api).
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	n := 0
	seen := map[string]bool{}
	truncated := 0
	for _, ep := range inv.Endpoints {
		m := strings.ToUpper(ep.Method)
		if m != "POST" && m != "PUT" && m != "PATCH" {
			continue // GET /api/docs etc. never qualify (P6)
		}
		if len(ep.JSONFields) == 0 && !strings.Contains(strings.ToLower(ep.Path), "/api/") {
			continue
		}
		key := m + " " + ep.URL
		if seen[key] {
			continue // batch11: duplicate routes are one lead
		}
		seen[key] = true
		if len(out) >= 5 {
			truncated++
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC30", n), "bc_mass-assignment",
			"Mass assignment surface: JSON write route (identify only)", ep.URL, "Info", "Low",
			"A01:2021-Broken Access Control", "CWE-915",
			"identify: "+m+" "+ep.URL+" is a JSON write route; no probe sent by this hunter. Run the core/api mass-assign arm with --approve on your own object: benign schema-learned field, persistence follow-up, revert. Echo alone is never proof."))
	}
	if len(out) == 0 {
		return nil, []string{"mass-assignment: no JSON write routes in inventory (identify-only; core/api arm does the gated probe)"}
	}
	if truncated > 0 {
		return out, []string{"mass-assignment: leads capped at 5, " + itoa(truncated) + " more write route(s) not listed (identify-only)"}
	}
	return out, nil
}

// Reconfirm never re-POSTs (P8: repeat mutation, duplicate
// objects). Persistence proof belongs to the core/api arm.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "needs-review: identify-only lead; confirm via core/api mass-assign arm (own object, persistence + revert)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
