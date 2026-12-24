// Package cors implements the BC04 CORS misconfiguration hunter (plan/38).
package cors

import (
	"net/http"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC04.
type Hunter struct{}

// Meta returns the BC04 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC04", Slug: "cors-misconfiguration", Name: "CORS Misconfiguration",
		CWE: "CWE-942", Ceiling: "Medium", Mode: "probe",
		Summary: "GET with Origin: https://evil.example; reflected ACAO with Allow-Credentials: true is a candidate.",
	}
}

// evilOrigin is the benign cross-origin value sent as the Origin header.
const evilOrigin = "https://evil.example"

// detectCORS reports whether probed response headers misconfigure CORS
// for the sent origin: the origin (or *) is reflected AND credentials
// are allowed. Either half alone is a miss.
func detectCORS(h http.Header, origin string) (bool, string) {
	acao := strings.TrimSpace(h.Get("Access-Control-Allow-Origin"))
	acac := strings.TrimSpace(h.Get("Access-Control-Allow-Credentials"))
	if acao == "" {
		return false, "no Access-Control-Allow-Origin header"
	}
	if !strings.EqualFold(acac, "true") {
		return false, "credentials not allowed (ACAO=" + acao + ")"
	}
	if acao == origin {
		return true, "origin reflected with Allow-Credentials: true"
	}
	if acao == "*" {
		// phase374 BC04: browsers reject wildcard+credentials;
		// it is a misconfiguration note, not a Medium.
		return true, "wildcard ACAO (*) with Allow-Credentials: true (browser-rejected combination)"
	}
	return false, "ACAO does not reflect origin and is not wildcard"
}

// Run probes the first endpoints with the evil Origin header.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 5) {
		res, err := c.GetWithHeaders(ep.URL, map[string]string{"Origin": evilOrigin})
		if err != nil || res == nil {
			continue
		}
		hit, why := detectCORS(res.Headers, evilOrigin)
		if !hit {
			continue
		}
		sev, conf := "Medium", "Medium"
		if strings.HasPrefix(why, "wildcard") {
			sev, conf = "Info", "Low"
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC04", n), "bc_cors-misconfiguration",
			"CORS misconfiguration: "+why, ep.URL, sev, conf,
			"A05:2021-Security Misconfiguration", "CWE-942",
			"probe: Origin: "+evilOrigin+"; ACAO="+res.Headers.Get("Access-Control-Allow-Origin")+
				"; Allow-Credentials="+res.Headers.Get("Access-Control-Allow-Credentials")))
	}
	if len(out) == 0 {
		return out, []string{"cors: no endpoint reflected the evil Origin with credentials allowed"}
	}
	return out, nil
}

// controlOrigin is a second, distinct cross-site origin. A
// server that reflects it too (with credentials) reflects
// arbitrary origins; one that reflects only evilOrigin may
// have that single origin allowlisted, which is not the
// arbitrary-reflection bug BC04 claims.
const controlOrigin = "https://shikari-control-2.example"

// Reconfirm re-sends the Origin probe to the candidate URL and
// measures two benign controls (fixwave Lane C B2):
//   - second-origin control: controlOrigin must also reflect
//     with credentials (arbitrary-origin reflection), or, for
//     the wildcard shape, also return wildcard+credentials;
//   - no-origin control: a request with no Origin header must
//     not return ACAO=evilOrigin (a static/cached header is
//     not Origin reflection). Wildcard is exempt here because
//     ACAO=* is origin-independent by definition; its control
//     is the second-origin consistency check.
//
// A control that cannot be measured (fetch failure) or that
// fails lands needs-review, never confirmed.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.GetWithHeaders(cd.URL, map[string]string{"Origin": evilOrigin})
	if err != nil || res == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	hit, why := detectCORS(res.Headers, evilOrigin)
	if !hit {
		return false, "no CORS reflection on re-probe"
	}
	wildcard := strings.HasPrefix(why, "wildcard")
	res2, err := c.GetWithHeaders(cd.URL, map[string]string{"Origin": controlOrigin})
	if err != nil || res2 == nil {
		return false, "needs-review: control unmeasured - second-origin control probe failed: " + errString(err)
	}
	hit2, why2 := detectCORS(res2.Headers, controlOrigin)
	if !hit2 {
		return false, "needs-review: control failed - only " + evilOrigin + " reflected; second origin " + controlOrigin + " did not reflect with credentials (single-origin allowlist, not arbitrary reflection)"
	}
	if wildcard != strings.HasPrefix(why2, "wildcard") {
		return false, "needs-review: control failed - reflection shape differs between origins (" + why + " vs " + why2 + ")"
	}
	if !wildcard {
		res0, err := c.Get(cd.URL)
		if err != nil || res0 == nil {
			return false, "needs-review: control unmeasured - no-origin control probe failed: " + errString(err)
		}
		if strings.TrimSpace(res0.Headers.Get("Access-Control-Allow-Origin")) == evilOrigin {
			return false, "needs-review: control failed - ACAO=" + evilOrigin + " also returned with no Origin header (static/cached header, not reflection)"
		}
		return true, "reproduced: " + why + "; control: second origin " + controlOrigin + " also reflected with credentials (arbitrary-origin reflection) and no-origin request did not return ACAO=" + evilOrigin
	}
	return true, "reproduced: " + why + "; control: second origin " + controlOrigin + " also returned wildcard ACAO with credentials (consistent wildcard shape)"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
