// Package blind implements PSW01: boolean-based blind SQL injection
// (PortSwigger: SQL injection / Blind SQL injection).
//
// The existing SQLi hunter (inj_sqli, a05_injection) is error-based
// only (plan/38). This hunter adds the boolean-blind variant: the
// same parameter is sent with a TRUE condition (1=1) and a FALSE
// condition (1=2). A candidate needs the TRUE response to differ
// from the FALSE response AND to be stable across a repeat fetch.
// No data is extracted, no UNION, no time delay, no error text is
// needed — the signal is a reproducible boolean diff only.
package blind

import (
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW01.
type Hunter struct{}

// Meta returns the PSW01 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW01", Slug: "sql-injection-blind", Name: "SQL Injection (Boolean Blind)",
		CWE: "CWE-89", Ceiling: "Medium", Mode: "probe",
		Summary: "Same param sent with TRUE (1=1) and FALSE (1=2) conditions; a stable TRUE-vs-FALSE response diff is a candidate.",
	}
}

const (
	trueCond  = "1=1"
	falseCond = "1=2"
)

// detectBlind reports whether the TRUE response is stable and
// differs from the FALSE response. All three bodies must be
// non-empty; a missing/empty FALSE body is a miss, not a hit.
func detectBlind(true1, falseBody, true2 string) bool {
	if true1 == "" || falseBody == "" || true2 == "" {
		return false
	}
	if true1 != true2 {
		return false
	}
	return true1 != falseBody
}

// probeURL REPLACES param's value (phase374 P7: appending left
// the original value first, so first-value servers never saw the
// probe and the candidate URL was ambiguous for replay). The
// condition is percent-encoded on the wire and decoded by the
// server to the same 1=1 / 1=2 literal.
func probeURL(epURL, param, value string) string {
	u, err := url.Parse(epURL)
	if err != nil {
		return epURL
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// stripEcho removes the probe literals from a body so a page that
// merely reflects q=1=1 vs q=1=2 cannot manufacture a diff
// (phase374 P2 reflection/literal false positive).
func stripEcho(body string) string {
	for _, v := range []string{trueCond, falseCond, "1%3D1", "1%3D2", "3=3", "3=4"} {
		body = strings.ReplaceAll(body, v, "")
	}
	return body
}

func pickParam(ep discovery.Endpoint) string {
	for _, p := range ep.Params {
		if strings.EqualFold(p, "id") || strings.EqualFold(p, "q") {
			return p
		}
	}
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return ""
}

// Run probes the first endpoints that carry a query param.
// phase374 P1: injection probes are payload-gated; without
// --payloads --approve payloads nothing is sent. Benign TRUE/FALSE
// differential only - never extraction, UNION, or time-delay.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("sql-injection-blind")}
	}
	var out []core.Candidate
	var skips []string
	n := 0
	// Batch12: relevant-first whole-inventory selection (was
	// FirstEndpoints(5) starvation), sensitive params never
	// picked, truncation/no-surface named. Bare-condition arm
	// only: quote-context (1' AND 1=1) is a manual/deep arm, a
	// clean result here is not "SQLi clean".
	points, eligible := spec.OrderedPoints(inv, 5, func(ep discovery.Endpoint) (string, bool, bool) {
		param, pref := spec.PickParam(ep, []string{"id", "q", "search", "query", "name", "category", "page"})
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"sql-injection-blind: no-surface (no GET endpoint with a probeable param)"}
	}
	if eligible > len(points) {
		skips = append(skips, "sql-injection-blind: probed 5 of "+itoa12(eligible)+" param points (cap 5, rest not probed)")
	}
	for _, pt := range points {
		ep := pt.Endpoint
		param := pt.Param
		t1, err := c.GetNoRedirect(probeURL(ep.URL, param, trueCond))
		if err != nil || t1 == nil {
			continue
		}
		f, err := c.GetNoRedirect(probeURL(ep.URL, param, falseCond))
		if err != nil || f == nil {
			continue
		}
		t2, err := c.GetNoRedirect(probeURL(ep.URL, param, trueCond))
		if err != nil || t2 == nil {
			continue
		}
		if t1.Status != f.Status || t1.Status != t2.Status {
			continue // WAF/500/redirect diff is not a boolean oracle (P5)
		}
		if !detectBlind(stripEcho(t1.Body), stripEcho(f.Body), stripEcho(t2.Body)) {
			continue
		}
		// Benign-literal control: two ordinary different literals
		// must NOT diff the same way, or this is search/reflection
		// behaviour, not a condition oracle (P2).
		c1, err1 := c.GetNoRedirect(probeURL(ep.URL, param, "3=3"))
		c2, err2 := c.GetNoRedirect(probeURL(ep.URL, param, "3=4"))
		if err1 != nil || err2 != nil || c1 == nil || c2 == nil {
			continue
		}
		if stripEcho(c1.Body) != stripEcho(c2.Body) {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("PSW01", n), "psw_sql-injection-blind",
			"Boolean-blind SQL injection: TRUE/FALSE condition diff", probeURL(ep.URL, param, trueCond),
			"Medium", "Low", "A03:2021-Injection", "CWE-89",
			"probe: param "+param+" TRUE="+trueCond+" vs FALSE="+falseCond+"; TRUE response stable across two fetches and differs from FALSE; no data extracted"))
	}
	if len(out) == 0 {
		skips = append(skips, "sql-injection-blind: no stable TRUE-vs-FALSE diff on probed params")
	}
	return out, skips
}

// Reconfirm re-sends TRUE, FALSE, TRUE to the candidate URL (which
// already carries the TRUE probe) and re-runs the detector.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("sql-injection-blind")
	}
	t1, err := c.GetNoRedirect(cd.URL)
	if err != nil || t1 == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	// Derive the FALSE URL by swapping the TRUE condition value.
	falseURL := strings.Replace(cd.URL, "1%3D1", "1%3D2", 1)
	if falseURL == cd.URL {
		falseURL = strings.Replace(cd.URL, trueCond, falseCond, 1)
	}
	f, err := c.GetNoRedirect(falseURL)
	if err != nil || f == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	t2, err := c.GetNoRedirect(cd.URL)
	if err != nil || t2 == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	// Batch12: reconfirm parity with Run - all statuses equal
	// and the benign-literal control must not diff the same way.
	if t1.Status != f.Status || t1.Status != t2.Status {
		return false, "status diff on re-probe is not a boolean oracle"
	}
	if !detectBlind(stripEcho(t1.Body), stripEcho(f.Body), stripEcho(t2.Body)) {
		return false, "no TRUE-vs-FALSE diff on re-probe"
	}
	param := spec.CandidateParam(cd.URL, trueCond)
	if param != "" {
		baseURL := spec.StripParam(cd.URL, param)
		c1, err1 := c.GetNoRedirect(probeURL(baseURL, param, "3=3"))
		c2, err2 := c.GetNoRedirect(probeURL(baseURL, param, "3=4"))
		if err1 != nil || err2 != nil || c1 == nil || c2 == nil {
			return false, "benign control re-fetch failed"
		}
		if stripEcho(c1.Body) != stripEcho(c2.Body) {
			return false, "benign literals diff the same way (search/reflection, not a condition oracle)"
		}
	}
	return true, "reproduced: TRUE stable, differs from FALSE, benign control clean"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}

func itoa12(n int) string {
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
