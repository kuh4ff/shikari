// Package hpp implements the SHIKARI HTTP Parameter Pollution hunter
// (BC20, CWE-235). Safe probe only: the same param twice with
// different values (`?id=1&id=2`), compared against the two
// single-value baselines. The candidate signal is that the duplicated
// response differs from BOTH single-value responses — the server used
// the values inconsistently. No state is changed and no value is
// crafted to bypass a check.
package hpp

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for HTTP Parameter Pollution (BC20).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC20", Slug: "http-parameter-pollution", Name: "HTTP Parameter Pollution",
		CWE: "CWE-235", Ceiling: "Low", Mode: "probe",
		Summary: "Same param twice with different values; a response unlike both single-value baselines is the signal.",
	}
}

// dupURL builds a URL with param sent twice: param=v1&param=v2.
// Built by hand because url.Values cannot hold a duplicated key.
func dupURL(u, param, v1, v2 string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	parsed.RawQuery = url.QueryEscape(param) + "=" + url.QueryEscape(v1) +
		"&" + url.QueryEscape(param) + "=" + url.QueryEscape(v2)
	return parsed.String()
}

// noiseRes strip per-request random tokens before bodies are
// compared. The live site embeds Sentry telemetry in every page
// (plan/43 §4): two byte-identical fetches of the same URL differ
// only in sentry-trace / sentry-trace_id / sentry-sample_rand, so a
// raw body comparison "differs" on every request and the hunter
// fires on any page — BC20-001 was a false positive of exactly
// this. Only the varying token VALUES are masked; the surrounding
// markup (and any real content diff) survives.
var noiseRes = []*regexp.Regexp{
	regexp.MustCompile(`sentry-trace" content="[^"]*"`),
	regexp.MustCompile(`sentry-trace":\s*"[^"]*"`),
	regexp.MustCompile(`sentry-trace_id=[0-9a-f]+`),
	regexp.MustCompile(`sentry-sample_rand=[0-9.]+`),
	regexp.MustCompile(`nonce\s*=\s*["'][^"']*["']`),
}

// normaliseBody masks per-request random tokens so two fetches of
// the same content compare equal.
func normaliseBody(body string) string {
	for _, re := range noiseRes {
		body = re.ReplaceAllString(body, "SHIKARI-NOISE")
	}
	return body
}

// echoForms returns the literal strings a server echo of the probe
// can take: the full query strings (plain, & as \u0026, & as %26),
// the JSON searchParams forms, and the bare param=value forms.
// Each is also returned with quotes escaped once and twice, because
// RSC flight data nests JSON inside JSON (plan/43 §4 follow-up:
// the Next.js page echoes "?id=1" / "__PAGE__?{\"id\":\"1\"}" /
// "\"id\":[\"1\",\"2\"]" in several escaping levels — masking only
// the values leaves the ? and \u0026 separators behind, so the
// whole echo must go).
func echoForms(param, v1, v2 string) []string {
	queries := []string{
		"?" + param + "=" + v1,
		"?" + param + "=" + v2,
		"?" + param + "=" + v1 + "&" + param + "=" + v2,
		"?" + param + "=" + v2 + "&" + param + "=" + v1,
		"?" + param + "=" + v1 + `\u0026` + param + "=" + v2,
		"?" + param + "=" + v2 + `\u0026` + param + "=" + v1,
		"?" + param + "=" + v1 + "%26" + param + "=" + v2,
		"?" + param + "=" + v2 + "%26" + param + "=" + v1,
	}
	jsons := []string{
		`"` + param + `":"` + v1 + `"`,
		`"` + param + `":"` + v2 + `"`,
		`"` + param + `":["` + v1 + `","` + v2 + `"]`,
		`"` + param + `":["` + v2 + `","` + v1 + `"]`,
		param + "=" + v1,
		param + "=" + v2,
	}
	plain := append(queries, jsons...)
	var out []string
	for _, f := range plain {
		// Escaping levels 0–3: the __PAGE__ echo in RSC flight data
		// is escaped three levels deep (plan/43 §4 follow-up).
		cur := f
		out = append(out, cur)
		for level := 1; level <= 3; level++ {
			cur = strings.ReplaceAll(cur, `"`, `\"`)
			out = append(out, cur)
		}
	}
	// Longest first so a short form never masks half of a long one.
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// maskEchoes replaces every echo of the probe query with a
// placeholder, so the comparison sees the page's own content,
// not the query it was asked to reflect.
func maskEchoes(body, param, v1, v2 string) string {
	for _, f := range echoForms(param, v1, v2) {
		body = strings.ReplaceAll(body, f, "SHIKARI-ECHO")
	}
	return body
}

// detectHPP reports true when the duplicated-param response differs
// from both single-value baseline responses, after per-request
// noise is normalised out and the query echo is masked.
func detectHPP(dupBody, single1, single2, param, v1, v2 string) bool {
	dup := maskEchoes(normaliseBody(dupBody), param, v1, v2)
	return dup != maskEchoes(normaliseBody(single1), param, v1, v2) &&
		dup != maskEchoes(normaliseBody(single2), param, v1, v2)
}

// probeParam picks the probe param: the first listed param, else "id".
func probeParam(ep discovery.Endpoint) string {
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "id"
}

// Run probes endpoints with a duplicated param.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	non200Skipped := 0
	for _, ep := range spec.FirstEndpoints(inv, 8) {
		if len(out) >= 5 {
			break
		}
		param := probeParam(ep)
		base1, err := c.Get(spec.ProbeURL(ep.URL, param, "1"))
		if err != nil || base1 == nil {
			skips = append(skips, "baseline fetch failed: "+ep.URL)
			continue
		}
		base2, err := c.Get(spec.ProbeURL(ep.URL, param, "2"))
		if err != nil || base2 == nil {
			skips = append(skips, "baseline fetch failed: "+ep.URL)
			continue
		}
		// Fix-all 2026-12-03 gap 3, BC20 follow-up: a behaviour
		// diff between error pages is noise, not HPP. The pack
		// hpp-deep runner skips points whose baselines are not
		// live 200 content, and this hunter must do the same:
		// r8 confirmed 2 BC20 Low on 403 Cloudflare pages
		// while hpp-deep on the same points found 0.
		if base1.Status != 200 || base2.Status != 200 {
			non200Skipped++
			continue
		}
		dup := dupURL(ep.URL, param, "1", "2")
		res, err := c.Get(dup)
		if err != nil || res == nil {
			skips = append(skips, "probe fetch failed: "+dup)
			continue
		}
		// Same gate for the probe itself: a non-200 probe
		// against 200 baselines is a WAF/error response, not
		// a duplicated-param behaviour diff.
		if res.Status != 200 {
			continue
		}
		if detectHPP(res.Body, base1.Body, base2.Body, param, "1", "2") {
			n++
			out = append(out, spec.Cand(spec.IDFor("BC20", n), "bc_http-parameter-pollution",
				"HTTP parameter pollution: duplicated param handled inconsistently",
				dup, "Low", "Low", "A03:2021-Injection", "CWE-235",
				"probe: "+param+"=1&"+param+"=2 — response differs from both single-value baselines ("+param+"=1 and "+param+"=2) after per-request noise (sentry-trace/baggage/sample_rand/nonce) is normalised out. Behaviour diff only; no bypass claimed."))
		}
	}
	if non200Skipped > 0 {
		skips = append(skips, fmt.Sprintf("bc20: %d endpoint(s) skipped — baselines not live 200 content (error-page diffs are not HPP)", non200Skipped))
	}
	if len(out) == 0 {
		skips = append(skips, "no HPP signal on probed endpoints")
	}
	return out, skips
}

// Reconfirm re-sends the duplicated param (rebuilt from the candidate
// URL, which carries both values) plus fresh single-value baselines,
// and checks the duplicated response still differs from both.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	parsed, err := url.Parse(cd.URL)
	if err != nil {
		return false, "re-probe: cannot parse candidate URL: " + err.Error()
	}
	vals, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return false, "re-probe: cannot parse candidate query: " + err.Error()
	}
	var param string
	var pair []string
	for k, v := range vals {
		if len(v) == 2 {
			param, pair = k, v
			break
		}
	}
	if param == "" {
		return false, "re-probe: candidate URL carries no duplicated param"
	}
	parsed.RawQuery = ""
	base := parsed.String()
	b1, err1 := c.Get(spec.ProbeURL(base, param, pair[0]))
	b2, err2 := c.Get(spec.ProbeURL(base, param, pair[1]))
	res, err := c.Get(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	if err1 != nil || err2 != nil || b1 == nil || b2 == nil {
		return false, "re-probe baseline fetch failed"
	}
	// Fix-all 2026-12-03 gap 3, BC20 follow-up: an error-page
	// diff is not HPP. All three re-fetches must be live 200
	// content, same gate as ReconfirmHPP for the pack runner.
	if b1.Status != 200 || b2.Status != 200 || res.Status != 200 {
		return false, fmt.Sprintf("non-200 on re-probe (baselines %d/%d, probe %d) — error-page diff, not HPP", b1.Status, b2.Status, res.Status)
	}
	if detectHPP(res.Body, b1.Body, b2.Body, param, pair[0], pair[1]) {
		return true, "reproduced: duplicated param still handled inconsistently"
	}
	return false, "duplicated param now matches a single-value baseline"
}
