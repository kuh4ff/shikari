// Package headless implements the BC21 headless-browser hunter (plan/38):
// the same GET with a headless UA string vs a normal UA; a content or
// status diff is a bot-detection surface note (Info).
package headless

import (
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC21.
type Hunter struct{}

// Meta returns the BC21 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC21", Slug: "headless-browser", Name: "Headless Browser",
		CWE: "CWE-200", Ceiling: "Info", Mode: "probe",
		Summary: "Same GET with headless UA vs normal UA; content/status diff is a bot-detection surface note.",
	}
}

// normalUA is a regular desktop Chrome UA; headlessUA is its headless
// counterpart (HeadlessChrome token present).
const (
	normalUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	headlessUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36"
)

var digitRe = regexp.MustCompile(`[0-9]`)

// volatileRe strips per-fetch telemetry IDs before a body
// comparison: Sentry trace/baggage values, UUIDs, and long hex
// runs (trace IDs, nonces). Live-verified 2026-11-22: the
// kuashal.tech homepage differs between ANY two fetches in its
// sentry-trace meta tag alone, which made the UA control report
// "baseline unstable (dynamic page)" on a page that is otherwise
// byte-identical. Stripping runs >= 16 hex chars is the same trade
// as the digit strip — a page that differs ONLY in telemetry IDs
// is not a UA-driven diff.
var (
	hexRunRe  = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
	uuidRe    = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	sentryRe  = regexp.MustCompile(`sentry-trace" content="[^"]*"`)
	baggageRe = regexp.MustCompile(`baggage" content="[^"]*"`)
)

// normalizeBody strips digits and volatile telemetry IDs so purely
// dynamic content does not count as a UA-driven diff.
func normalizeBody(b string) string {
	b = sentryRe.ReplaceAllString(b, "")
	b = baggageRe.ReplaceAllString(b, "")
	b = uuidRe.ReplaceAllString(b, "")
	b = hexRunRe.ReplaceAllString(b, "")
	return digitRe.ReplaceAllString(b, "")
}

// responsesDiffer reports whether the headless response differs from
// the normal one in status or in digit-normalised content.
func responsesDiffer(normal, headless *core.Result) (bool, string) {
	if normal == nil || headless == nil {
		return false, "missing response"
	}
	if normal.Status != headless.Status {
		return true, fmt.Sprintf("status differs: normal=%d headless=%d", normal.Status, headless.Status)
	}
	if normalizeBody(normal.Body) == normalizeBody(headless.Body) {
		return false, "same content modulo digits"
	}
	return true, fmt.Sprintf("content differs (normal %d bytes, headless %d bytes; digit-normalised)", normal.BodyLength, headless.BodyLength)
}

// probe fetches the URL three times: twice with a normal UA
// (the control) and once with a HeadlessChrome UA. A page whose
// two normal fetches already differ is dynamic, and a headless
// diff on it proves nothing — the control is what separates a
// bot-detection surface from ordinary dynamic content (plan/39
// smoke: the homepage differed between any two fetches).
func probe(c *core.Client, url string) (normal, normal2, headless *core.Result, err error) {
	normal, err = c.GetWithHeaders(url, map[string]string{"User-Agent": normalUA})
	if err != nil || normal == nil {
		return nil, nil, nil, err
	}
	normal2, err = c.GetWithHeaders(url, map[string]string{"User-Agent": normalUA})
	if err != nil || normal2 == nil {
		return normal, nil, nil, err
	}
	headless, err = c.GetWithHeaders(url, map[string]string{"User-Agent": headlessUA})
	if err != nil || headless == nil {
		return normal, normal2, nil, err
	}
	return normal, normal2, headless, nil
}

// Run compares normal vs headless responses on the first endpoints.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 3) {
		if !strings.EqualFold(ep.Method, "GET") {
			continue
		}
		normal, normal2, headless, err := probe(c, ep.URL)
		if err != nil || normal == nil || normal2 == nil || headless == nil {
			skips = append(skips, "headless-browser: UA probe failed: "+ep.URL)
			continue
		}
		// Control first: if the two normal fetches already differ,
		// the page is dynamic and a headless diff proves nothing.
		if hit, _ := responsesDiffer(normal, normal2); hit {
			skips = append(skips, "headless-browser: baseline unstable (dynamic page) on "+ep.URL+" — no UA conclusion drawn")
			continue
		}
		hit, why := responsesDiffer(normal, headless)
		if !hit {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC21", n), "bc_headless-browser",
			"Bot-detection surface: headless UA response differs", ep.URL, "Info", "Low",
			"A05:2021-Security Misconfiguration", "CWE-200",
			"probe: normal UA vs HeadlessChrome UA; "+why+"; surface note only — a diff may also be dynamic content"))
	}
	if len(out) == 0 {
		skips = append(skips, "headless-browser: no UA-driven content/status diff found")
	}
	return out, skips
}

// Reconfirm re-sends both UAs to the candidate URL and checks the diff
// reproduces — with the same double-baseline control as Run, so a
// dynamic page cannot "reconfirm" by changing again.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	normal, normal2, headless, err := probe(c, cd.URL)
	if err != nil || normal == nil || normal2 == nil || headless == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	if hit, _ := responsesDiffer(normal, normal2); hit {
		return false, "baseline unstable on re-probe (dynamic page) — no UA conclusion drawn"
	}
	hit, why := responsesDiffer(normal, headless)
	if hit {
		return true, "reproduced: " + why
	}
	return false, "no UA-driven diff on re-probe"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
