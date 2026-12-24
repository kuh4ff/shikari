// Package ormleak implements BC32: ORM leak (CWE-209). Error-based
// detection like SQLi signatures: a probe value is sent to a
// parameterised endpoint and ORM error phrases (Sequelize, Hibernate,
// SQLAlchemy, Prisma, Mongoose) present in the probe response but
// absent in the baseline are candidates.
package ormleak

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC32.
type Hunter struct{}

// Meta returns the BC32 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC32", Slug: "orm-leak", Name: "ORM Leak",
		CWE: "CWE-209", Ceiling: "Low", Mode: "probe",
		Summary: "ORM error phrases in probe response, absent in baseline (error-based detection).",
	}
}

// ormPhrases are ORM error signatures.
var ormPhrases = []string{
	"Sequelize",
	"Hibernate",
	"org.hibernate",
	"SQLAlchemy",
	"sqlalchemy.exc",
	"Prisma",
	"@prisma/client",
	"Mongoose",
	"TypeORM",
	"EntityFramework",
	"Npgsql",
	"psycopg2",
	"django.db",
}

// findORM returns ORM phrases present in body but absent in baseline.
func findORM(body, baseline string) []string {
	var out []string
	for _, p := range ormPhrases {
		if strings.Contains(body, p) && !strings.Contains(baseline, p) {
			out = append(out, p)
		}
	}
	return out
}

// probeValue is the error-triggering probe: a single quote appended
// to the marker. No data is exfiltrated; the quote only trips an
// error path.
const probeValue = spec.Marker + "'"

// probeEndpoint fetches a baseline, then the same URL with the probe
// value on one parameter, and diffs ORM phrases.
func probeEndpoint(c *core.Client, ep discovery.Endpoint) (probeURL string, phrases []string) {
	param := "q"
	if len(ep.Params) > 0 {
		param = ep.Params[0]
	}
	base, err := c.Get(ep.URL)
	if err != nil || base == nil {
		return "", nil
	}
	probeURL = spec.ProbeURL(ep.URL, param, probeValue)
	probe, err := c.Get(probeURL)
	if err != nil || probe == nil {
		return "", nil
	}
	return probeURL, findORM(probe.Body, base.Body)
}

// Run probes the first 3 parameterised (or first 3) endpoints.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 3) {
		probeURL, phrases := probeEndpoint(c, ep)
		for _, p := range phrases {
			if n >= 5 {
				break
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC32", n), "bc_orm-leak",
				"ORM error leak ("+p+")", probeURL,
				"Low", "Medium", "OWASP:2025 A01", "CWE-209",
				"probe: GET "+probeURL+" (probe value "+probeValue+"); ORM phrase "+p+" present in probe response, absent in baseline"))
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no ORM error phrases in probe responses (absent in baseline)")
	}
	return out, skips
}

// Reconfirm re-sends the exact probe and checks the phrase returns.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.Get(cd.URL)
	if err != nil || res == nil {
		return false, "re-fetch failed: " + cd.URL
	}
	// Baseline is the same URL without the probe parameter value.
	baseURL := cd.URL
	if i := strings.Index(baseURL, "?"); i >= 0 {
		baseURL = baseURL[:i]
	}
	base, err := c.Get(baseURL)
	baseBody := ""
	if err == nil && base != nil {
		baseBody = base.Body
	}
	phrases := findORM(res.Body, baseBody)
	if len(phrases) > 0 {
		return true, "reproduced: ORM phrase " + phrases[0] + " still leaks at " + cd.URL
	}
	return false, "no ORM phrase on re-probe at " + cd.URL
}
