// Package csrf implements the BC10 CSRF hunter (plan/38).
//
// Mode is identify: it inventories state-changing forms and
// GET state-changing endpoints that show no anti-CSRF token. It
// never submits a form, so candidates are Info notes, are NOT
// chain-eligible, and can never become findings without a human
// own-account follow-up.
//
// Batch14: token names are normalised (csrfToken/_csrfToken/
// X-CSRF-Token shapes were missed), identical forms repeated
// across pages are deduped (they filled the cap), the cap and
// the scanned-form count are named in skips, search forms are
// excluded, GET delete/update-shaped endpoints are noted, and
// the proof names what inventory cannot see (header/meta/
// double-submit tokens, SameSite, Origin checks).
package csrf

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC10.
type Hunter struct{}

// Meta returns the BC10 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC10", Slug: "csrf", Name: "Cross-Site Request Forgery",
		CWE: "CWE-352", Ceiling: "Medium", Mode: "identify",
		Summary: "State-changing forms/endpoints with no anti-CSRF token in inventory; identification only.",
	}
}

// tokenNames are normalised (lowercase, _/- stripped) hidden-field
// names that count as an anti-CSRF token.
var tokenNames = map[string]bool{
	"csrftoken": true, "csrf": true, "token": true,
	"authenticitytoken": true, "csrfmiddlewaretoken": true,
	"requestverificationtoken": true, "xsrftoken": true,
	"antiforgerytoken": true, "xcsrftoken": true, "xxsrftoken": true,
}

func normaliseField(name string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(name)))
}

// hasAntiCSRFToken reports whether any named input looks like a
// CSRF token. A merely token-prefixed name (csrf_token_old,
// token_hint) does not count.
func hasAntiCSRFToken(inputs []string) bool {
	for _, in := range inputs {
		if tokenNames[normaliseField(in)] {
			return true
		}
	}
	return false
}

// isStateChanging reports whether a form/endpoint method changes state.
func isStateChanging(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func isSearchForm(action string, inputs []string) bool {
	if spec.HasSegment(spec.FormActionPath(action, ""), "search") {
		return true
	}
	nonSearch := 0
	for _, in := range inputs {
		switch normaliseField(in) {
		case "q", "query", "search", "keyword", "keywords":
		default:
			nonSearch++
		}
	}
	return len(inputs) > 0 && nonSearch == 0
}

// Run scans inventory forms and GET state-changing endpoints for
// a missing anti-CSRF token. No request is sent.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	n := 0
	seen := map[string]bool{}
	formsScanned, formsFlagged, getFlagged := 0, 0, 0
	add := func(title, url, proof string) {
		if len(out) >= 10 {
			return
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC10", n), "bc_csrf",
			title, url, "Info", "Low",
			"A01:2021-Broken Access Control", "CWE-352", proof))
	}
	for _, ep := range inv.Endpoints {
		for _, f := range ep.Forms {
			if !isStateChanging(f.Method) {
				continue
			}
			formsScanned++
			if hasAntiCSRFToken(f.Inputs) || isSearchForm(f.Action, f.Inputs) {
				continue
			}
			actionPath := spec.FormActionPath(f.Action, ep.Path)
			inputs := append([]string{}, f.Inputs...)
			sort.Strings(inputs)
			key := strings.ToUpper(f.Method) + "|" + strings.ToLower(actionPath) + "|" + strings.Join(inputs, ",")
			if seen[key] {
				continue
			}
			seen[key] = true
			formsFlagged++
			note := ""
			if spec.HasSegment(actionPath, "login", "signin") {
				note = " Login CSRF is lower impact than an authenticated action; rank accordingly."
			}
			add("State-changing form without anti-CSRF token",
				spec.StripQueryFrag(ep.URL),
				"form action="+actionPath+" method="+strings.ToUpper(f.Method)+" inputs=["+strings.Join(f.Inputs, ",")+"]; no hidden token field in inventory (a header/meta/double-submit token, SameSite cookie, or Origin check would not be visible here); identification only, NOT chain-eligible - no request sent."+note)
		}
		// GET state-changing endpoints (delete/update/transfer
		// shaped) are link-triggerable by construction.
		if m := strings.ToUpper(strings.TrimSpace(ep.Method)); (m == "" || m == "GET") && ep.Kind != "static" &&
			spec.HasSegment(ep.Path, "delete", "remove", "destroy", "transfer", "approve", "deactivate") {
			key := "GET|" + strings.ToLower(spec.StripQueryFrag(ep.URL))
			if !seen[key] {
				seen[key] = true
				getFlagged++
				add("GET state-changing endpoint (link-triggerable shape)",
					spec.StripQueryFrag(ep.URL),
					"GET "+ep.Path+" is delete/update-shaped; if it changes state on GET it is CSRF-able by a plain link/img. Identification only, NOT chain-eligible - no request sent; confirm on the own account whether GET actually mutates.")
			}
		}
	}
	total := formsFlagged + getFlagged
	if len(out) == 0 {
		if formsScanned == 0 {
			return out, []string{"csrf: no state-changing form in inventory (no-surface) - identification only"}
		}
		return out, []string{fmt.Sprintf("csrf: %d state-changing forms scanned, none without an anti-CSRF token in inventory", formsScanned)}
	}
	var skips []string
	if total > len(out) {
		skips = append(skips, fmt.Sprintf("csrf: %d tokenless surfaces, notes capped at %d (deduped by action+inputs)", total, len(out)))
	}
	return out, skips
}

// Reconfirm for an identify-only hunter never re-probes.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
