// Package oauthredirect implements PSW15: OAuth - redirect_uri
// manipulation (PortSwigger: OAuth authentication - leaking
// authorization codes and access tokens via redirect_uri).
//
// H15 inventories OAuth flow endpoints; this hunter probes the
// authorize endpoint itself: a GET with a client_id found in JS
// chunks and redirect_uri=https://evil.example/cb. A 3xx whose
// Location HOST is the evil host is a candidate. The redirect is
// NEVER followed, no code is exchanged, and any code/token in
// the Location is withheld from evidence.
//
// Batch14: the probe was ungated, took the first "oauth"
// substring row (token/docs endpoints included) and the first
// client_id-shaped string from a map-ordered chunk set
// (placeholders included), built the probe URL by concatenation
// (unencoded redirect_uri, double "?" when the row already had a
// query), and matched "evil.example" as a Location SUBSTRING -
// an error redirect back to the real host echoing redirect_uri
// fired, and the full Location (code included) landed in proof.
// Now payload-gated, segment-selected authorize points, sorted
// deduped client_ids with placeholders rejected, proper query
// encoding, exact-host match, redacted proof, capped combos.
package oauthredirect

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW15.
type Hunter struct{}

// Meta returns the PSW15 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW15", Slug: "oauth-redirect-uri", Name: "OAuth Redirect URI Manipulation",
		CWE: "CWE-601", Ceiling: "Medium", Mode: "probe",
		Summary: "Authorize endpoint redirects to an attacker redirect_uri; the 3xx Location is inspected, never followed.",
	}
}

const evilRedirect = "https://evil.example/cb"
const evilHost = "evil.example"

var clientIDRe = regexp.MustCompile(`(?i)client[_-]?id["'\s:=]+["']?([A-Za-z0-9_.\-]{3,64})`)

// findClientIDs extracts distinct plausible client_ids from JS
// chunks in deterministic (sorted-chunk) order, rejecting
// placeholders and config-key literals.
func findClientIDs(chunks map[string]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, chunkURL := range spec.SortedChunkURLs(chunks) {
		for _, m := range clientIDRe.FindAllStringSubmatch(chunks[chunkURL], -1) {
			id := m[1]
			lower := strings.ToLower(id)
			if seen[lower] {
				continue
			}
			seen[lower] = true
			switch {
			case strings.HasPrefix(lower, "your-"), strings.HasPrefix(lower, "your_"),
				strings.Contains(lower, "example"), strings.Contains(lower, "placeholder"),
				lower == "client-id", lower == "client_id", lower == "true",
				lower == "false", lower == "null", lower == "undefined",
				strings.Trim(lower, "x") == "":
				continue
			}
			out = append(out, id)
			if len(out) >= 5 {
				return out
			}
		}
	}
	return out
}

// findClientID kept for the pure unit test.
func findClientID(chunks map[string]string) string {
	ids := findClientIDs(chunks)
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

// authorizePoints selects authorize-shaped endpoints by segment:
// an "authorize" segment, never token/revoke/userinfo/docs rows.
func authorizePoints(inv discovery.Inventory) []discovery.Endpoint {
	var out []discovery.Endpoint
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" || ep.URL == "" {
			continue
		}
		if !spec.HasSegment(ep.Path, "authorize", "authorise") {
			continue
		}
		if spec.HasSegment(ep.Path, "token", "revoke", "userinfo", "docs", "guide") {
			continue
		}
		key := strings.ToLower(spec.StripQueryFrag(ep.URL))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// detectRedirect reports whether a 3xx Location's HOST is exactly
// the evil host (a substring echo in a query value is not a
// redirect to the attacker).
func detectRedirect(status int, location string) bool {
	if status < 300 || status >= 400 {
		return false
	}
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), evilHost)
}

func probeURLFor(authzURL, clientID string) string {
	u, err := url.Parse(authzURL)
	if err != nil {
		return authzURL
	}
	q := u.Query()
	q.Set("client_id", clientID)
	q.Set("redirect_uri", evilRedirect)
	q.Set("response_type", "code")
	q.Set("state", "shikari-state-7x9q")
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return u.String()
}

// Run probes authorize endpoints with an evil redirect_uri.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("oauth-redirect-uri")}
	}
	points := authorizePoints(inv)
	if len(points) == 0 {
		return nil, []string{"oauth-redirect-uri: no authorize endpoint in inventory (no-surface) - skipped"}
	}
	chunks, _ := spec.JSChunks(c, inv, scope, 10)
	clientIDs := findClientIDs(chunks)
	if len(clientIDs) == 0 {
		return nil, []string{"oauth-redirect-uri: no plausible client_id found in JS chunks - skipped"}
	}
	probes := 0
	for _, authz := range points {
		for _, clientID := range clientIDs {
			if probes >= 6 {
				return nil, []string{fmt.Sprintf("oauth-redirect-uri: no evil redirect in %d capped authorize/client_id probes", probes)}
			}
			probes++
			probeURL := probeURLFor(authz.URL, clientID)
			res, err := c.GetNoRedirect(probeURL)
			if err != nil || res == nil {
				continue
			}
			loc := res.Headers.Get("Location")
			if !detectRedirect(res.Status, loc) {
				continue
			}
			return []core.Candidate{spec.Cand(spec.IDFor("PSW15", 1), "psw_oauth-redirect-uri",
				"OAuth authorize endpoint redirects to attacker redirect_uri",
				spec.StripQueryFrag(authz.URL),
				"Low", "Low", "A01:2021-Broken Access Control", "CWE-601",
				fmt.Sprintf("probe: GET authorize endpoint with client_id %s and redirect_uri %s -> %d Location host %s (query withheld - may carry a code); redirect never followed, no code exchanged. Confirm with the own account flow before reporting: an unauthenticated redirect alone may not leak a code.", clientID, evilRedirect, res.Status, evilHost))}, nil
		}
	}
	return nil, []string{fmt.Sprintf("oauth-redirect-uri: authorize endpoint did not redirect to the evil host (%d probes)", probes)}
}

// Reconfirm rebuilds the probe from the candidate URL + the
// client_id recorded in proof (a public identifier, not a secret).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("oauth-redirect-uri")
	}
	clientID := ""
	if i := strings.Index(cd.Proof, "client_id "); i >= 0 {
		rest := cd.Proof[i+len("client_id "):]
		if fields := strings.Fields(rest); len(fields) > 0 {
			clientID = fields[0]
		}
	}
	if clientID == "" {
		return false, "needs-review: cannot recover client_id from candidate proof"
	}
	res, err := c.GetNoRedirect(probeURLFor(cd.URL, clientID))
	if err != nil || res == nil {
		return false, "re-probe failed: " + errString(err)
	}
	if detectRedirect(res.Status, res.Headers.Get("Location")) {
		return true, "reproduced: authorize endpoint still redirects to the evil host on re-probe"
	}
	return false, "no redirect to the evil host on re-probe"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return core.Redact(err.Error())
}
