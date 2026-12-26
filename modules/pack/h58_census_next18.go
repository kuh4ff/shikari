package pack

import (
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// H58 Census & Key Custody — primary probe (NEXT18, 26 Dec 2026).
//
// Before: H58 had NO primary probe anywhere. pack-inventory
// emitted a hardcoded "probe not wired — not covered" skip, and
// the only H58 work that ever ran was the altflow census
// alternate (scope account names + inventory host set), which
// NEXT17 finally surfaced as degraded:partial. Plan/16 defines
// the primary as a presence/inventory advisory note (NHI census
// + key-custody candidate) with its evidence source named —
// the same contract H11/H15/H27/H31 already run under.
//
// This probe is that primary, inventory-only:
//   - zero new requests (RunInventory contract), zero secret
//     values read or stored — inventory carries param/field
//     NAMES only, and only names are ever quoted;
//   - NHI/key surface mining the alternate never did: key/token/
//     webhook/service-account/credential/bot route segments and
//     secret-shaped param/JSON-field/form-input names, with the
//     custody transport classified (query string vs body);
//   - census counts (named scope accounts, distinct auth roles,
//     auth-required endpoints) recorded in every verdict, so an
//     empty census reads empty, never clean custody.
//
// Verdict bar is the pack presence bar, not a new one: surface
// present -> Info note candidate(s), hunter ran; no surface ->
// named no-surface skip (altflow alternate then folds to
// degraded:partial, primary still not coverage). Census counts
// alone never mint "ran" — that would just relabel the
// alternate. Secret validity is never checked here; that stays
// the separate verify-secret gate (H58.alt2), and no found key
// is ever used.

// h58RouteClass classifies one path segment as an NHI/key
// surface class, "" for none. Segment-exact only: /tokenize,
// /tokens-guide and /keyboard are not key custody surface.
func h58RouteClass(seg string) string {
	switch seg {
	case "api-keys", "api-key", "apikeys", "apikey",
		"access-keys", "access-key", "key-management",
		"service-accounts", "service-account", "serviceaccounts":
		return "key-management"
	case "webhooks", "webhook":
		return "webhook"
	case "tokens", "token":
		return "token"
	case "credentials", "credential":
		return "credential"
	case "bots":
		return "bot"
	}
	return ""
}

// h58SecretName reports whether a param/field/input NAME is
// secret-shaped for custody purposes. CSRF names are excluded
// (anti-CSRF tokens are not key custody), as is password
// (auth surface, H21/PSW14 territory).
func h58SecretName(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
	switch n {
	case "csrf_token", "xsrf_token", "_csrf", "authenticity_token",
		"csrf", "xsrf", "password", "passwd", "pwd":
		return false
	}
	switch n {
	case "api_key", "apikey", "x_api_key", "access_key",
		"access_token", "refresh_token", "id_token", "auth_token",
		"token", "client_secret", "private_key", "secret_key",
		"webhook_secret", "signing_secret", "bot_token",
		"service_account_key", "session_key":
		return true
	}
	return false
}

// h58CensusProbe runs the H58 primary over the inventory and
// returns its candidates and skip notes. Exactly one verdict
// shape leaves here: candidates (surface present) or a named
// no-surface skip — never silence, which emitPackVerdicts
// would read as ran-clean.
func h58CensusProbe(inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	accounts := 0
	if scope != nil {
		accounts = len(scope.Accounts)
	}
	roles := map[string]bool{}
	authEndpoints := 0
	for _, ep := range inv.Endpoints {
		if ep.Auth {
			authEndpoints++
		}
		for _, r := range ep.AuthRoles {
			if r = strings.TrimSpace(r); r != "" {
				roles[r] = true
			}
		}
	}
	census := fmt.Sprintf("census: %d endpoint(s) scanned, %d named account(s), %d auth role(s), %d auth endpoint(s); names/counts only, no secret value read or stored",
		len(inv.Endpoints), accounts, len(roles), authEndpoints)

	type surface struct {
		class, title, proof, rawURL string
	}
	var surfaces []surface
	seen := map[string]bool{}
	oos := 0
	add := func(ep discovery.Endpoint, class, key, title, proof string) {
		host := ep.Subdomain
		if host == "" {
			if u, err := url.Parse(ep.URL); err == nil {
				host = u.Hostname()
			}
		}
		dedup := strings.ToLower(host) + "|" + class + "|" + key
		if seen[dedup] {
			return
		}
		seen[dedup] = true
		if ep.URL != "" && !inScopePack(scope, ep.URL) {
			oos++
			return
		}
		surfaces = append(surfaces, surface{class, title, proof, stripQueryFragPack(ep.URL)})
	}

	for _, ep := range inv.Endpoints {
		if ep.URL == "" {
			continue
		}
		segs := strings.Split(strings.ToLower(ep.Path), "/")
		hasOAuth := false
		for _, seg := range segs {
			if seg == "oauth" || seg == "oidc" {
				hasOAuth = true
			}
		}
		for _, seg := range segs {
			class := h58RouteClass(seg)
			if class == "" {
				continue
			}
			// /oauth/token is H15's flow surface; counting it
			// here too would double-claim one surface.
			if class == "token" && hasOAuth {
				continue
			}
			add(ep, class, "route:"+seg,
				"NHI/key-custody surface present ("+class+" route /"+seg+", custody note)",
				"Key/token management surface exists in the inventory. Custody checks (key scope, rotation, revocation, owner) are a manual own-account review; no key was read, used, or validity-checked here. Presence alone is not a finding. "+census)
		}
		for _, p := range ep.Params {
			if !h58SecretName(p) {
				continue
			}
			add(ep, "query-secret", "param:"+strings.ToLower(p),
				"Secret-shaped name in query string ("+strings.ToLower(p)+", custody note)",
				"Inventory records a secret-shaped param NAME in the query string (value never stored). If real secret values travel there they leak to server logs, browser history and Referer headers — confirm transport with your own test key only; no value was read or used here. "+census)
		}
		bodyNames := append(append([]string{}, ep.JSONFields...), func() []string {
			var in []string
			for _, f := range ep.Forms {
				in = append(in, f.Inputs...)
			}
			return in
		}()...)
		for _, f := range bodyNames {
			if !h58SecretName(f) {
				continue
			}
			add(ep, "body-secret", "field:"+strings.ToLower(f),
				"Secret-shaped field in request body ("+strings.ToLower(f)+", custody note)",
				"Inventory records a secret-shaped field NAME in a request body (value never stored). Body transport avoids URL leakage; custody (storage, logging, rotation) is still a manual own-account review. No value was read or used here. "+census)
		}
	}

	if len(surfaces) == 0 && oos == 0 {
		return nil, []string{fmt.Sprintf(
			"h58: no NHI/key-custody surface in inventory (no-surface) — %s; 0 key/token/webhook/service-account route or secret-shaped name; empty census is empty, never clean custody",
			census)}
	}
	var out []core.Candidate
	notes := 0
	for _, s := range surfaces {
		if notes >= 5 {
			break
		}
		notes++
		// CWE-798 is the brains.json catalog CWE for H58 (the
		// other presence hunters emit their catalog CWE too).
		out = append(out, cand(mkID("H58", notes), "h58_census",
			s.title, s.rawURL, "Info", "Low", "OWASP:2025 A07", "CWE-798", s.proof))
	}
	var skips []string
	if len(surfaces) > notes {
		skips = append(skips, fmt.Sprintf("h58: %d NHI/key-custody surfaces, notes capped at %d (deduped per host+class+name)", len(surfaces), notes))
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("h58: %d NHI/key-custody surface(s) on out-of-scope hosts not noted", oos))
	}
	if len(out) == 0 {
		// Surfaces existed only out of scope: named skip, never
		// a silent ran-clean.
		skips = append(skips, fmt.Sprintf(
			"h58: NHI/key-custody surface only on out-of-scope hosts (no-surface in scope) — %s; nothing noted or probed out of scope",
			census))
	}
	return out, skips
}
