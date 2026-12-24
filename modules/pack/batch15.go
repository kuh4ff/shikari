package pack

import (
	"net/url"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// Batch15 pack helpers (P180 H15 OAuth/OIDC, P181 H33 Passkey).
// Both were substring presence checks inside the inventory loop:
// /blog/oauth/authorize-guide and /passkeys-guide fired, real
// shapes (/oauth2/authorize, /.well-known/openid-configuration,
// /auth/passkey/options) were missed, every duplicate row minted
// an Info, out-of-scope rows were noted, and inventory query
// values (code=, client_secret=) were stored in candidate URLs.

func stripQueryFragPack(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func inScopePack(scope *core.Scope, rawURL string) bool {
	if scope == nil {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return scope.HostAllowed(u.Hostname())
}

func pathSegmentsPack(path string) map[string]bool {
	out := map[string]bool{}
	for _, seg := range strings.Split(strings.ToLower(path), "/") {
		if seg == "" {
			continue
		}
		out[seg] = true
		if i := strings.Index(seg, "."); i > 0 {
			out[seg[:i]] = true
		}
	}
	return out
}

// oauthClass classifies an endpoint as authorize / token /
// callback / discovery, or "" when it is not an OAuth/OIDC flow
// surface. Segment match, case-insensitive.
func oauthClass(ep discovery.Endpoint) string {
	p := strings.ToLower(ep.Path)
	seg := pathSegmentsPack(ep.Path)
	if strings.Contains(p, "/.well-known/openid-configuration") ||
		strings.Contains(p, "/.well-known/oauth-authorization-server") {
		return "discovery"
	}
	oauthish := seg["oauth"] || seg["oauth2"] || seg["oidc"] || seg["openid"] || seg["openid-connect"] || seg["connect"]
	if seg["authorize"] && (oauthish || seg["auth"]) {
		return "authorize"
	}
	if seg["auth"] && (seg["openid"] || seg["openid-connect"]) {
		return "authorize" // Keycloak /protocol/openid-connect/auth
	}
	if seg["token"] && (oauthish || seg["auth"]) {
		return "token"
	}
	if seg["callback"] && (oauthish || seg["auth"] || seg["sso"] || seg["login"]) {
		return "callback"
	}
	return ""
}

// oauthParamEvidence lists OAuth param NAMES present in inventory
// (values never stored).
func oauthParamEvidence(ep discovery.Endpoint) []string {
	want := map[string]bool{"client_id": true, "redirect_uri": true, "response_type": true,
		"scope": true, "code_challenge": true, "code_challenge_method": true,
		"state": true, "nonce": true, "grant_type": true, "code": true}
	seen := map[string]bool{}
	var out []string
	for _, p := range ep.Params {
		l := strings.ToLower(strings.TrimSpace(p))
		if want[l] && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

// passkeySurface: segment match for WebAuthn/passkey ceremony
// endpoints (/auth/passkey/options, /webauthn/login/options).
func passkeySurface(ep discovery.Endpoint) bool {
	seg := pathSegmentsPack(ep.Path)
	return seg["webauthn"] || seg["passkey"] || seg["passkeys"] || seg["fido2"]
}
